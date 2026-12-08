use std::{
    fs,
    io::{Read as _, Write as _},
    os::unix::{fs::PermissionsExt as _, net::{UnixListener, UnixStream}},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use composite_app::protocol::ProtoError;
use trussed_composite::MAX_SLOTS;

use crate::protocol::{encode_raw_sig_to_ssh, AgentError, CompsigDevice, CompsigTransport};

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const MAX_AGENT_PACKET: usize = 256 * 1024;

fn put_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn read_u32(input: &mut &[u8]) -> Option<u32> {
    if input.len() < 4 {
        return None;
    }
    let v = u32::from_be_bytes(input[..4].try_into().unwrap());
    *input = &input[4..];
    Some(v)
}

fn read_ssh_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = read_u32(input)? as usize;
    if input.len() < len {
        return None;
    }
    let (head, tail) = input.split_at(len);
    *input = tail;
    Some(head)
}

fn read_frame(stream: &mut UnixStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_PACKET {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid ssh-agent frame length",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large")
    })?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

pub fn handle_agent_message<T: CompsigTransport>(
    dev: &mut CompsigDevice<T>,
    pin: Option<&str>,
    msg: &[u8],
) -> Vec<u8> {
    if msg.is_empty() {
        return vec![SSH_AGENT_FAILURE];
    }
    let op = msg[0];
    let mut rest = &msg[1..];
    match op {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if !rest.is_empty() {
                return vec![SSH_AGENT_FAILURE];
            }
            let Ok(info) = dev.get_info() else {
                return vec![SSH_AGENT_FAILURE];
            };
            let mut entries = Vec::new();
            for slot in 0..info.max_slots.min(MAX_SLOTS) {
                if (info.occupied_bitmap & (1 << slot)) == 0 {
                    continue;
                }
                if let Ok((gen_key, _slot_info)) = dev.get_public_key(slot) {
                    if let Ok(blob) = gen_key.ssh_pubkey_blob() {
                        let comment = format!("nk3-compsig-slot-{slot}");
                        entries.push((blob, comment));
                    }
                }
            }
            let mut out = Vec::new();
            out.push(SSH_AGENT_IDENTITIES_ANSWER);
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for (blob, comment) in entries {
                put_ssh_string(&mut out, &blob);
                put_ssh_string(&mut out, comment.as_bytes());
            }
            out
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let Some(key_blob) = read_ssh_string(&mut rest) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some(data) = read_ssh_string(&mut rest) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some(flags) = read_u32(&mut rest) else {
                return vec![SSH_AGENT_FAILURE];
            };
            if !rest.is_empty() || flags != 0 {
                // Only standard flags == 0 applies to composite ML-DSA-87 + P-384.
                return vec![SSH_AGENT_FAILURE];
            }

            let Ok(info) = dev.get_info() else {
                return vec![SSH_AGENT_FAILURE];
            };
            let mut target_slot = None;
            for slot in 0..info.max_slots.min(MAX_SLOTS) {
                if (info.occupied_bitmap & (1 << slot)) == 0 {
                    continue;
                }
                if let Ok((gen_key, _)) = dev.get_public_key(slot) {
                    if let Ok(pk_blob) = gen_key.ssh_pubkey_blob() {
                        if pk_blob.as_slice() == key_blob {
                            target_slot = Some(slot);
                            break;
                        }
                    }
                }
            }
            let Some(slot) = target_slot else {
                return vec![SSH_AGENT_FAILURE];
            };

            if let Err(err) = dev.ensure_pin_verified(pin) {
                eprintln!("[nk3-compsig-agent] PIN verification failed: {err}");
                return vec![SSH_AGENT_FAILURE];
            }

            // SSH composite signatures (draft-ietf-sshm-composite-sigs-01) always use empty ctx.
            match dev.sign_message(slot, b"", data) {
                Ok((raw_sig, _counter)) => match encode_raw_sig_to_ssh(&raw_sig) {
                    Ok(ssh_sig) => {
                        let mut out = Vec::with_capacity(1 + 4 + ssh_sig.len());
                        out.push(SSH_AGENT_SIGN_RESPONSE);
                        put_ssh_string(&mut out, &ssh_sig);
                        out
                    }
                    Err(e) => {
                        eprintln!("[nk3-compsig-agent] SSH signature encoding failed: {e}");
                        vec![SSH_AGENT_FAILURE]
                    }
                },
                Err(AgentError::Device(ProtoError::TouchDenied | ProtoError::TouchTimeout, _)) => {
                    eprintln!("[nk3-compsig-agent] Signing rejected: user presence not confirmed");
                    vec![SSH_AGENT_FAILURE]
                }
                Err(err) => {
                    eprintln!("[nk3-compsig-agent] Signing failed: {err}");
                    vec![SSH_AGENT_FAILURE]
                }
            }
        }
        _ => vec![SSH_AGENT_FAILURE],
    }
}

pub fn serve_socket<T: CompsigTransport>(
    socket_path: &Path,
    device: Arc<Mutex<CompsigDevice<T>>>,
    pin: Option<String>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), AgentError> {
    if socket_path.exists() {
        fs::remove_file(socket_path)?;
    }
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                loop {
                    match read_frame(&mut stream) {
                        Ok(Some(msg)) => {
                            let reply = {
                                let mut guard = device.lock().unwrap();
                                handle_agent_message(&mut guard, pin.as_deref(), &msg)
                            };
                            if write_frame(&mut stream, &reply).is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(AgentError::Io(e)),
        }
    }
    let _ = fs::remove_file(socket_path);
    Ok(())
}
