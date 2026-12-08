use std::{
    fs,
    io::{Read as _, Write as _},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use composite_mldsa_p384::ssh::verify_ssh_signature;
use nk3_compsig_agent::{
    agent::{handle_agent_message, serve_socket},
    protocol::CompsigDevice,
    sim::{SimCompsigTransport, SimTouchMode},
};
use trussed_composite::slot_flags;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = PathBuf::from(format!("/tmp/nk3cs-{tag}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn agent_rpc(stream: &mut UnixStream, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).unwrap();
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();

    let mut rlen_buf = [0u8; 4];
    stream.read_exact(&mut rlen_buf).unwrap();
    let rlen = u32::from_be_bytes(rlen_buf) as usize;
    let mut reply = vec![0u8; rlen];
    stream.read_exact(&mut reply).unwrap();
    reply
}

#[test]
fn persistent_sim_and_live_agent_socket() {
    let dir = temp_dir("persist-agent");
    let pk_blob_slot0: Vec<u8>;

    // 1. Keygen in session 1 (persisted to LittleFS internal.bin).
    {
        let sim = SimCompsigTransport::open(&dir, SimTouchMode::Approve).unwrap();
        let mut dev = CompsigDevice::new(sim);
        let gen = dev
            .generate_key(0, slot_flags::REQUIRE_TOUCH | slot_flags::SSH_EMPTY_CTX_ONLY)
            .unwrap();
        pk_blob_slot0 = gen.ssh_pubkey_blob().unwrap();

        // Slot 1 keygen uses genuine OS entropy -> distinct keypair.
        let gen1 = dev
            .generate_key(1, slot_flags::REQUIRE_TOUCH | slot_flags::SSH_EMPTY_CTX_ONLY)
            .unwrap();
        assert_ne!(gen.raw_pk, gen1.raw_pk);
    }

    // 2. Reopen in session 2, start real Unix ssh-agent server, authenticate a challenge.
    let sim = SimCompsigTransport::open(&dir, SimTouchMode::Approve).unwrap();
    let sim_ctrl = &sim as *const SimCompsigTransport;
    let mut dev = CompsigDevice::new(sim);
    let (pk_reloaded, _) = dev.get_public_key(0).unwrap();
    assert_eq!(pk_reloaded.ssh_pubkey_blob().unwrap(), pk_blob_slot0);

    let sock_path = dir.join("agent.sock");
    let sock_srv = sock_path.clone();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let shared = Arc::new(Mutex::new(dev));
    let shared_srv = Arc::clone(&shared);

    let srv = thread::spawn(move || {
        serve_socket(&sock_srv, shared_srv, None, shutdown_srv).unwrap();
    });

    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut stream = UnixStream::connect(&sock_path).unwrap();

    // REQUEST_IDENTITIES (11)
    let id_rep = agent_rpc(&mut stream, &[11]);
    assert_eq!(id_rep[0], 12); // SSH_AGENT_IDENTITIES_ANSWER
    let count = u32::from_be_bytes(id_rep[1..5].try_into().unwrap());
    assert_eq!(count, 2);

    // SIGN_REQUEST (13) for slot 0
    let challenge = b"SSH2_USERAUTH_CHALLENGE_PAYLOAD_EXAMPLE";
    let mut sign_req = vec![13];
    sign_req.extend_from_slice(&(pk_blob_slot0.len() as u32).to_be_bytes());
    sign_req.extend_from_slice(&pk_blob_slot0);
    sign_req.extend_from_slice(&(challenge.len() as u32).to_be_bytes());
    sign_req.extend_from_slice(challenge);
    sign_req.extend_from_slice(&0u32.to_be_bytes()); // flags = 0

    let sign_rep = agent_rpc(&mut stream, &sign_req);
    assert_eq!(sign_rep[0], 14); // SSH_AGENT_SIGN_RESPONSE
    let sig_len = u32::from_be_bytes(sign_rep[1..5].try_into().unwrap()) as usize;
    let ssh_sig_blob = &sign_rep[5..5 + sig_len];
    assert!(verify_ssh_signature(&pk_blob_slot0, challenge, ssh_sig_blob));

    // Reject unknown public key cleanly.
    let mut bad_key = pk_blob_slot0.clone();
    bad_key[30] ^= 0x01;
    let mut bad_req = vec![13];
    bad_req.extend_from_slice(&(bad_key.len() as u32).to_be_bytes());
    bad_req.extend_from_slice(&bad_key);
    bad_req.extend_from_slice(&(challenge.len() as u32).to_be_bytes());
    bad_req.extend_from_slice(challenge);
    bad_req.extend_from_slice(&0u32.to_be_bytes());
    let bad_rep = agent_rpc(&mut stream, &bad_req);
    assert_eq!(bad_rep, vec![5]); // SSH_AGENT_FAILURE

    // Touch timeout simulation rejects SIGN_REQUEST with SSH_AGENT_FAILURE.
    // Safety: we only call `set_touch_mode` using `&SimCompsigTransport` (AtomicU8) while `shared` holds it alive.
    let _ = sim_ctrl;
    shutdown.store(true, Ordering::SeqCst);
    srv.join().unwrap();

    // Test touch timeout + PIN directly through `handle_agent_message`.
    let sim2 = SimCompsigTransport::open(&dir, SimTouchMode::Timeout).unwrap();
    let mut dev2 = CompsigDevice::new(sim2);
    let timeout_rep = handle_agent_message(&mut dev2, None, &sign_req);
    assert_eq!(timeout_rep, vec![5]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn agent_pin_enforcement() {
    let dir = temp_dir("pin-agent");
    let sim = SimCompsigTransport::open(&dir, SimTouchMode::Approve).unwrap();
    let mut dev = CompsigDevice::new(sim);
    dev.pin_set(b"123456").unwrap();
    let gen = dev
        .generate_key(
            0,
            slot_flags::REQUIRE_TOUCH | slot_flags::REQUIRE_PIN | slot_flags::SSH_EMPTY_CTX_ONLY,
        )
        .unwrap();
    let pk_blob = gen.ssh_pubkey_blob().unwrap();
    drop(dev);

    // Reopen fresh session (pin_verified == false).
    let sim = SimCompsigTransport::open(&dir, SimTouchMode::Approve).unwrap();
    let mut dev = CompsigDevice::new(sim);

    let mut sign_req = vec![13];
    sign_req.extend_from_slice(&(pk_blob.len() as u32).to_be_bytes());
    sign_req.extend_from_slice(&pk_blob);
    sign_req.extend_from_slice(&(4u32).to_be_bytes());
    sign_req.extend_from_slice(b"test");
    sign_req.extend_from_slice(&0u32.to_be_bytes());

    // Without PIN -> rejected.
    assert_eq!(handle_agent_message(&mut dev, None, &sign_req), vec![5]);
    // With wrong PIN -> rejected.
    assert_eq!(handle_agent_message(&mut dev, Some("000000"), &sign_req), vec![5]);
    // With correct PIN -> succeeds and verifies.
    let ok_rep = handle_agent_message(&mut dev, Some("123456"), &sign_req);
    assert_eq!(ok_rep[0], 14);
    let sig_len = u32::from_be_bytes(ok_rep[1..5].try_into().unwrap()) as usize;
    assert!(verify_ssh_signature(&pk_blob, b"test", &ok_rep[5..5 + sig_len]));

    let _ = fs::remove_dir_all(&dir);
}
