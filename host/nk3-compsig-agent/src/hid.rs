use std::time::{Duration, Instant};

use hidapi::{HidApi, HidDevice};
use rand_core::{OsRng, RngCore};

use crate::protocol::{AgentError, CompsigTransport};

pub const NK3_VID: u16 = 0x20A0;
pub const NK3_PID: u16 = 0x42B2;
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;

const CTAPHID_PACKET_SIZE: usize = 64;
const CTAPHID_BROADCAST_CID: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];
const CTAPHID_CMD_INIT: u8 = 0x86;
const CTAPHID_CMD_KEEPALIVE: u8 = 0xBB;
const CTAPHID_CMD_ERROR: u8 = 0xBF;
const CTAPHID_CMD_COMPSIG: u8 = 0x80 | 0x73;

pub struct HidCompsigTransport {
    dev: HidDevice,
    cid: [u8; 4],
    timeout: Duration,
}

impl HidCompsigTransport {
    pub fn open(vid: u16, pid: u16, timeout: Duration) -> Result<Self, AgentError> {
        let api = HidApi::new().map_err(|e| AgentError::Transport(format!("hidapi init: {e}")))?;
        let mut matched_path = None;
        for info in api.device_list() {
            if info.vendor_id() == vid
                && info.product_id() == pid
                && info.usage_page() == FIDO_USAGE_PAGE
            {
                matched_path = Some(info.path().to_owned());
                break;
            }
        }
        let path = matched_path.ok_or_else(|| {
            AgentError::Transport(format!(
                "no Nitrokey 3 CTAPHID device found (vid={vid:#06x}, pid={pid:#06x}, usage_page={FIDO_USAGE_PAGE:#06x})"
            ))
        })?;
        let dev = api
            .open_path(&path)
            .map_err(|e| AgentError::Transport(format!("open HID device: {e}")))?;

        let mut transport = Self {
            dev,
            cid: CTAPHID_BROADCAST_CID,
            timeout,
        };
        transport.ctaphid_init()?;
        Ok(transport)
    }

    fn write_packet(&self, pkt: &[u8; CTAPHID_PACKET_SIZE]) -> Result<(), AgentError> {
        let mut report = [0u8; CTAPHID_PACKET_SIZE + 1];
        report[0] = 0x00; // HID report ID 0
        report[1..].copy_from_slice(pkt);
        let n = self
            .dev
            .write(&report)
            .map_err(|e| AgentError::Transport(format!("HID write: {e}")))?;
        if n < CTAPHID_PACKET_SIZE {
            return Err(AgentError::Transport(format!("short HID write: {n}")));
        }
        Ok(())
    }

    fn read_packet(&self, timeout_ms: i32) -> Result<[u8; CTAPHID_PACKET_SIZE], AgentError> {
        let mut buf = [0u8; CTAPHID_PACKET_SIZE];
        let n = self
            .dev
            .read_timeout(&mut buf, timeout_ms)
            .map_err(|e| AgentError::Transport(format!("HID read: {e}")))?;
        if n == 0 {
            return Err(AgentError::Transport("HID read timed out".to_string()));
        }
        if n != CTAPHID_PACKET_SIZE {
            return Err(AgentError::Transport(format!("unexpected HID packet len: {n}")));
        }
        Ok(buf)
    }

    fn send_message(&self, cid: [u8; 4], cmd: u8, payload: &[u8]) -> Result<(), AgentError> {
        if payload.len() > 7609 {
            return Err(AgentError::Transport("CTAPHID payload exceeds 7609 bytes".into()));
        }
        let mut pkt = [0u8; CTAPHID_PACKET_SIZE];
        pkt[0..4].copy_from_slice(&cid);
        pkt[4] = cmd;
        let len_u16 = payload.len() as u16;
        pkt[5..7].copy_from_slice(&len_u16.to_be_bytes());
        let first = payload.len().min(57);
        pkt[7..7 + first].copy_from_slice(&payload[..first]);
        self.write_packet(&pkt)?;

        let mut offset = first;
        let mut seq = 0u8;
        while offset < payload.len() {
            if seq > 127 {
                return Err(AgentError::Transport("CTAPHID sequence overflow".into()));
            }
            let mut cont = [0u8; CTAPHID_PACKET_SIZE];
            cont[0..4].copy_from_slice(&cid);
            cont[4] = seq;
            let n = (payload.len() - offset).min(59);
            cont[5..5 + n].copy_from_slice(&payload[offset..offset + n]);
            self.write_packet(&cont)?;
            offset += n;
            seq += 1;
        }
        Ok(())
    }

    fn recv_message(&self, expected_cid: [u8; 4], expected_cmd: u8) -> Result<Vec<u8>, AgentError> {
        let deadline = Instant::now() + self.timeout;
        let mut noticed_up = false;

        let init_pkt = loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(AgentError::Transport("timed out waiting for CTAPHID response".into()));
            }
            let pkt = self.read_packet(rem.as_millis().min(500) as i32)?;
            if pkt[0..4] != expected_cid {
                continue;
            }
            let cmd = pkt[4];
            if cmd == CTAPHID_CMD_KEEPALIVE {
                let status = pkt[7];
                if status == 0x02 && !noticed_up {
                    eprintln!("[nk3-compsig] Waiting for user touch on Nitrokey 3...");
                    noticed_up = true;
                }
                continue;
            }
            if cmd == CTAPHID_CMD_ERROR {
                return Err(AgentError::Transport(format!("CTAPHID error: {:#04x}", pkt[7])));
            }
            if cmd != expected_cmd {
                return Err(AgentError::Transport(format!(
                    "unexpected CTAPHID cmd {cmd:#04x}, expected {expected_cmd:#04x}"
                )));
            }
            break pkt;
        };

        let total_len = usize::from(u16::from_be_bytes([init_pkt[5], init_pkt[6]]));
        let mut out = Vec::with_capacity(total_len);
        let first = total_len.min(57);
        out.extend_from_slice(&init_pkt[7..7 + first]);

        let mut expected_seq = 0u8;
        while out.len() < total_len {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(AgentError::Transport("timed out reading CTAPHID continuation".into()));
            }
            let pkt = self.read_packet(rem.as_millis().min(500) as i32)?;
            if pkt[0..4] != expected_cid {
                continue;
            }
            if pkt[4] == CTAPHID_CMD_KEEPALIVE {
                continue;
            }
            if pkt[4] != expected_seq {
                return Err(AgentError::Transport(format!(
                    "CTAPHID seq mismatch: got {}, expected {}",
                    pkt[4], expected_seq
                )));
            }
            let need = (total_len - out.len()).min(59);
            out.extend_from_slice(&pkt[5..5 + need]);
            expected_seq = expected_seq.wrapping_add(1);
        }
        Ok(out)
    }

    fn ctaphid_init(&mut self) -> Result<(), AgentError> {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        self.send_message(CTAPHID_BROADCAST_CID, CTAPHID_CMD_INIT, &nonce)?;
        let rep = self.recv_message(CTAPHID_BROADCAST_CID, CTAPHID_CMD_INIT)?;
        if rep.len() < 17 || rep[..8] != nonce {
            return Err(AgentError::Transport("invalid CTAPHID INIT response".into()));
        }
        self.cid.copy_from_slice(&rep[8..12]);
        Ok(())
    }
}

impl CompsigTransport for HidCompsigTransport {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, AgentError> {
        self.send_message(self.cid, CTAPHID_CMD_COMPSIG, request)?;
        self.recv_message(self.cid, CTAPHID_CMD_COMPSIG)
    }
}
