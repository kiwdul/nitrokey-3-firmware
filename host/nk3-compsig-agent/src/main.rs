use std::{
    path::PathBuf,
    process::ExitCode,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use clap::{Parser, Subcommand, ValueEnum};
use composite_mldsa_p384::composite_pk_sha256;
use nk3_compsig_agent::{
    agent::serve_socket,
    hid::{HidCompsigTransport, NK3_PID, NK3_VID},
    protocol::{AgentError, CompsigDevice, CompsigTransport},
    sim::{SimCompsigTransport, SimTouchMode},
};
use trussed_composite::slot_flags;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TouchModeArg {
    Approve,
    Timeout,
}

#[derive(Parser)]
#[command(
    name = "nk3-compsig-agent",
    about = "Experimental host CLI and OpenSSH ssh-agent for Nitrokey 3 ML-DSA-87 + ECDSA P-384 composite keys (ssh-mldsa87-p384)"
)]
struct Cli {
    /// Use persistent Trussed simulator directory instead of physical USB HID device
    #[arg(long, value_name = "DIR")]
    sim: Option<PathBuf>,

    /// Simulator touch confirmation behavior
    #[arg(long, value_enum, default_value_t = TouchModeArg::Approve)]
    sim_touch: TouchModeArg,

    /// USB vendor ID for physical Nitrokey 3
    #[arg(long, default_value_t = NK3_VID)]
    vid: u16,

    /// USB product ID for physical Nitrokey 3
    #[arg(long, default_value_t = NK3_PID)]
    pid: u16,

    /// User PIN (can also be set via NK3_COMPSIG_PIN)
    #[arg(long, env = "NK3_COMPSIG_PIN")]
    pin: Option<String>,

    /// Composite key slot (0..3)
    #[arg(long, default_value_t = 0)]
    slot: u8,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print experimental composite-app device info and slot status
    Info,
    /// Generate a new on-device composite keypair in --slot and print OpenSSH public key line
    Keygen {
        #[arg(long)]
        no_touch: bool,
        #[arg(long)]
        require_pin: bool,
        #[arg(long)]
        allow_ctx: bool,
        #[arg(long, default_value = "nk3-compsig")]
        comment: String,
    },
    /// Export the OpenSSH authorized_keys line for --slot
    Pubkey {
        #[arg(long, default_value = "nk3-compsig")]
        comment: String,
    },
    /// Delete the key in --slot (requires user touch and PIN if configured)
    Delete,
    /// Manage composite-app User PIN
    Pin {
        #[command(subcommand)]
        action: PinCmd,
    },
    /// Wipe all composite slots and PINs (requires user touch)
    ResetAll,
    /// Run OpenSSH ssh-agent on a Unix domain socket for ssh-mldsa87-p384
    Agent {
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
    },
}

#[derive(Subcommand)]
enum PinCmd {
    Set { new_pin: String },
    Verify { pin: String },
    Change { old_pin: String, new_pin: String },
    Delete { pin: String },
}

enum AnyTransport {
    Hid(HidCompsigTransport),
    Sim(SimCompsigTransport),
}

impl CompsigTransport for AnyTransport {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, AgentError> {
        match self {
            Self::Hid(h) => h.exchange(request),
            Self::Sim(s) => s.exchange(request),
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn run(cli: Cli) -> Result<(), AgentError> {
    let transport = match cli.sim {
        Some(dir) => {
            let mode = match cli.sim_touch {
                TouchModeArg::Approve => SimTouchMode::Approve,
                TouchModeArg::Timeout => SimTouchMode::Timeout,
            };
            AnyTransport::Sim(SimCompsigTransport::open(&dir, mode)?)
        }
        None => AnyTransport::Hid(HidCompsigTransport::open(
            cli.vid,
            cli.pid,
            Duration::from_secs(45),
        )?),
    };
    let mut dev = CompsigDevice::new(transport);

    match cli.cmd {
        Cmd::Info => {
            let info = dev.get_info()?;
            println!(
                "protocol=v{} max_slots={} p384_backend={:?} occupied_bitmap=0x{:02x} pin_configured={} pin_retries={} pin_verified={} max_chunk={} max_ctx={}",
                info.protocol_version,
                info.max_slots,
                info.p384_backend,
                info.occupied_bitmap,
                info.pin_configured,
                info.pin_retries,
                info.pin_verified,
                info.max_chunk,
                info.max_ctx,
            );
            for slot in 0..info.max_slots {
                let s = dev.get_slot_info(slot)?;
                if s.occupied {
                    println!(
                        "slot[{slot}]: occupied alg={} backend={:?} flags=0x{:02x} sign_counter={} pk_sha256={}",
                        s.alg,
                        s.p384_backend,
                        s.flags,
                        s.sign_counter,
                        hex_lower(&s.pk_sha256)
                    );
                } else {
                    println!("slot[{slot}]: empty");
                }
            }
        }
        Cmd::Keygen {
            no_touch,
            require_pin,
            allow_ctx,
            comment,
        } => {
            dev.ensure_pin_verified(cli.pin.as_deref())?;
            let mut flags = 0u8;
            if !no_touch {
                flags |= slot_flags::REQUIRE_TOUCH;
            }
            if require_pin {
                flags |= slot_flags::REQUIRE_PIN;
            }
            if !allow_ctx {
                flags |= slot_flags::SSH_EMPTY_CTX_ONLY;
            }
            let gen = dev.generate_key(cli.slot, flags)?;
            let line = gen.authorized_keys_line(&comment)?;
            let mldsa_pk: &[u8; 2592] = gen.raw_pk[..2592].try_into().unwrap();
            let p384_pk: &[u8; 97] = gen.raw_pk[2592..].try_into().unwrap();
            debug_assert_eq!(gen.pk_sha256, composite_pk_sha256(mldsa_pk, p384_pk));
            println!("{line}");
        }
        Cmd::Pubkey { comment } => {
            let (gen, _slot_info) = dev.get_public_key(cli.slot)?;
            println!("{}", gen.authorized_keys_line(&comment)?);
        }
        Cmd::Delete => {
            dev.ensure_pin_verified(cli.pin.as_deref())?;
            let deleted = dev.delete_key(cli.slot)?;
            println!("slot {} deleted={deleted}", cli.slot);
        }
        Cmd::Pin { action } => match action {
            PinCmd::Set { new_pin } => {
                let retries = dev.pin_set(new_pin.as_bytes())?;
                println!("PIN configured (retries={retries})");
            }
            PinCmd::Verify { pin } => {
                let retries = dev.pin_verify(pin.as_bytes())?;
                println!("PIN verified (retries={retries})");
            }
            PinCmd::Change { old_pin, new_pin } => {
                let retries = dev.pin_change(old_pin.as_bytes(), new_pin.as_bytes())?;
                println!("PIN changed (retries={retries})");
            }
            PinCmd::Delete { pin } => {
                dev.pin_delete(pin.as_bytes())?;
                println!("PIN deleted");
            }
        },
        Cmd::ResetAll => {
            let count = dev.reset_all()?;
            println!("reset complete (deleted_slots={count})");
        }
        Cmd::Agent { socket } => {
            if let Some(ref p) = cli.pin {
                dev.ensure_pin_verified(Some(p))?;
            }
            let shutdown = Arc::new(AtomicBool::new(false));
            let shared = Arc::new(Mutex::new(dev));
            eprintln!("nk3-compsig-agent listening on {}", socket.display());
            serve_socket(&socket, shared, cli.pin, shutdown)?;
            // unreachable unless shutdown flag becomes true
            let _ = Ordering::SeqCst;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
