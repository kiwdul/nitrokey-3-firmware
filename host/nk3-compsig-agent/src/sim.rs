use core::sync::atomic::{AtomicU8, Ordering};
use std::{
    fs,
    path::Path,
    sync::{mpsc, Arc},
    thread::{self, JoinHandle},
    time::Duration,
};

use composite_app::{ctaphid::CTAPHID_VENDOR_COMPSIG, CompositeApp};
use ctaphid_app::{App as CtaphidApp, Command};
use heapless_bytes::Bytes;
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, SeedableRng};
use trussed::{
    backend::BackendId,
    platform::{self, UserInterface},
    serde_extensions::{ExtensionDispatch, ExtensionId, ExtensionImpl as _},
    service::ServiceResources,
    types::Context,
    virt::{self, Runner, StorageConfig, StoreConfig, UptimeOffset},
};
use trussed_auth::AuthExtension;
use trussed_auth_backend::{AuthBackend, AuthContext, FilesystemLayout};
use trussed_composite::{
    backend::{CompositeBackend, CompositeContext, CoreP384Provider},
    CompositeExtension,
};
use trussed_core::{
    api::{reply, request},
    serde_extensions::Extension as _,
    types::{consent::Level, Location},
    Error, InterruptFlag,
};

use crate::protocol::{AgentError, CompsigTransport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SimTouchMode {
    Approve = 0,
    Timeout = 1,
}

#[derive(Clone, Copy)]
enum SimBackendId {
    Composite,
    Auth,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum SimExtensionId {
    Auth = 0,
    Composite = 9,
}

impl From<SimExtensionId> for u8 {
    fn from(value: SimExtensionId) -> Self {
        value as u8
    }
}

impl TryFrom<u8> for SimExtensionId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Auth),
            9 => Ok(Self::Composite),
            _ => Err(Error::RequestNotAvailable),
        }
    }
}

#[derive(Default)]
struct SimDispatchContext {
    auth: AuthContext,
    _composite: CompositeContext,
}

struct SimDispatch {
    auth: AuthBackend,
    composite: CompositeBackend,
}

impl Default for SimDispatch {
    fn default() -> Self {
        Self {
            auth: AuthBackend::new(Location::Internal, FilesystemLayout::V1),
            composite: CompositeBackend::new(),
        }
    }
}

impl ExtensionId<AuthExtension> for SimDispatch {
    type Id = SimExtensionId;
    const ID: Self::Id = SimExtensionId::Auth;
}

impl ExtensionId<CompositeExtension> for SimDispatch {
    type Id = SimExtensionId;
    const ID: Self::Id = SimExtensionId::Composite;
}

impl ExtensionDispatch for SimDispatch {
    type BackendId = SimBackendId;
    type Context = SimDispatchContext;
    type ExtensionId = SimExtensionId;

    fn extension_request<P: platform::Platform>(
        &mut self,
        backend: &Self::BackendId,
        extension: &Self::ExtensionId,
        ctx: &mut Context<Self::Context>,
        request: &request::SerdeExtension,
        resources: &mut ServiceResources<P>,
    ) -> Result<reply::SerdeExtension, Error> {
        match (backend, extension) {
            (SimBackendId::Auth, SimExtensionId::Auth) => self.auth.extension_request_serialized(
                &mut ctx.core,
                &mut ctx.backends.auth,
                request,
                resources,
            ),
            (SimBackendId::Composite, SimExtensionId::Composite) => {
                let req = CompositeExtension::deserialize_request(request)?;
                let rep = self.composite.handle_request(
                    &mut ctx.core,
                    &req,
                    resources,
                    &mut CoreP384Provider,
                )?;
                CompositeExtension::serialize_reply(&rep)
            }
            _ => Err(Error::RequestNotAvailable),
        }
    }
}

struct SimPlatform<'a> {
    rng: ChaCha20Rng,
    store: virt::Store<'a>,
    ui: virt::UserInterface,
}

impl<'a> platform::Platform for SimPlatform<'a> {
    type R = ChaCha20Rng;
    type S = virt::Store<'a>;
    type UI = virt::UserInterface;

    fn rng(&mut self) -> &mut Self::R {
        &mut self.rng
    }

    fn store(&self) -> Self::S {
        self.store
    }

    fn user_interface(&mut self) -> &mut Self::UI {
        &mut self.ui
    }
}

struct SimUi {
    mode: Arc<AtomicU8>,
    uptime_offset: UptimeOffset,
}

impl UserInterface for SimUi {
    fn check_user_presence(&mut self) -> Level {
        match self.mode.load(Ordering::SeqCst) {
            0 => Level::Normal,
            _ => {
                self.uptime_offset.add(Duration::from_secs(31));
                Level::None
            }
        }
    }
}

const BACKENDS: &[BackendId<SimBackendId>] = &[
    BackendId::Custom(SimBackendId::Composite),
    BackendId::Custom(SimBackendId::Auth),
    BackendId::Core,
];

struct SimMsg {
    req: Vec<u8>,
    reply_tx: mpsc::Sender<Result<Vec<u8>, AgentError>>,
}

pub struct SimCompsigTransport {
    tx: Option<mpsc::Sender<SimMsg>>,
    handle: Option<JoinHandle<()>>,
    touch_mode: Arc<AtomicU8>,
}

impl SimCompsigTransport {
    pub fn open(state_dir: &Path, mode: SimTouchMode) -> Result<Self, AgentError> {
        fs::create_dir_all(state_dir)?;
        let internal_path = state_dir.join("internal.bin");
        let touch_mode = Arc::new(AtomicU8::new(mode as u8));
        let touch_ui = Arc::clone(&touch_mode);

        let (tx, rx) = mpsc::channel::<SimMsg>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();

        let handle = thread::spawn(move || {
            let mut store_cfg = StoreConfig {
                internal: StorageConfig::filesystem(internal_path),
                external: StorageConfig::ram(),
                volatile: StorageConfig::ram(),
            };
            let rng = match ChaCha20Rng::from_rng(OsRng) {
                Ok(r) => r,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("OsRng init failed: {e}")));
                    return;
                }
            };
            let mut ui = virt::UserInterface::new();
            let uptime_offset = ui.uptime_offset();
            ui.set_inner(Box::new(SimUi {
                mode: touch_ui,
                uptime_offset,
            }));

            store_cfg.with_store(|store| {
                let platform = SimPlatform { rng, store, ui };
                let channel = trussed::pipe::TrussedChannel::new();
                let mut runner = Runner::new();
                let (requester, responder) = channel.split().unwrap();
                runner.add_endpoint(responder, "compsig", BACKENDS);
                let interrupt: &'static InterruptFlag = Box::leak(Box::new(InterruptFlag::new()));
                let client: virt::Client<'_, SimDispatch> =
                    virt::Client::new(requester, runner.syscall(), Some(interrupt));
                runner.run(platform, SimDispatch::default(), || {
                    let mut app = CompositeApp::new(client, Some(interrupt));
                    let _ = ready_tx.send(Ok(()));
                    while let Ok(msg) = rx.recv() {
                        let mut resp_buf = Bytes::<3072>::new();
                        let res = CtaphidApp::call(
                            &mut app,
                            Command::Vendor(CTAPHID_VENDOR_COMPSIG),
                            &msg.req,
                            resp_buf.as_mut_view(),
                        )
                        .map(|()| resp_buf.to_vec())
                        .map_err(|e| AgentError::Transport(format!("sim CTAPHID error: {e:?}")));
                        let _ = msg.reply_tx.send(res);
                    }
                });
            });
        });

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                tx: Some(tx),
                handle: Some(handle),
                touch_mode,
            }),
            Ok(Err(msg)) => Err(AgentError::Transport(msg)),
            Err(e) => Err(AgentError::Transport(format!("sim thread startup failed: {e}"))),
        }
    }

    pub fn set_touch_mode(&self, mode: SimTouchMode) {
        self.touch_mode.store(mode as u8, Ordering::SeqCst);
    }
}

impl Drop for SimCompsigTransport {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl CompsigTransport for SimCompsigTransport {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, AgentError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| AgentError::Transport("sim transport closed".into()))?;
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send(SimMsg {
            req: request.to_vec(),
            reply_tx,
        })
        .map_err(|_| AgentError::Transport("sim worker stopped".into()))?;
        reply_rx
            .recv()
            .map_err(|_| AgentError::Transport("sim worker disconnected".into()))?
    }
}
