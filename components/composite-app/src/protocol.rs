use iso7816::Status;

/// Experimental composite-signature application protocol version.
pub const PROTOCOL_VERSION: u8 = 0x01;

/// ISO 7816-4 AID: Nitrokey RID (`A000000847`) + experimental composite-sig PIX (`02000001`).
pub const COMPOSITE_AID_BYTES: [u8; 9] = [0xA0, 0x00, 0x00, 0x08, 0x47, 0x02, 0x00, 0x00, 0x01];

/// Maximum single request/response chunk size carried over CTAPHID `0x73` or extended APDU.
/// (CTAPHID dispatch buffer is 3072 B; APDU dispatch buffer is 3072/7609 B.)
pub const MAX_HOST_CHUNK_LEN: usize = 2048;

/// Maximum User PIN length supported (`trussed-auth` short data limit = 64 B).
pub const MAX_PIN_LEN: usize = trussed_auth::MAX_PIN_LENGTH;
/// Minimum User PIN length enforced by this application.
pub const MIN_PIN_LEN: usize = 6;
/// Initial PIN retry limit.
pub const DEFAULT_PIN_RETRIES: u8 = 8;

/// Touch confirmation timeout requested from Trussed UI (ms).
pub const TOUCH_TIMEOUT_MS: u32 = 30_000;

/// Experimental protocol opcodes (shared across CTAPHID `0x73` and ISO 7816 `INS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Opcode {
    GetInfo = 0x01,
    GetSlotInfo = 0x02,
    GenerateKey = 0x03,
    GetPublicKey = 0x04,
    SignInit = 0x05,
    SignUpdate = 0x06,
    SignFinish = 0x07,
    ReadOutput = 0x08,
    DeleteKey = 0x09,
    Abort = 0x0A,
    PinSet = 0x0B,
    PinVerify = 0x0C,
    PinChange = 0x0D,
    PinDelete = 0x0E,
    ResetAll = 0x0F,
}

impl TryFrom<u8> for Opcode {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::GetInfo),
            0x02 => Ok(Self::GetSlotInfo),
            0x03 => Ok(Self::GenerateKey),
            0x04 => Ok(Self::GetPublicKey),
            0x05 => Ok(Self::SignInit),
            0x06 => Ok(Self::SignUpdate),
            0x07 => Ok(Self::SignFinish),
            0x08 => Ok(Self::ReadOutput),
            0x09 => Ok(Self::DeleteKey),
            0x0A => Ok(Self::Abort),
            0x0B => Ok(Self::PinSet),
            0x0C => Ok(Self::PinVerify),
            0x0D => Ok(Self::PinChange),
            0x0E => Ok(Self::PinDelete),
            0x0F => Ok(Self::ResetAll),
            _ => Err(ProtoError::UnknownOpcode),
        }
    }
}

/// Wire status code returned as byte `0` of CTAPHID `0x73` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtoError {
    InvalidLen = 0x01,
    InvalidVersion = 0x02,
    UnknownOpcode = 0x03,
    InvalidParam = 0x04,
    SlotEmpty = 0x05,
    SlotOccupied = 0x06,
    PinRequired = 0x07,
    PinInvalid = 0x08,
    PinBlocked = 0x09,
    TouchDenied = 0x0A,
    TouchTimeout = 0x0B,
    BusySession = 0x0C,
    InvalidSession = 0x0D,
    InternalError = 0x0E,
    NotSupported = 0x0F,
}

pub const STATUS_OK: u8 = 0x00;

impl ProtoError {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn to_iso7816(self) -> Status {
        match self {
            Self::InvalidLen => Status::WrongLength,
            Self::InvalidVersion => Status::IncorrectP1OrP2Parameter,
            Self::UnknownOpcode => Status::InstructionNotSupportedOrInvalid,
            Self::InvalidParam => Status::IncorrectDataParameter,
            Self::SlotEmpty => Status::KeyReferenceNotFound,
            Self::SlotOccupied => Status::FileAlreadyExists,
            Self::PinRequired => Status::SecurityStatusNotSatisfied,
            Self::PinInvalid => Status::VerificationFailed,
            Self::PinBlocked => Status::OperationBlocked,
            Self::TouchDenied | Self::TouchTimeout | Self::BusySession => {
                Status::ConditionsOfUseNotSatisfied
            }
            Self::InvalidSession => Status::ReferenceDataNotUsable,
            Self::InternalError => Status::UnspecifiedNonpersistentExecutionError,
            Self::NotSupported => Status::FunctionNotSupported,
        }
    }
}

/// Trait abstracting over CTAPHID `BytesView` and APDU `VecView<u8>` response buffers.
pub trait OutBuf {
    fn cap(&self) -> usize;
    fn cur_len(&self) -> usize;
    fn push_byte(&mut self, b: u8) -> Result<(), ProtoError>;
    fn extend_bytes(&mut self, data: &[u8]) -> Result<(), ProtoError>;
    fn set_byte(&mut self, idx: usize, b: u8);
}

impl OutBuf for heapless_bytes::BytesView {
    fn cap(&self) -> usize {
        self.capacity()
    }
    fn cur_len(&self) -> usize {
        self.len()
    }
    fn push_byte(&mut self, b: u8) -> Result<(), ProtoError> {
        self.push(b).map_err(|_| ProtoError::InvalidLen)
    }
    fn extend_bytes(&mut self, data: &[u8]) -> Result<(), ProtoError> {
        self.extend_from_slice(data)
            .map_err(|_| ProtoError::InvalidLen)
    }
    fn set_byte(&mut self, idx: usize, b: u8) {
        self[idx] = b;
    }
}

impl OutBuf for heapless::VecView<u8> {
    fn cap(&self) -> usize {
        self.capacity()
    }
    fn cur_len(&self) -> usize {
        self.len()
    }
    fn push_byte(&mut self, b: u8) -> Result<(), ProtoError> {
        self.push(b).map_err(|_| ProtoError::InvalidLen)
    }
    fn extend_bytes(&mut self, data: &[u8]) -> Result<(), ProtoError> {
        self.extend_from_slice(data)
            .map_err(|_| ProtoError::InvalidLen)
    }
    fn set_byte(&mut self, idx: usize, b: u8) {
        self[idx] = b;
    }
}
