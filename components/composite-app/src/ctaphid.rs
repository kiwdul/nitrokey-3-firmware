use ctaphid_app::{App as CtaphidApp, Command, Error as CtaphidError, VendorCommand};
use heapless_bytes::BytesView;
use trussed_auth::AuthClient;
use trussed_composite::CompositeClient;
use trussed_core::{InterruptFlag, UiClient};

use crate::{
    protocol::{Opcode, OutBuf, ProtoError, PROTOCOL_VERSION, STATUS_OK},
    CompositeApp,
};

pub const CTAPHID_VENDOR_COMPSIG: VendorCommand = VendorCommand::H73;

const COMMANDS: &[Command] = &[Command::Vendor(CTAPHID_VENDOR_COMPSIG)];

impl<'interrupt, C> CtaphidApp<'interrupt> for CompositeApp<C>
where
    C: CompositeClient + AuthClient + UiClient,
{
    fn interrupt(&self) -> Option<&'interrupt InterruptFlag> {
        self.interrupt
    }

    fn commands(&self) -> &'static [Command] {
        COMMANDS
    }

    fn call(
        &mut self,
        command: Command,
        request: &[u8],
        response: &mut BytesView,
    ) -> Result<(), CtaphidError> {
        if command != Command::Vendor(CTAPHID_VENDOR_COMPSIG) {
            return Err(CtaphidError::InvalidCommand);
        }
        if request.len() < 2 {
            let _ = response.push_byte(ProtoError::InvalidLen.code());
            return Ok(());
        }
        if request[0] != PROTOCOL_VERSION {
            let _ = response.push_byte(ProtoError::InvalidVersion.code());
            return Ok(());
        }
        let opcode = match Opcode::try_from(request[1]) {
            Ok(op) => op,
            Err(err) => {
                let _ = response.push_byte(err.code());
                return Ok(());
            }
        };

        // Reserve byte 0 for status code so payload can stream directly without extra buffers.
        if response.push_byte(STATUS_OK).is_err() {
            return Err(CtaphidError::InvalidLength);
        }

        if let Err(err) = self.dispatch_opcode(opcode, &request[2..], response) {
            response.clear();
            let _ = response.push_byte(err.code());
            if matches!(err, ProtoError::PinInvalid | ProtoError::PinBlocked) {
                let _ = response.push_byte(self.current_pin_retries());
            }
        }
        Ok(())
    }
}
