use apdu_app::{App as ApduApp, CommandView, Interface, Result as ApduResult, VecView};
use iso7816::{Aid, App as IsoApp, Status};
use trussed_auth::AuthClient;
use trussed_composite::CompositeClient;
use trussed_core::UiClient;

use crate::{
    protocol::{Opcode, ProtoError, COMPOSITE_AID_BYTES, PROTOCOL_VERSION},
    CompositeApp,
};

const AID: Aid = Aid::new(&COMPOSITE_AID_BYTES);

impl<C> IsoApp for CompositeApp<C>
where
    C: CompositeClient + AuthClient + UiClient,
{
    fn aid(&self) -> Aid {
        AID
    }
}

impl<C> ApduApp for CompositeApp<C>
where
    C: CompositeClient + AuthClient + UiClient,
{
    fn select(
        &mut self,
        _interface: Interface,
        _apdu: CommandView<'_>,
        reply: &mut VecView<u8>,
    ) -> ApduResult {
        self.write_info(reply).map_err(ProtoError::to_iso7816)
    }

    fn deselect(&mut self) {
        self.on_deselect();
    }

    fn call(
        &mut self,
        _interface: Interface,
        apdu: CommandView<'_>,
        reply: &mut VecView<u8>,
    ) -> ApduResult {
        let cla = apdu.class().into_inner();
        if cla != 0x00 && cla != 0x80 {
            return Err(Status::ClassNotSupported);
        }
        if apdu.p1 != PROTOCOL_VERSION || apdu.p2 != 0x00 {
            return Err(Status::IncorrectP1OrP2Parameter);
        }
        let ins: u8 = apdu.instruction().into();
        let opcode = Opcode::try_from(ins).map_err(ProtoError::to_iso7816)?;
        if let Err(err) = self.dispatch_opcode(opcode, apdu.data(), reply) {
            if err == ProtoError::PinInvalid {
                let retries = self.current_pin_retries();
                return Err(Status::RemainingRetries(retries.min(0x0F)));
            }
            return Err(err.to_iso7816());
        }
        Ok(())
    }
}
