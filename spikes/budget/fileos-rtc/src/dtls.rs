// SPDX-License-Identifier: AGPL-3.0-only

//! A dimpl DTLS instance as a str0m `DtlsInstance`. The same for both back
//! ends: only the dimpl `Config` (with its crypto provider) differs.

use std::sync::Arc;
use std::time::Instant;

use str0m::config::{DtlsCert, DtlsVersion};
use str0m::crypto::CryptoError;
use str0m::crypto::dtls::{DtlsImplError, DtlsInstance, DtlsOutput, ProtocolVersion};

pub(crate) fn new_instance(
    cfg: Arc<dimpl::Config>,
    cert: &DtlsCert,
    now: Instant,
    version: DtlsVersion,
) -> Result<Box<dyn DtlsInstance>, CryptoError> {
    let c = dimpl::DtlsCertificate {
        certificate: cert.certificate.clone(),
        private_key: cert.private_key.clone(),
    };
    let d = match version {
        DtlsVersion::Dtls12 => dimpl::Dtls::new_12(cfg, c, now),
        DtlsVersion::Dtls13 => dimpl::Dtls::new_13(cfg, c, now),
        DtlsVersion::Auto => dimpl::Dtls::new_auto(cfg, c, now),
        other => {
            return Err(CryptoError::Other(format!(
                "DTLS version {other} is not known"
            )));
        }
    };
    Ok(Box::new(Inst(d)))
}

struct Inst(dimpl::Dtls);

impl std::fmt::Debug for Inst {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inst")
    }
}

impl DtlsInstance for Inst {
    fn set_active(&mut self, a: bool) {
        self.0.set_active(a);
    }
    fn handle_packet(&mut self, p: &[u8]) -> Result<(), DtlsImplError> {
        self.0.handle_packet(p)
    }
    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.0.poll_output(buf)
    }
    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.0.handle_timeout(now)
    }
    fn send_application_data(&mut self, d: &[u8]) -> Result<usize, DtlsImplError> {
        self.0.send_application_data(d)
    }
    fn is_active(&self) -> bool {
        self.0.is_active()
    }
    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.0.protocol_version()
    }
    fn is_closing(&self) -> bool {
        self.0.is_closing()
    }
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.0.close()
    }
}
