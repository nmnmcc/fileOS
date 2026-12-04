//! Data-channel-only session: the m=application line, and the media m-lines
//! a remote offered that we reject (port 0) in every answer.

use crate::RtcConfig;
use crate::ids::{Mid, Pt, SessionId};
use crate::sdp::MediaType;

pub(crate) struct Session {
    id: SessionId,
    app: Option<Application>,
    /// Remote media m-lines we always answer with port 0.
    pub rejected: Vec<Rejected>,
    pub ice_lite: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Application {
    pub mid: Mid,
    pub index: usize,
    pub enabled: bool,
}

#[derive(Clone)]
pub(crate) struct Rejected {
    pub mid: Mid,
    pub index: usize,
    pub typ: MediaType,
    pub pts: Vec<Pt>,
}

impl Session {
    pub fn new(config: &RtcConfig) -> Self {
        let mut id = SessionId::new();
        // Max 2^62 - 1: https://bugzilla.mozilla.org/show_bug.cgi?id=861895
        const MAX_ID: u64 = 2_u64.pow(62) - 1;
        while *id > MAX_ID {
            id = (*id >> 1).into();
        }
        Session {
            id,
            app: None,
            rejected: vec![],
            ice_lite: config.ice_lite,
        }
    }

    pub fn id(&self) -> SessionId {
        self.id
    }

    pub fn app(&self) -> Option<&Application> {
        self.app.as_ref()
    }

    pub fn app_disabled(&self) -> bool {
        self.app.is_some_and(|a| !a.enabled)
    }

    pub fn set_app(&mut self, app: Application) {
        self.app = Some(app);
    }

    pub fn has_mid(&self, mid: Mid) -> bool {
        self.app.is_some_and(|a| a.mid == mid) || self.rejected.iter().any(|r| r.mid == mid)
    }

    pub fn line_count(&self) -> usize {
        self.app.iter().count() + self.rejected.len()
    }
}
