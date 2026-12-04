// SPDX-License-Identifier: AGPL-3.0-only

//! Invites and pairing codes: one-time codes that let a person make a
//! passkey.
//!
//! - An **invite** is made by the admin, as a link or a QR code. With no
//!   account, it makes a new account; with one, it resets the sign-in of
//!   that account (a new passkey for it).
//! - A **pairing code** is what the box gives at setup (today, `fileos
//!   identity passkey`). It makes the first admin account, or adds a
//!   passkey to it.
//!
//! Both are good for one use and end after a time. Only the BLAKE3 hash of
//! a code is kept, so the kept state cannot be used to sign in.

use fileos_core::Hash;
use serde::{Deserialize, Serialize};

use crate::{Error, b64};

/// The most invites that are kept (a policy, with a default): codes that
/// have not ended, used or not. Ended ones are dropped.
pub const MAX_INVITES: usize = 256;

/// An invite or a pairing code, kept by its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    /// The BLAKE3 hash of the code.
    pub hash: Hash,
    /// The account whose sign-in it resets; `None` for a new account.
    pub account: Option<String>,
    /// A new account made with it is an admin.
    pub admin: bool,
    /// A pairing code, not an invite.
    pub pairing: bool,
    /// When it ends, in seconds since 1970.
    pub expires: u64,
    pub used: bool,
}

/// The invites of an authority.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invites {
    list: Vec<Invite>,
}

/// The hash that is kept for a code.
pub fn code_hash(code: &str) -> Hash {
    Hash::of(code.as_bytes())
}

impl Invites {
    /// Drops what has ended.
    pub fn prune(&mut self, now: u64) {
        self.list.retain(|i| i.expires > now);
    }

    /// Makes an invite that lasts `ttl` seconds from `now`, from 16 random
    /// bytes of the caller. Gives back the code, which is not kept.
    ///
    /// # Errors
    ///
    /// When `ttl` is 0, or [`MAX_INVITES`] invites have not ended.
    pub fn invite(
        &mut self,
        now: u64,
        ttl: u64,
        random: &[u8; 16],
        account: Option<String>,
        admin: bool,
    ) -> Result<String, Error> {
        let code = b64::encode(random);
        self.add(&code, now, ttl, account, admin, false)?;
        Ok(code)
    }

    /// Keeps the hash of a code that the caller made.
    pub(crate) fn add(
        &mut self,
        code: &str,
        now: u64,
        ttl: u64,
        account: Option<String>,
        admin: bool,
        pairing: bool,
    ) -> Result<(), Error> {
        self.prune(now);
        if ttl == 0 {
            return Err(Error::invalid("an invite must last some time".into()));
        }
        if self.list.len() >= MAX_INVITES {
            return Err(Error::invalid(format!(
                "there are {MAX_INVITES} invites that have not ended: wait for some to end"
            )));
        }
        let hash = code_hash(code);
        self.list.retain(|i| i.hash != hash);
        self.list.push(Invite {
            hash,
            account,
            admin,
            pairing,
            expires: now.saturating_add(ttl),
            used: false,
        });
        Ok(())
    }

    /// The invite of `code`, if it is good at `now`: it is not used up.
    ///
    /// # Errors
    ///
    /// When there is no such code, or it was used or has ended.
    pub fn peek(&self, code: &str, now: u64) -> Result<&Invite, Error> {
        let hash = code_hash(code);
        self.list
            .iter()
            .find(|i| i.hash == hash && !i.used && i.expires > now)
            .ok_or_else(|| Error::invalid("the code is not good, was used, or has ended".into()))
    }

    /// Uses up the invite of `code`. It is kept, as used, until it ends.
    ///
    /// # Errors
    ///
    /// As [`Invites::peek`].
    pub fn redeem(&mut self, code: &str, now: u64) -> Result<Invite, Error> {
        self.peek(code, now)?;
        let hash = code_hash(code);
        let invite = self
            .list
            .iter_mut()
            .find(|i| i.hash == hash)
            .ok_or_else(|| Error::invalid("no such code".into()))?;
        invite.used = true;
        Ok(invite.clone())
    }

    /// Takes back an open invite, by the hash of its code.
    pub fn take_back(&mut self, hash: &Hash) {
        self.list.retain(|i| i.hash != *hash);
    }

    /// The invites that are kept now.
    pub fn list(&self) -> &[Invite] {
        &self.list
    }
}
