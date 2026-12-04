// SPDX-License-Identifier: AGPL-3.0-only

//! The checks of acts on accounts, signed by a device that the authority
//! knows. (A new device or an invited person comes in through a record of
//! the authority, `SystemAct::Account`, which is not judged here.)
//!
//! - Only an admin adds an account, turns one off or on, or makes one an
//!   admin or not.
//! - An admin, or a device of the same account, adds a device or a
//!   passkey. A new device signs a proof that it holds its key. A node key
//!   is never a device, and only an admin makes a key that is in use
//!   already (an app key) a device.
//! - An admin, or the same account, takes back a device or a passkey, and
//!   adds or takes away an app password.
//! - The last admin that is on cannot be turned off or lose admin.
//! - What an act makes (an account and its home dir, an app password) has
//!   an ID of this change's `make`, so no one takes the IDs of another.

use super::fresh;
use crate::entry::{AccountAct, Id, Permission, Principal, good_name, name_key};
use crate::outcome::Refusal;
use crate::state::{Doing, Tx, nfc};

pub(super) fn check(tx: &Tx<'_>, d: &Doing, act: &AccountAct) -> Result<(), Refusal> {
    let admin = tx.is_admin(Principal::Key(d.author));
    let may = |account: Id, ok: bool| {
        if ok || admin {
            Ok(())
        } else {
            Err(Refusal::Denied {
                permission: Permission::RulesSet,
                on: account,
            })
        }
    };
    let same = |account: Id| d.account == Some(account);
    let there = |account: &Id| {
        tx.account(account)
            .map(|_| ())
            .ok_or(Refusal::NotThere { id: *account })
    };
    match act {
        AccountAct::Add {
            account,
            name,
            home,
        } => {
            may(*account, false)?;
            if account.entry != d.make || home.entry != d.make || account == home {
                return Err(Refusal::IdTaken);
            }
            fresh(tx, *account)?;
            fresh(tx, *home)?;
            let name = nfc(name);
            if !good_name(&name) {
                return Err(Refusal::BadName);
            }
            let key = name_key(&name);
            let top = tx.top.ok_or(Refusal::BadForm("no top dir".into()))?;
            if tx.accounts().any(|a| name_key(&a.name) == key)
                || tx.child_named(top, &name).is_some()
            {
                return Err(Refusal::NameTaken { dir: top, name });
            }
            Ok(())
        }
        AccountAct::Off { account } | AccountAct::On { account } => {
            may(*account, false)?;
            there(account)?;
            if matches!(act, AccountAct::Off { .. }) && last_admin(tx, *account) {
                return Err(Refusal::Denied {
                    permission: Permission::RulesSet,
                    on: *account,
                });
            }
            Ok(())
        }
        AccountAct::Admin { account, on } => {
            may(*account, false)?;
            there(account)?;
            if !on && last_admin(tx, *account) {
                return Err(Refusal::Denied {
                    permission: Permission::RulesSet,
                    on: *account,
                });
            }
            Ok(())
        }
        AccountAct::AddDevice {
            account,
            key,
            proof,
            ..
        } => {
            may(*account, same(*account))?;
            there(account)?;
            // A node key is never a device, and a device is added once.
            let base = tx.base;
            if tx.device(key).is_some()
                || base.authority() == Some(*key)
                || base.replicas.contains_key(key)
            {
                return Err(Refusal::IdTaken);
            }
            // A key that is in use already (it has grants, is in a group,
            // or signed changes) is an app key or the like: only an admin
            // makes it a device, else an account takes it over.
            if !admin && (tx.known_key(*key) || base.last_number(key) > 0) {
                return Err(Refusal::IdTaken);
            }
            let tree = base.tree().ok_or(Refusal::WrongTree)?;
            let message = AccountAct::device_proof(tree, *account, *key);
            if !proof.is_some_and(|p| key.verify(&message, &p)) {
                return Err(Refusal::BadSignature);
            }
            Ok(())
        }
        AccountAct::RemoveDevice { key } => {
            let device = tx
                .device(key)
                .ok_or(Refusal::BadForm("no such device".into()))?;
            may(device.account, same(device.account))
        }
        AccountAct::AddPasskey {
            account,
            credential,
            ..
        } => {
            may(*account, same(*account))?;
            there(account)?;
            if tx.passkey(&fileos_core::Hash::of(&credential.0)).is_some() {
                return Err(Refusal::IdTaken);
            }
            Ok(())
        }
        AccountAct::RemovePasskey { credential } => {
            let passkey = tx
                .passkey(&fileos_core::Hash::of(&credential.0))
                .ok_or(Refusal::BadForm("no such passkey".into()))?;
            may(passkey.account, same(passkey.account))
        }
        AccountAct::AddAppPassword { account, id, .. } => {
            may(*account, same(*account))?;
            there(account)?;
            if id.entry != d.make {
                return Err(Refusal::IdTaken);
            }
            fresh(tx, *id)
        }
        AccountAct::RemoveAppPassword { id } => {
            let password = tx.app_password(id).ok_or(Refusal::NotThere { id: *id })?;
            may(password.account, same(password.account))
        }
    }
}

/// Says if `account` is the only admin that is on.
fn last_admin(tx: &Tx<'_>, account: Id) -> bool {
    let mut admins = tx.accounts().filter(|a| a.admin && !a.off);
    admins.next().is_some_and(|a| a.id == account) && admins.next().is_none()
}
