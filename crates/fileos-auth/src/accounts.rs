// SPDX-License-Identifier: AGPL-3.0-only

//! What sign-in reads about accounts, and what it gives back to keep.
//!
//! Accounts are kept on the authority (see the docs page "Self-hosting").
//! This crate does not know where: every flow reads them through
//! `&dyn` [`Accounts`]. When a flow makes a credential (a passkey, a device
//! or an app password), it gives back a [`Registered`] record, which the
//! authority keeps: in its journal after the switch, and in
//! [`AuthState`](crate::AuthState) before it.
//!
//! An account ID is the one text form of an ID of `fileos-tree` (the hash,
//! `-`, and the index). Here it is an opaque string.

use fileos_core::{Bytes, Hash, PublicKey};
use serde::{Deserialize, Serialize};

use crate::clients::Client;

/// What sign-in reads about accounts. Every method is a read.
pub trait Accounts {
    /// The passkey with this credential ID.
    fn by_credential(&self, credential: &[u8]) -> Option<StoredPasskey>;

    /// The account with this ID.
    fn account(&self, id: &str) -> Option<AccountView>;

    /// The account whose app password `secret` is, if `user` is its ID or
    /// its name. The secret is compared by its BLAKE3 hash
    /// ([`secret_hash`]): only hashes are kept.
    fn app_password(&self, user: &str, secret: &str) -> Option<String>;

    /// The account of a device key, and whether the device cannot act now:
    /// it was taken back, or its account is off.
    fn device(&self, key: &PublicKey) -> Option<(String, bool)>;

    /// The client with this `client_id`.
    fn client(&self, id: &str) -> Option<Client>;
}

/// A passkey, as the accounts keep it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPasskey {
    pub account: String,
    pub credential: Bytes,
    /// `-7` for P-256, `-8` for Ed25519.
    pub alg: i32,
    /// An uncompressed P-256 point, or 32 Ed25519 bytes.
    pub public_key: Bytes,
    /// The highest signature counter known when the passkey was kept. The
    /// counters of later sign-ins are kept by [`Auth`](crate::Auth) only:
    /// they are not records.
    pub count: u32,
}

/// An account, as sign-in sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountView {
    pub id: String,
    /// The name people see and sign in with.
    pub name: String,
    /// Turned off by the admin: it cannot sign in.
    pub off: bool,
    pub admin: bool,
    /// The groups the account is in, for the clients that only some groups
    /// may use.
    pub groups: Vec<String>,
}

/// An act on accounts that a flow made. The same acts as `AccountAct` of
/// `fileos-tree`, with account IDs as text. A new account gets its home
/// dir from the authority when it writes the record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Act {
    NewAccount {
        account: String,
        name: String,
        admin: bool,
    },
    AddPasskey {
        account: String,
        credential: Bytes,
        public_key: Bytes,
        /// The COSE algorithm number.
        alg: i32,
    },
    RemovePasskey {
        credential: Bytes,
    },
    AddDevice {
        account: String,
        key: PublicKey,
        label: String,
    },
    RemoveDevice {
        key: PublicKey,
    },
    AddAppPassword {
        account: String,
        id: String,
        /// The BLAKE3 hash of the secret ([`secret_hash`]). The secret is
        /// shown one time and never kept.
        hash: Hash,
        label: String,
        scopes: Vec<String>,
    },
    RemoveAppPassword {
        id: String,
    },
}

/// How a person showed who they are before the authority wrote a record
/// for them: the same as `Ceremony` of `fileos-tree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ceremony {
    /// The pairing code that the box (or `fileos identity passkey`) gave.
    Pairing,
    /// An invite, by the BLAKE3 hash of its code.
    Invite { code: Hash },
    /// A sign-in with this passkey, on a device that is new.
    Passkey { credential: Bytes },
}

/// A record for the authority to keep. With a ceremony, the authority
/// writes it for a person or device that has no key yet. With none, an
/// account that is signed in asked for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    pub act: Act,
    pub ceremony: Option<Ceremony>,
}

/// A device of an account, as the node keeps it before the journal does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub account: String,
    pub key: PublicKey,
    pub label: String,
    /// Taken back. It is kept, so the device is known as taken back.
    pub taken_back: bool,
}

/// An app password, as the node keeps it before the journal does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPassword {
    pub account: String,
    pub id: String,
    pub hash: Hash,
    pub label: String,
    pub scopes: Vec<String>,
}

/// The hash that is kept for an app password: BLAKE3 of its text.
pub fn secret_hash(secret: &str) -> Hash {
    Hash::of(secret.as_bytes())
}

/// Accounts in memory, for tests: they keep what the flows give back.
#[cfg(any(test, feature = "testing"))]
#[expect(
    missing_debug_implementations,
    clippy::missing_panics_doc,
    reason = "for tests only"
)]
pub mod testing {
    use std::collections::BTreeMap;

    use fileos_core::PublicKey;

    use super::{
        AccountView, Accounts, Act, AppPassword, Device, Registered, StoredPasskey, secret_hash,
    };
    use crate::clients::Client;

    #[derive(Default)]
    pub struct Memory {
        pub accounts: BTreeMap<String, AccountView>,
        pub passkeys: Vec<StoredPasskey>,
        pub devices: Vec<Device>,
        pub app_passwords: Vec<AppPassword>,
        pub clients: Vec<Client>,
    }

    impl Memory {
        /// Adds an account with no credentials.
        pub fn add(&mut self, id: &str, name: &str) {
            self.accounts.insert(
                id.into(),
                AccountView {
                    id: id.into(),
                    name: name.into(),
                    off: false,
                    admin: false,
                    groups: Vec::new(),
                },
            );
        }

        /// Keeps what a flow gave back, as the authority does.
        pub fn keep(&mut self, records: &[Registered]) {
            for r in records {
                match r.act.clone() {
                    Act::NewAccount {
                        account,
                        name,
                        admin,
                    } => {
                        self.add(&account, &name);
                        self.accounts.get_mut(&account).unwrap().admin = admin;
                    }
                    Act::AddPasskey {
                        account,
                        credential,
                        public_key,
                        alg,
                    } => {
                        self.passkeys.retain(|p| p.credential != credential);
                        self.passkeys.push(StoredPasskey {
                            account,
                            credential,
                            alg,
                            public_key,
                            count: 0,
                        });
                    }
                    Act::RemovePasskey { credential } => {
                        self.passkeys.retain(|p| p.credential != credential);
                    }
                    Act::AddDevice {
                        account,
                        key,
                        label,
                    } => self.devices.push(Device {
                        account,
                        key,
                        label,
                        taken_back: false,
                    }),
                    Act::RemoveDevice { key } => {
                        for d in self.devices.iter_mut().filter(|d| d.key == key) {
                            d.taken_back = true;
                        }
                    }
                    Act::AddAppPassword {
                        account,
                        id,
                        hash,
                        label,
                        scopes,
                    } => self.app_passwords.push(AppPassword {
                        account,
                        id,
                        hash,
                        label,
                        scopes,
                    }),
                    Act::RemoveAppPassword { id } => self.app_passwords.retain(|p| p.id != id),
                }
            }
        }
    }

    impl Accounts for Memory {
        fn by_credential(&self, credential: &[u8]) -> Option<StoredPasskey> {
            self.passkeys
                .iter()
                .find(|p| p.credential.0 == credential)
                .cloned()
        }

        fn account(&self, id: &str) -> Option<AccountView> {
            self.accounts.get(id).cloned()
        }

        fn app_password(&self, user: &str, secret: &str) -> Option<String> {
            let hash = secret_hash(secret);
            self.app_passwords
                .iter()
                .find(|p| {
                    p.hash == hash
                        && self
                            .accounts
                            .get(&p.account)
                            .is_some_and(|a| a.id == user || a.name == user)
                })
                .map(|p| p.account.clone())
        }

        fn device(&self, key: &PublicKey) -> Option<(String, bool)> {
            self.devices.iter().find(|d| d.key == *key).map(|d| {
                let off = self.accounts.get(&d.account).is_none_or(|a| a.off);
                (d.account.clone(), d.taken_back || off)
            })
        }

        fn client(&self, id: &str) -> Option<Client> {
            self.clients.iter().find(|c| c.id == id).cloned()
        }
    }
}
