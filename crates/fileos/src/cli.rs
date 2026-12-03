// SPDX-License-Identifier: AGPL-3.0-only

//! The command groups, one file each. Each file has the commands of its
//! group, as a clap `Subcommand`, and a `run` that does them.

pub mod app;
pub mod curl;
pub mod fs;
pub mod identity;
pub mod node;
pub mod space;
