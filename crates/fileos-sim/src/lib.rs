// SPDX-License-Identifier: AGPL-3.0-only

//! A deterministic simulation of many fileOS nodes, for tests.
//!
//! Nothing here uses threads or the network, and time is virtual, so a
//! test gives the same result every time. `sched` has the one scheduler
//! and random number maker for every simulated world.

//! Enable the `test-util` feature to use the simulated nodes and the
//! scheduler in another crate.

#[cfg(any(test, feature = "test-util"))]
pub mod rendezvous;
#[cfg(any(test, feature = "test-util"))]
pub mod sched;
#[cfg(any(test, feature = "test-util"))]
pub mod world;
