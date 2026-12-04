// SPDX-License-Identifier: AGPL-3.0-only

//! Token buckets and the counts a TURN server keeps against its
//! [`RelayPolicy`].

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::policy::RelayPolicy;

/// A token bucket of whole units (bytes or requests), on time in
/// milliseconds. It never goes below zero: what does not fit is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    // In thousandths of a unit, so that refill has no rounding loss.
    level: u64,
    burst: u64,
    rate: u64,
    last_ms: u64,
}

impl Bucket {
    /// A full bucket: `rate` units a second, at most `burst` units.
    pub fn new(rate: u64, burst: u64, now_ms: u64) -> Bucket {
        let burst = burst.saturating_mul(1000);
        Bucket {
            level: burst,
            burst,
            rate,
            last_ms: now_ms,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        self.level = self
            .level
            .saturating_add(self.rate.saturating_mul(dt))
            .min(self.burst);
    }

    /// Takes `units` if there are enough, and says if it did.
    pub fn take(&mut self, now_ms: u64, units: u64) -> bool {
        self.refill(now_ms);
        let want = units.saturating_mul(1000);
        if self.level >= want {
            self.level -= want;
            true
        } else {
            false
        }
    }

    /// Whether the bucket is full at this time.
    pub fn is_full(&mut self, now_ms: u64) -> bool {
        self.refill(now_ms);
        self.level == self.burst
    }
}

#[derive(Debug)]
struct FamilyUse {
    allocations: u32,
    bytes: Bucket,
}

/// Why an allocation is refused (486, Allocation Quota Reached).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// The server has as many allocations as the policy lets it have.
    Server,
    /// This client address has as many as it may have.
    Client,
    /// This family has as many as it may have.
    Family,
}

/// The counts of allocations and the byte buckets of families.
#[derive(Debug, Default)]
pub struct Quotas {
    total: u32,
    clients: BTreeMap<IpAddr, u32>,
    families: BTreeMap<u32, FamilyUse>,
}

impl Quotas {
    /// Counts a new allocation.
    ///
    /// # Errors
    ///
    /// When it would be over a limit: says which one.
    pub fn allocate(
        &mut self,
        policy: &RelayPolicy,
        client: IpAddr,
        family: u32,
        now_ms: u64,
    ) -> Result<(), Over> {
        if self.total >= policy.allocations {
            return Err(Over::Server);
        }
        if self.clients.get(&client).copied().unwrap_or(0) >= policy.allocations_per_client {
            return Err(Over::Client);
        }
        let f = self.families.entry(family).or_insert_with(|| FamilyUse {
            allocations: 0,
            bytes: Bucket::new(policy.bytes_per_second, policy.burst_bytes(), now_ms),
        });
        if f.allocations >= policy.allocations_per_family {
            return Err(Over::Family);
        }
        f.allocations += 1;
        *self.clients.entry(client).or_insert(0) += 1;
        self.total += 1;
        Ok(())
    }

    /// Forgets one allocation.
    pub fn free(&mut self, client: IpAddr, family: u32) {
        self.total = self.total.saturating_sub(1);
        if let Some(n) = self.clients.get_mut(&client) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.clients.remove(&client);
            }
        }
        if let Some(f) = self.families.get_mut(&family) {
            f.allocations = f.allocations.saturating_sub(1);
        }
    }

    /// Takes relayed bytes from a family's bucket. False means drop the
    /// packet: the family is over its rate.
    pub fn relay(&mut self, family: u32, bytes: usize, now_ms: u64) -> bool {
        match self.families.get_mut(&family) {
            Some(f) => f.bytes.take(now_ms, bytes as u64),
            None => false,
        }
    }

    /// Forgets families with no allocations and a full bucket.
    pub fn sweep(&mut self, now_ms: u64) {
        self.families
            .retain(|_, f| f.allocations > 0 || !f.bytes.is_full(now_ms));
    }

    /// The number of allocations in all.
    pub fn total(&self) -> u32 {
        self.total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_refills_at_its_rate() {
        let mut b = Bucket::new(1000, 500, 0);
        assert!(b.take(0, 500));
        assert!(!b.take(0, 1));
        assert!(!b.take(100, 101));
        assert!(b.take(100, 100));
        assert!(b.take(10_000, 500));
        assert!(!b.take(10_000, 1));
    }
}
