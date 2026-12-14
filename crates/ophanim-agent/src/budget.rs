//! Resource budgets: hard limits that are charged all-or-nothing.

use core::fmt;

/// A budgeted resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// Scheduler slices (one per cooperative run between yields).
    CpuSlices,
    /// Model tokens (inference input + output).
    Tokens,
    /// Bytes of memory held.
    MemoryBytes,
    /// Child agents / threads created.
    Spawns,
    /// Bytes of device-visible accelerator memory held (GPU VRAM, or the
    /// pinned window that stands in for it; dominion-kv's hot tier).
    VramBytes,
    /// Accelerator time in microseconds (CPU / GPU / NPU jobs of the
    /// unified deadline scheduler, dominion-npu).
    AccelMicros,
}

/// Number of [`Resource`]s.
pub const RESOURCES: usize = 6;

impl Resource {
    /// Every resource, in index order.
    pub const ALL: [Resource; RESOURCES] = [
        Resource::CpuSlices,
        Resource::Tokens,
        Resource::MemoryBytes,
        Resource::Spawns,
        Resource::VramBytes,
        Resource::AccelMicros,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    /// Short name.
    pub const fn name(self) -> &'static str {
        match self {
            Resource::CpuSlices => "cpu",
            Resource::Tokens => "tokens",
            Resource::MemoryBytes => "memory",
            Resource::Spawns => "spawns",
            Resource::VramBytes => "vram",
            Resource::AccelMicros => "accel-us",
        }
    }
}

/// A charge or transfer that would exceed the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetExceeded {
    /// What ran out.
    pub resource: Resource,
    /// Amount asked for.
    pub requested: u64,
    /// Amount that was still available.
    pub remaining: u64,
}

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} budget exceeded: requested {}, remaining {}",
            self.resource.name(),
            self.requested,
            self.remaining
        )
    }
}

/// Limits and usage per [`Resource`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    limit: [u64; RESOURCES],
    used: [u64; RESOURCES],
}

impl Budget {
    /// Nothing allowed.
    pub const ZERO: Budget = Budget { limit: [0; RESOURCES], used: [0; RESOURCES] };

    /// A budget with these limits (cpu slices, tokens, memory bytes, spawns)
    /// and no VRAM or accelerator time (add them with [`with`](Self::with)).
    pub const fn new(cpu_slices: u64, tokens: u64, memory_bytes: u64, spawns: u64) -> Self {
        Budget { limit: [cpu_slices, tokens, memory_bytes, spawns, 0, 0], used: [0; RESOURCES] }
    }

    /// This budget with the limit of `r` set to `limit`.
    pub const fn with(mut self, r: Resource, limit: u64) -> Self {
        self.limit[r.index()] = limit;
        self
    }

    /// Effectively unlimited (for the boot agent).
    pub const fn unlimited() -> Self {
        Budget { limit: [u64::MAX; RESOURCES], used: [0; RESOURCES] }
    }

    /// Limit of `r`.
    pub fn limit(&self, r: Resource) -> u64 {
        self.limit[r.index()]
    }

    /// Amount of `r` consumed.
    pub fn used(&self, r: Resource) -> u64 {
        self.used[r.index()]
    }

    /// Amount of `r` still available.
    pub fn remaining(&self, r: Resource) -> u64 {
        self.limit[r.index()] - self.used[r.index()]
    }

    fn exceeded(&self, r: Resource, requested: u64) -> BudgetExceeded {
        BudgetExceeded { resource: r, requested, remaining: self.remaining(r) }
    }

    /// Consume `amount` of `r`, or change nothing and fail.
    pub fn charge(&mut self, r: Resource, amount: u64) -> Result<(), BudgetExceeded> {
        if amount > self.remaining(r) {
            return Err(self.exceeded(r, amount));
        }
        self.used[r.index()] += amount;
        Ok(())
    }

    /// Give back `amount` of `r` (e.g. memory freed). Saturates at zero use.
    pub fn refund(&mut self, r: Resource, amount: u64) {
        let u = &mut self.used[r.index()];
        *u = u.saturating_sub(amount);
    }

    /// Carve `amount` of unused `r` out of this budget (lowering its limit),
    /// to be handed to a child. Fails without change if not available.
    pub fn split(&mut self, r: Resource, amount: u64) -> Result<u64, BudgetExceeded> {
        if amount > self.remaining(r) {
            return Err(self.exceeded(r, amount));
        }
        self.limit[r.index()] -= amount;
        Ok(amount)
    }

    /// Carve a whole child budget out of this one: all or nothing.
    pub fn split_budget(&mut self, child: &Budget) -> Result<Budget, BudgetExceeded> {
        if let Some(r) = Resource::ALL.into_iter().find(|&r| child.limit(r) > self.remaining(r)) {
            return Err(self.exceeded(r, child.limit(r)));
        }
        for r in Resource::ALL {
            self.limit[r.index()] -= child.limit(r);
        }
        Ok(Budget { limit: child.limit, used: [0; RESOURCES] })
    }

    /// Add `amount` of `r` to the limit (receiving side of [`split`](Self::split)).
    pub fn grant(&mut self, r: Resource, amount: u64) {
        let l = &mut self.limit[r.index()];
        *l = l.saturating_add(amount);
    }
}

impl fmt::Display for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, r) in Resource::ALL.into_iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            if self.limit(r) == u64::MAX {
                write!(f, "{} {}/inf", r.name(), self.used(r))?;
            } else {
                write!(f, "{} {}/{}", r.name(), self.used(r), self.limit(r))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charges_are_all_or_nothing() {
        let mut b = Budget::new(3, 100, 4096, 1);
        assert_eq!(b.charge(Resource::CpuSlices, 2), Ok(()));
        assert_eq!(
            b.charge(Resource::CpuSlices, 2),
            Err(BudgetExceeded { resource: Resource::CpuSlices, requested: 2, remaining: 1 })
        );
        assert_eq!(b.used(Resource::CpuSlices), 2, "failed charge consumed nothing");
        assert_eq!(b.charge(Resource::CpuSlices, 1), Ok(()));
        assert!(b.charge(Resource::CpuSlices, 1).is_err(), "limit is hard");
        assert_eq!(b.charge(Resource::Tokens, 100), Ok(()));
        assert!(b.charge(Resource::Tokens, 1).is_err());
    }

    #[test]
    fn refunds_and_memory_accounting() {
        let mut b = Budget::new(0, 0, 1000, 0);
        b.charge(Resource::MemoryBytes, 800).unwrap();
        assert!(b.charge(Resource::MemoryBytes, 300).is_err());
        b.refund(Resource::MemoryBytes, 500);
        assert_eq!(b.charge(Resource::MemoryBytes, 300), Ok(()));
        b.refund(Resource::MemoryBytes, 10_000);
        assert_eq!(b.used(Resource::MemoryBytes), 0, "refund saturates");
    }

    #[test]
    fn splitting_conserves_budget() {
        let mut parent = Budget::new(10, 1000, 1 << 20, 4);
        parent.charge(Resource::Tokens, 900).unwrap();
        assert!(parent.split(Resource::Tokens, 200).is_err(), "only unused budget can be handed on");
        let child = parent.split_budget(&Budget::new(4, 100, 1 << 19, 1)).unwrap();
        assert_eq!(child.remaining(Resource::Tokens), 100);
        assert_eq!(parent.limit(Resource::CpuSlices), 6);
        assert_eq!(parent.remaining(Resource::Tokens), 0);
        let before = parent;
        assert!(parent.split_budget(&Budget::new(1, 1, 1, 1)).is_err());
        assert_eq!(parent, before, "failed split changes nothing");
        let mut c = child;
        c.grant(Resource::Spawns, 2);
        assert_eq!(c.remaining(Resource::Spawns), 3);
    }

    #[test]
    fn vram_and_accelerator_time_are_budgeted_like_the_rest() {
        let b = Budget::new(1, 1, 1, 1);
        assert_eq!((b.limit(Resource::VramBytes), b.limit(Resource::AccelMicros)), (0, 0), "opt-in");
        let mut b = b.with(Resource::VramBytes, 8 << 20).with(Resource::AccelMicros, 1000);
        assert!(b.charge(Resource::VramBytes, 9 << 20).is_err());
        b.charge(Resource::VramBytes, 8 << 20).unwrap();
        b.charge(Resource::AccelMicros, 600).unwrap();
        assert_eq!(
            b.charge(Resource::AccelMicros, 500),
            Err(BudgetExceeded { resource: Resource::AccelMicros, requested: 500, remaining: 400 })
        );
        let mut parent = Budget::unlimited();
        let child = parent.split_budget(&b).unwrap();
        assert_eq!(child.remaining(Resource::VramBytes), 8 << 20, "a split child starts unused");
        assert_eq!(parent.limit(Resource::VramBytes), u64::MAX - (8 << 20));
    }
}
