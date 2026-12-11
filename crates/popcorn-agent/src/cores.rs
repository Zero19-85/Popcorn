//! Isolated gaming cores: which CPUs to reserve for a foreground workload,
//! and where background work goes instead (pure policy, host-tested; the
//! scheduler in [`crate::sched`] enforces it).
//!
//! A reservation is a set of CPUs on **one L3 domain** (a CCX; a 3D V-Cache
//! domain if the machine has one) made of **whole cores** (every SMT sibling
//! of a reserved core is reserved too, so a background thread never shares
//! a core's caches and execution units with the game). Rules:
//!
//! * CPU 0 is never reserved: it runs the boot context, the GPU's
//!   completion interrupt and other per-boot work, and it guarantees that at
//!   least one CPU always stays open to background threads.
//! * Only *foreground* threads (those of the foreground agents) run on a
//!   reserved CPU ([`admits`]); background threads queued there are moved
//!   to the least-loaded open CPU, preferring the same package
//!   ([`migrate_target`]).
//! * Foreground threads are placed on reserved CPUs (an idle one first,
//!   else the least loaded: [`foreground_target`]).

use alloc::vec::Vec;

/// Most CPUs a reservation can describe.
pub const MAX_CPUS: usize = 64;

/// A set of CPUs (logical indices `0..64`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CpuSet(pub u64);

impl CpuSet {
    /// No CPUs.
    pub const EMPTY: CpuSet = CpuSet(0);

    /// Whether `cpu` is in the set.
    pub const fn contains(self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.0 & (1 << cpu) != 0
    }

    /// The set plus `cpu` (ignored beyond [`MAX_CPUS`]).
    pub const fn with(self, cpu: usize) -> Self {
        if cpu < MAX_CPUS { CpuSet(self.0 | (1 << cpu)) } else { self }
    }

    /// Number of CPUs.
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Members, ascending.
    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..MAX_CPUS).filter(move |&c| self.contains(c))
    }

    /// Members of both.
    pub const fn and(self, other: CpuSet) -> CpuSet {
        CpuSet(self.0 & other.0)
    }

    /// The first `n` CPUs (`0..n`).
    pub const fn first(n: usize) -> CpuSet {
        if n >= MAX_CPUS { CpuSet(u64::MAX) } else { CpuSet((1u64 << n) - 1) }
    }
}

/// Where one CPU sits (from the machine topology).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreInfo {
    /// Logical index.
    pub cpu: usize,
    /// Physical core (dense; SMT siblings share it).
    pub core: usize,
    /// Package.
    pub package: usize,
    /// L3 domain (`None`: no shared L3 reported; the package stands in).
    pub l3: Option<usize>,
    /// The L3 domain is a 3D V-Cache domain.
    pub vcache: bool,
}

/// A reservation the scheduler can enforce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    /// The gaming cores.
    pub cpus: CpuSet,
    /// Their L3 domain (or package, if no L3 was reported).
    pub domain: usize,
    /// It is a 3D V-Cache domain.
    pub vcache: bool,
}

/// Why no reservation could be planned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Zero CPUs asked for.
    Empty,
    /// No single domain has that many reservable whole cores (CPU 0 and
    /// offline CPUs excluded).
    TooFew,
}

/// The cache domain key of a CPU: its L3 if known, else its package
/// (offset so the two never collide).
fn domain_of(c: &CoreInfo) -> usize {
    c.l3.unwrap_or(MAX_CPUS + c.package)
}

/// Plan a reservation of at least `want` online CPUs on one domain, whole
/// cores only, never CPU 0. Domains are ranked: 3D V-Cache first, then the
/// one that needs the fewest extra SMT siblings to round up, then the
/// lowest domain number (deterministic). Within a domain, the highest-
/// numbered cores are taken first (furthest from CPU 0's).
pub fn plan(cpus: &[CoreInfo], online: CpuSet, want: usize) -> Result<Reservation, PlanError> {
    if want == 0 {
        return Err(PlanError::Empty);
    }
    let usable = |c: &&CoreInfo| online.contains(c.cpu) && c.cpu != 0;
    // Cores that contain CPU 0 are not reservable at all (whole cores only).
    let cpu0_core = cpus.iter().find(|c| c.cpu == 0).map(|c| (c.package, c.core));
    let mut domains: Vec<usize> = cpus.iter().filter(usable).map(domain_of).collect();
    domains.sort_unstable();
    domains.dedup();
    let mut best: Option<(bool, usize, usize, CpuSet)> = None; // (vcache, waste, domain, set)
    for d in domains {
        let mut cores: Vec<(usize, usize)> = cpus
            .iter()
            .filter(usable)
            .filter(|c| domain_of(c) == d && Some((c.package, c.core)) != cpu0_core)
            .map(|c| (c.package, c.core))
            .collect();
        cores.sort_unstable();
        cores.dedup();
        let mut set = CpuSet::EMPTY;
        for &(pkg, core) in cores.iter().rev() {
            if set.len() >= want {
                break;
            }
            for c in cpus.iter().filter(|c| c.package == pkg && c.core == core && online.contains(c.cpu)) {
                set = set.with(c.cpu);
            }
        }
        if set.len() < want {
            continue;
        }
        let vcache = cpus.iter().any(|c| domain_of(c) == d && c.vcache);
        let waste = set.len() - want;
        let better = match best {
            None => true,
            Some((bv, bw, _, _)) => (vcache && !bv) || (vcache == bv && waste < bw),
        };
        if better {
            best = Some((vcache, waste, d, set));
        }
    }
    best.map(|(vcache, _, domain, cpus)| Reservation { cpus, domain, vcache }).ok_or(PlanError::TooFew)
}

/// May a thread run on `cpu`? Everyone may outside a reservation; only
/// foreground threads inside it.
pub fn admits(reserved: CpuSet, cpu: usize, foreground: bool) -> bool {
    foreground || !reserved.contains(cpu)
}

/// Where a background thread leaves a reserved CPU `from` for: the least
/// loaded active open CPU, preferring `from`'s package, then the lowest
/// index. `loads[c]` is `None` for CPUs that do not schedule. Falls back to
/// CPU 0 (never reserved).
pub fn migrate_target(cpus: &[CoreInfo], reserved: CpuSet, loads: &[Option<usize>], from: usize) -> usize {
    let pkg = |c: usize| cpus.iter().find(|i| i.cpu == c).map(|i| i.package);
    let home = pkg(from);
    loads
        .iter()
        .enumerate()
        .filter_map(|(c, l)| l.map(|l| (c, l)))
        .filter(|&(c, _)| !reserved.contains(c))
        .min_by_key(|&(c, l)| (pkg(c) != home, l, c))
        .map_or(0, |(c, _)| c)
}

/// Where a foreground thread goes: an idle reserved CPU (its previous one
/// first), else the least-loaded reserved CPU. `None` if no reserved CPU
/// schedules.
pub fn foreground_target(reserved: CpuSet, loads: &[Option<usize>], idle: CpuSet, last: usize) -> Option<usize> {
    let active = |c: usize| loads.get(c).copied().flatten();
    if reserved.contains(last) && idle.contains(last) && active(last).is_some() {
        return Some(last);
    }
    reserved
        .iter()
        .filter_map(|c| active(c).map(|l| (c, l)))
        .min_by_key(|&(c, l)| (!idle.contains(c), l, c))
        .map(|(c, _)| c)
}

/// May an open CPU `to` *not* steal a thread queued on `from`? A gaming
/// core keeps its foreground threads unless it is backed up (`queued`
/// ready threads, two or more): an idle open CPU must not pull the game off
/// its low-jitter cores just because it woke first. Background threads are
/// never on a reserved queue long (see [`admits`]), so they are not kept.
pub fn keeps(reserved: CpuSet, from: usize, to: usize, foreground: bool, queued: usize) -> bool {
    foreground && reserved.contains(from) && !reserved.contains(to) && queued < 2
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `packages x l3s-per-package x cores-per-l3 x smt` CPUs, numbered like
    /// Linux enumerates SMT (all first threads, then all second threads).
    fn machine(l3s: usize, cores_per_l3: usize, smt: usize, vcache_l3: Option<usize>) -> Vec<CoreInfo> {
        let cores = l3s * cores_per_l3;
        let mut v = Vec::new();
        for t in 0..smt {
            for core in 0..cores {
                let l3 = core / cores_per_l3;
                v.push(CoreInfo {
                    cpu: t * cores + core,
                    core,
                    package: 0,
                    l3: Some(l3),
                    vcache: vcache_l3 == Some(l3),
                });
            }
        }
        v
    }

    fn set(cpus: &[usize]) -> CpuSet {
        cpus.iter().fold(CpuSet::EMPTY, |s, &c| s.with(c))
    }

    #[test]
    fn whole_cores_on_one_domain_never_cpu0() {
        // 2 CCXs x 4 cores x SMT2: CPUs 0..8 first threads, 8..16 siblings.
        let m = machine(2, 4, 2, None);
        let r = plan(&m, CpuSet::first(16), 4).unwrap();
        assert_eq!(r.cpus.len(), 4);
        assert!(!r.cpus.contains(0) && !r.cpus.contains(8), "CPU 0 and its sibling stay open");
        let doms: Vec<_> = r.cpus.iter().map(|c| m[c].l3).collect();
        assert!(doms.windows(2).all(|w| w[0] == w[1]), "one L3 domain: {:?}", doms);
        for c in r.cpus.iter() {
            let sib = if c < 8 { c + 8 } else { c - 8 };
            assert!(r.cpus.contains(sib), "SMT sibling of {} reserved too", c);
        }
        // An odd request rounds up to whole cores.
        assert_eq!(plan(&m, CpuSet::first(16), 3).unwrap().cpus.len(), 4);
    }

    #[test]
    fn vcache_domain_wins_and_impossible_requests_fail() {
        let m = machine(2, 4, 1, Some(0));
        let r = plan(&m, CpuSet::first(8), 2).unwrap();
        assert!(r.vcache && r.domain == 0, "the V-Cache CCX is preferred: {:?}", r);
        assert_eq!(r.cpus, set(&[2, 3]), "highest cores first");
        // The V-Cache domain only has 3 reservable cores (CPU 0 is in it).
        let r = plan(&m, CpuSet::first(8), 4).unwrap();
        assert!(!r.vcache && r.cpus == set(&[4, 5, 6, 7]));
        assert_eq!(plan(&m, CpuSet::first(8), 5), Err(PlanError::TooFew), "never spans domains");
        assert_eq!(plan(&m, CpuSet::first(8), 0), Err(PlanError::Empty));
        // Offline CPUs are not reservable.
        assert_eq!(plan(&m, set(&[0, 1, 4]), 2), Err(PlanError::TooFew));
    }

    #[test]
    fn a_flat_four_cpu_vm_reserves_the_top_cpus() {
        // QEMU -smp 4: one L3, no SMT.
        let m = machine(1, 4, 1, None);
        let r = plan(&m, CpuSet::first(4), 2).unwrap();
        assert_eq!(r.cpus, set(&[2, 3]));
        assert_eq!(plan(&m, CpuSet::first(4), 4), Err(PlanError::TooFew), "CPU 0 always stays open");
    }

    #[test]
    fn admission_and_migration_targets() {
        let m = machine(2, 4, 1, None);
        let reserved = set(&[2, 3]);
        assert!(admits(reserved, 1, false) && admits(reserved, 2, true) && !admits(reserved, 2, false));
        assert!(admits(CpuSet::EMPTY, 2, false), "no reservation, no limits");
        // Loads: CPU 7 does not schedule; CPU 1 is the least loaded in package 0.
        let loads = [Some(3), Some(1), Some(0), Some(0), Some(1), Some(0), Some(2), None];
        assert_eq!(migrate_target(&m, reserved, &loads, 2), 5, "least loaded open CPU (same package)");
        let all_busy = [Some(4), Some(4), None, None, None, None, None, None];
        assert_eq!(migrate_target(&m, reserved, &all_busy, 3), 0, "lowest index on a tie");
        assert_eq!(migrate_target(&m, reserved, &[None; 8], 3), 0, "CPU 0 is the fallback");
        // Foreground: its last reserved CPU if idle, else an idle reserved one, else the least loaded.
        assert_eq!(foreground_target(reserved, &loads, set(&[3]), 3), Some(3));
        assert_eq!(foreground_target(reserved, &loads, set(&[3]), 1), Some(3));
        assert_eq!(foreground_target(reserved, &[Some(0), Some(0), Some(2), Some(1)], CpuSet::EMPTY, 0), Some(3));
        assert_eq!(foreground_target(reserved, &[Some(0); 2], CpuSet::EMPTY, 0), None, "no reserved CPU schedules");
    }

    #[test]
    fn gaming_cores_keep_their_foreground_threads_unless_backed_up() {
        let r = set(&[2, 3]);
        // An idle open CPU may not take the game's next thread off CPU 2 ...
        assert!(keeps(r, 2, 0, true, 1));
        // ... unless CPU 2 is backed up,
        assert!(!keeps(r, 2, 0, true, 2));
        // and reserved CPUs share foreground work freely.
        assert!(!keeps(r, 2, 3, true, 1));
        // Background threads and open queues are never held.
        assert!(!keeps(r, 2, 0, false, 1));
        assert!(!keeps(r, 1, 0, true, 1));
        assert!(!keeps(CpuSet::EMPTY, 2, 0, true, 1));
    }
}
