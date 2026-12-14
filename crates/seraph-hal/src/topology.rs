//! CPU and cache topology from CPUID, for the scheduler.
//!
//! [`probe`] runs **on each CPU** (CPUID answers for the executing core)
//! with any CPUID function, so it is host-testable with recorded leaves:
//!
//! * x2APIC ID and the SMT / package ID shifts from leaf 0x1F (Intel V2
//!   extended topology), else 0x0B, else legacy leaf 1;
//! * caches from leaf 4 (Intel) or 0x8000001D (AMD), including how many
//!   logical CPUs share each cache, falling back to 0x80000006;
//! * core type: Intel hybrid leaf 0x1A (P-core / E-core) and AMD
//!   heterogeneous topology leaf 0x80000026 (Zen 5 / Zen 5c).
//!
//! [`build`] groups the per-CPU records: SMT siblings, cores, packages,
//! L2 and L3 (CCX) cache domains, and marks 3D V-Cache domains (an L3 at
//! least twice as large as the smallest L3, or >= 96 MiB on AMD).

use alloc::vec::Vec;

/// One CPUID result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Regs {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// CPU vendor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    /// GenuineIntel.
    Intel,
    /// AuthenticAMD / HygonGenuine.
    Amd,
    /// Anything else.
    Other,
}

/// Cache type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheKind {
    /// Data cache.
    Data,
    /// Instruction cache.
    Instruction,
    /// Unified cache.
    Unified,
}

/// One cache level as seen by one CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cache {
    /// 1, 2, 3...
    pub level: u8,
    /// Data / instruction / unified.
    pub kind: CacheKind,
    /// Bytes.
    pub size: u64,
    /// Line size in bytes.
    pub line: u32,
    /// Associativity.
    pub ways: u32,
    /// Maximum logical CPUs sharing it (0 = unknown, assume the package).
    pub sharing: u32,
}

/// Heterogeneous core class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreType {
    /// Not reported (homogeneous CPU).
    Unknown,
    /// Intel P-core / AMD classic (performance) core.
    Performance,
    /// Intel E-core (Atom) / AMD dense (Zen c) core.
    Efficiency,
}

/// Where the topology IDs came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologySource {
    /// Leaf 0x1F.
    Leaf1F,
    /// Leaf 0x0B.
    Leaf0B,
    /// Leaf 1 only.
    Legacy,
}

/// Most cache levels kept per CPU.
pub const MAX_CACHES: usize = 8;

/// Topology facts of one CPU (from [`probe`] on that CPU).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTopology {
    /// Logical CPU index (as assigned by the kernel).
    pub cpu: usize,
    /// Vendor.
    pub vendor: Vendor,
    /// x2APIC ID.
    pub x2apic_id: u32,
    /// Bits of the APIC ID below the core ID (SMT).
    pub smt_shift: u32,
    /// Bits of the APIC ID below the package ID.
    pub package_shift: u32,
    /// Caches (first `cache_count` entries valid).
    pub caches: [Option<Cache>; MAX_CACHES],
    /// Core class.
    pub core_type: CoreType,
    /// The CPU reports a hybrid/heterogeneous design.
    pub hybrid: bool,
    /// Source of the IDs.
    pub source: TopologySource,
}

impl CpuTopology {
    /// Valid caches.
    pub fn caches(&self) -> impl Iterator<Item = &Cache> {
        self.caches.iter().flatten()
    }

    /// The unified (or data) cache at `level`.
    pub fn cache(&self, level: u8) -> Option<&Cache> {
        self.caches().find(|c| c.level == level && c.kind != CacheKind::Instruction)
    }

    /// Global core key (APIC ID without the SMT bits).
    pub fn core_key(&self) -> u32 {
        shr(self.x2apic_id, self.smt_shift)
    }

    /// Package ID.
    pub fn package(&self) -> u32 {
        shr(self.x2apic_id, self.package_shift)
    }

    /// Key of the domain sharing the cache at `level`: the APIC ID without
    /// the bits that distinguish its sharers, tagged with that bit count (so
    /// caches of different widths, e.g. P-core vs E-core L2, never collide).
    pub fn cache_domain(&self, level: u8) -> Option<u64> {
        let c = self.cache(level)?;
        let shift = if c.sharing == 0 { self.package_shift } else { ceil_log2(c.sharing) };
        Some((u64::from(shift) << 32) | u64::from(shr(self.x2apic_id, shift)))
    }
}

fn shr(v: u32, s: u32) -> u32 {
    v.checked_shr(s).unwrap_or(0)
}

/// Smallest `n` with `2^n >= x`.
pub fn ceil_log2(x: u32) -> u32 {
    if x <= 1 { 0 } else { 32 - (x - 1).leading_zeros() }
}

fn vendor(cpuid: &impl Fn(u32, u32) -> Regs) -> Vendor {
    let r = cpuid(0, 0);
    match (r.ebx, r.edx, r.ecx) {
        (0x756e_6547, 0x4965_6e69, 0x6c65_746e) => Vendor::Intel, // GenuineIntel
        (0x6874_7541, 0x6974_6e65, 0x444d_4163) => Vendor::Amd,   // AuthenticAMD
        (0x6f67_7948, 0x6e65_476e, 0x656e_6975) => Vendor::Amd,   // HygonGenuine
        _ => Vendor::Other,
    }
}

/// Decode leaf 0x1F / 0x0B: (x2apic id, smt shift, package shift).
fn extended_topology(cpuid: &impl Fn(u32, u32) -> Regs, leaf: u32) -> Option<(u32, u32, u32)> {
    let mut smt_shift = None;
    let mut last_shift = None;
    let mut id = 0;
    for sub in 0..8 {
        let r = cpuid(leaf, sub);
        let level_type = (r.ecx >> 8) & 0xff;
        if level_type == 0 || r.ebx & 0xffff == 0 {
            break;
        }
        let shift = r.eax & 0x1f;
        if level_type == 1 {
            smt_shift = Some(shift);
        }
        last_shift = Some(shift);
        id = r.edx;
    }
    let pkg = last_shift?;
    Some((id, smt_shift.unwrap_or(0), pkg))
}

fn deterministic_caches(cpuid: &impl Fn(u32, u32) -> Regs, leaf: u32, out: &mut [Option<Cache>; MAX_CACHES]) -> usize {
    let mut n = 0;
    for sub in 0..MAX_CACHES as u32 {
        let r = cpuid(leaf, sub);
        let kind = match r.eax & 0x1f {
            0 => break,
            1 => CacheKind::Data,
            2 => CacheKind::Instruction,
            3 => CacheKind::Unified,
            _ => continue,
        };
        let line = (r.ebx & 0xfff) + 1;
        let partitions = ((r.ebx >> 12) & 0x3ff) + 1;
        let ways = (r.ebx >> 22) + 1;
        let sets = u64::from(r.ecx) + 1;
        out[n] = Some(Cache {
            level: ((r.eax >> 5) & 7) as u8,
            kind,
            size: u64::from(ways) * u64::from(partitions) * u64::from(line) * sets,
            line,
            ways,
            sharing: ((r.eax >> 14) & 0xfff) + 1,
        });
        n += 1;
    }
    n
}

/// Collect this CPU's topology. `cpuid(leaf, subleaf)` must execute CPUID
/// on the CPU being described.
pub fn probe(cpu: usize, cpuid: impl Fn(u32, u32) -> Regs) -> CpuTopology {
    let vendor = vendor(&cpuid);
    let max = cpuid(0, 0).eax;
    let max_ext = cpuid(0x8000_0000, 0).eax;
    let leaf1 = cpuid(1, 0);

    let (x2apic_id, smt_shift, package_shift, source) =
        match (max >= 0x1f).then(|| extended_topology(&cpuid, 0x1f)).flatten() {
            Some((id, s, p)) => (id, s, p, TopologySource::Leaf1F),
            None => match (max >= 0x0b).then(|| extended_topology(&cpuid, 0x0b)).flatten() {
                Some((id, s, p)) => (id, s, p, TopologySource::Leaf0B),
                None => {
                    let logical = (leaf1.ebx >> 16) & 0xff;
                    (leaf1.ebx >> 24, 0, ceil_log2(logical.max(1)), TopologySource::Legacy)
                }
            },
        };

    let mut caches = [None; MAX_CACHES];
    let topo_ext = max_ext >= 0x8000_0001 && cpuid(0x8000_0001, 0).ecx & (1 << 22) != 0;
    let n = if vendor == Vendor::Amd && topo_ext && max_ext >= 0x8000_001d {
        deterministic_caches(&cpuid, 0x8000_001d, &mut caches)
    } else if vendor != Vendor::Amd && max >= 4 {
        deterministic_caches(&cpuid, 4, &mut caches)
    } else {
        0
    };
    if n == 0 && max_ext >= 0x8000_0006 {
        // Size-only fallback: no sharing data. L2 is per core (SMT threads
        // share it) on every x86-64-v3 part; L3 is assumed package-wide.
        let r = cpuid(0x8000_0006, 0);
        let l2 = u64::from(r.ecx >> 16) << 10;
        let l3 = u64::from(r.edx >> 18) * (512 << 10);
        let per_core = 1u32 << smt_shift.min(31);
        let mk = |level, size, sharing| Cache { level, kind: CacheKind::Unified, size, line: 64, ways: 0, sharing };
        let mut i = 0;
        for (level, size, sharing) in [(2, l2, per_core), (3, l3, 0)] {
            if size != 0 {
                caches[i] = Some(mk(level, size, sharing));
                i += 1;
            }
        }
    }

    let mut core_type = CoreType::Unknown;
    let mut hybrid = false;
    if vendor == Vendor::Intel && max >= 7 && cpuid(7, 0).edx & (1 << 15) != 0 {
        hybrid = true;
        if max >= 0x1a {
            core_type = match cpuid(0x1a, 0).eax >> 24 {
                0x20 => CoreType::Efficiency,
                0x40 => CoreType::Performance,
                _ => CoreType::Unknown,
            };
        }
    }
    if vendor == Vendor::Amd && max_ext >= 0x8000_0026 && cpuid(0x8000_0026, 0).eax & (1 << 30) != 0 {
        hybrid = true;
        for sub in 0..4 {
            let r = cpuid(0x8000_0026, sub);
            if (r.ecx >> 8) & 0xff == 2 {
                // Core level: EBX[31:28] core type (0 performance, 1 efficiency).
                core_type = if r.ebx >> 28 == 1 { CoreType::Efficiency } else { CoreType::Performance };
            }
        }
    }

    CpuTopology { cpu, vendor, x2apic_id, smt_shift, package_shift, caches, core_type, hybrid, source }
}

/// A set of CPUs sharing one cache instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheDomain {
    /// Cache level.
    pub level: u8,
    /// Domain key (see [`CpuTopology::cache_domain`]).
    pub key: u64,
    /// Size in bytes.
    pub size: u64,
    /// Member CPUs (logical indices, ascending).
    pub cpus: Vec<usize>,
    /// 3D V-Cache (stacked L3) domain.
    pub vcache: bool,
}

/// Placement of one CPU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuPlace {
    /// Logical index.
    pub cpu: usize,
    /// x2APIC ID.
    pub x2apic_id: u32,
    /// Package number (dense, 0..).
    pub package: usize,
    /// Core number (dense, 0..).
    pub core: usize,
    /// SMT siblings (other CPUs on the same core).
    pub siblings: Vec<usize>,
    /// Index into [`SystemTopology::l3`].
    pub l3: Option<usize>,
    /// Index into [`SystemTopology::l2`].
    pub l2: Option<usize>,
    /// Core class.
    pub core_type: CoreType,
}

/// Topology of the whole machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemTopology {
    /// Per-CPU placement, by logical index.
    pub cpus: Vec<CpuPlace>,
    /// Packages.
    pub packages: usize,
    /// Physical cores.
    pub cores: usize,
    /// L2 domains.
    pub l2: Vec<CacheDomain>,
    /// L3 domains (CCX on AMD).
    pub l3: Vec<CacheDomain>,
    /// Hybrid / heterogeneous cores reported.
    pub hybrid: bool,
}

impl SystemTopology {
    /// L3 domains with stacked cache.
    pub fn vcache_domains(&self) -> impl Iterator<Item = &CacheDomain> {
        self.l3.iter().filter(|d| d.vcache)
    }

    /// Largest SMT width.
    pub fn threads_per_core(&self) -> usize {
        self.cpus.iter().map(|c| c.siblings.len() + 1).max().unwrap_or(0)
    }
}

fn dense<T: PartialEq + Copy>(keys: &mut Vec<T>, k: T) -> usize {
    match keys.iter().position(|&x| x == k) {
        Some(i) => i,
        None => {
            keys.push(k);
            keys.len() - 1
        }
    }
}

fn domains(cpus: &[CpuTopology], level: u8) -> (Vec<CacheDomain>, Vec<Option<usize>>) {
    let mut out: Vec<CacheDomain> = Vec::new();
    let mut idx = Vec::with_capacity(cpus.len());
    for c in cpus {
        let (Some(key), Some(cache)) = (c.cache_domain(level), c.cache(level)) else {
            idx.push(None);
            continue;
        };
        // Domains are per package too (keys already include the package bits
        // unless sharing spans packages, which no CPU reports).
        let i = match out.iter().position(|d| d.key == key) {
            Some(i) => i,
            None => {
                out.push(CacheDomain { level, key, size: cache.size, cpus: Vec::new(), vcache: false });
                out.len() - 1
            }
        };
        out[i].cpus.push(c.cpu);
        idx.push(Some(i));
    }
    for d in &mut out {
        d.cpus.sort_unstable();
    }
    (out, idx)
}

/// Group per-CPU records into the machine topology.
pub fn build(cpus: &[CpuTopology]) -> SystemTopology {
    let (l2, l2_idx) = domains(cpus, 2);
    let (mut l3, l3_idx) = domains(cpus, 3);
    let amd = cpus.iter().any(|c| c.vendor == Vendor::Amd);
    if let Some(min) = l3.iter().map(|d| d.size).min() {
        for d in &mut l3 {
            d.vcache = (d.size >= 2 * min && min > 0) || (amd && d.size >= 96 << 20);
        }
    }
    let (mut pkgs, mut cores) = (Vec::new(), Vec::new());
    let mut places = Vec::with_capacity(cpus.len());
    for (i, c) in cpus.iter().enumerate() {
        let package = dense(&mut pkgs, c.package());
        let core = dense(&mut cores, c.core_key());
        let siblings = cpus.iter().filter(|o| o.cpu != c.cpu && o.core_key() == c.core_key()).map(|o| o.cpu).collect();
        places.push(CpuPlace {
            cpu: c.cpu,
            x2apic_id: c.x2apic_id,
            package,
            core,
            siblings,
            l3: l3_idx[i],
            l2: l2_idx[i],
            core_type: c.core_type,
        });
    }
    SystemTopology {
        cpus: places,
        packages: pkgs.len(),
        cores: cores.len(),
        l2,
        l3,
        hybrid: cpus.iter().any(|c| c.hybrid),
    }
}

/// The CPUs sharing `me`'s instance of `cache` (one of `me`'s caches): those
/// with a cache of the same level and kind whose APIC ID matches `me`'s above
/// the sharing bits. Includes `me`; ascending (Linux's `shared_cpu_list`).
pub fn cache_sharers(cpus: &[CpuTopology], me: &CpuTopology, cache: &Cache) -> Vec<usize> {
    let key = |c: &CpuTopology, sharing: u32| {
        let shift = if sharing == 0 { c.package_shift } else { ceil_log2(sharing) };
        (shift, shr(c.x2apic_id, shift))
    };
    let mine = key(me, cache.sharing);
    let mut v: Vec<usize> = cpus
        .iter()
        .filter(|o| o.caches().any(|k| k.level == cache.level && k.kind == cache.kind && key(o, k.sharing) == mine))
        .map(|o| o.cpu)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec;

    /// A fake CPU: CPUID leaves keyed by (leaf, subleaf).
    struct Fake(BTreeMap<(u32, u32), Regs>);

    impl Fake {
        fn new(vendor: &[u8; 12], max: u32, max_ext: u32) -> Self {
            let w = |i: usize| u32::from_le_bytes([vendor[i], vendor[i + 1], vendor[i + 2], vendor[i + 3]]);
            let mut m = BTreeMap::new();
            m.insert((0, 0), Regs { eax: max, ebx: w(0), edx: w(4), ecx: w(8) });
            m.insert((0x8000_0000, 0), Regs { eax: max_ext, ..Regs::default() });
            Self(m)
        }
        fn set(&mut self, leaf: u32, sub: u32, eax: u32, ebx: u32, ecx: u32, edx: u32) -> &mut Self {
            self.0.insert((leaf, sub), Regs { eax, ebx, ecx, edx });
            self
        }
        fn cpuid(&self) -> impl Fn(u32, u32) -> Regs + '_ {
            |l, s| self.0.get(&(l, s)).copied().unwrap_or_default()
        }
    }

    /// Deterministic cache leaf value: (type, level, sharing) + geometry.
    fn cache_leaf(kind: u32, level: u32, sharing: u32, ways: u32, line: u32, sets: u32) -> (u32, u32, u32) {
        ((kind) | (level << 5) | ((sharing - 1) << 14), (line - 1) | ((ways - 1) << 22), sets - 1)
    }

    /// AMD Zen 4 X3D-like part: 2 CCDs x 8 cores x 2 threads; CCD0 has 96 MiB
    /// L3 (V-Cache), CCD1 32 MiB. APIC ID = ccd << 4 | core << 1 | thread.
    fn zen4_x3d(apic: u32) -> CpuTopology {
        let mut f = Fake::new(b"AuthenticAMD", 0x10, 0x8000_0026);
        f.set(0x8000_0001, 0, 0, 0, 1 << 22, 0);
        f.set(0x0b, 0, 1, 2, 1 << 8, apic).set(0x0b, 1, 5, 16, 2 << 8 | 1, apic);
        let (a, b, c) = cache_leaf(1, 1, 2, 8, 64, 64);
        f.set(0x8000_001d, 0, a, b, c, 0);
        let (a, b, c) = cache_leaf(2, 1, 2, 8, 64, 64);
        f.set(0x8000_001d, 1, a, b, c, 0);
        let (a, b, c) = cache_leaf(3, 2, 2, 8, 64, 2048); // 1 MiB L2 per core
        f.set(0x8000_001d, 2, a, b, c, 0);
        let sets = if apic < 16 { 98304 } else { 32768 }; // 16 ways * 64 B
        let (a, b, c) = cache_leaf(3, 3, 16, 16, 64, sets);
        f.set(0x8000_001d, 3, a, b, c, 0);
        probe(apic as usize, f.cpuid())
    }

    #[test]
    fn zen4_x3d_ccds_smt_and_vcache() {
        let cpus: Vec<_> = (0..32).map(zen4_x3d).collect();
        assert_eq!(cpus[5].cache(3).unwrap().size, 96 << 20);
        assert_eq!(cpus[20].cache(3).unwrap().size, 32 << 20);
        assert_eq!(cpus[0].source, TopologySource::Leaf0B);
        let t = build(&cpus);
        assert_eq!((t.packages, t.cores, t.threads_per_core()), (1, 16, 2));
        assert_eq!(t.l3.len(), 2, "one L3 per CCD");
        assert_eq!(t.l3[0].cpus, (0..16).collect::<Vec<_>>());
        assert_eq!(t.l3[1].cpus, (16..32).collect::<Vec<_>>());
        assert_eq!(t.vcache_domains().map(|d| d.key).collect::<Vec<_>>(), [t.l3[0].key]);
        assert_eq!(t.l2.len(), 16, "private L2 per core");
        assert_eq!(t.cpus[6].siblings, [7]);
        assert_eq!((t.cpus[6].l3, t.cpus[17].l3), (Some(0), Some(1)));
        assert!(!t.hybrid);
    }

    #[test]
    fn cache_sharers_follow_each_cache_instance() {
        let cpus: Vec<_> = (0..32).map(zen4_x3d).collect();
        let me = &cpus[5];
        let caches: Vec<Cache> = me.caches().copied().collect();
        assert_eq!(caches.len(), 4);
        let sharers: Vec<Vec<usize>> = caches.iter().map(|c| cache_sharers(&cpus, me, c)).collect();
        assert_eq!(sharers[0], [4, 5], "L1d: the core's two threads");
        assert_eq!(sharers[1], [4, 5], "L1i");
        assert_eq!(sharers[2], [4, 5], "L2: per core");
        assert_eq!(sharers[3], (0..16).collect::<Vec<_>>(), "L3: the V-Cache CCD");
        let other = &cpus[20];
        let l3 = other.caches().find(|c| c.level == 3).unwrap();
        assert_eq!(cache_sharers(&cpus, other, l3), (16..32).collect::<Vec<_>>());
    }

    /// Intel hybrid: 2 P-cores with HT (APIC 0..3) + 4 E-cores (APIC 8, 10, 12,
    /// 14: SMT bit unused), leaf 0x1F, E-cores share one L2, one shared L3.
    fn alder_lake(apic: u32) -> CpuTopology {
        let mut f = Fake::new(b"GenuineIntel", 0x20, 0x8000_0008);
        let ecore = apic >= 8;
        f.set(7, 0, 0, 0, 0, 1 << 15);
        f.set(0x1a, 0, if ecore { 0x20 << 24 } else { 0x40 << 24 }, 0, 0, 0);
        f.set(0x1f, 0, 1, 2, 1 << 8, apic).set(0x1f, 1, 6, 8, 2 << 8 | 1, apic);
        f.set(0x0b, 0, 1, 2, 1 << 8, apic).set(0x0b, 1, 6, 12, 2 << 8 | 1, apic);
        let (a, b, c) = cache_leaf(1, 1, 2, 12, 64, 64);
        f.set(4, 0, a, b, c, 0);
        let l2_sharing = if ecore { 8 } else { 2 };
        let (a, b, c) = cache_leaf(3, 2, l2_sharing, 16, 64, 2048);
        f.set(4, 1, a, b, c, 0);
        let (a, b, c) = cache_leaf(3, 3, 64, 12, 64, 16384);
        f.set(4, 2, a, b, c, 0);
        probe(apic as usize, f.cpuid())
    }

    #[test]
    fn intel_hybrid_core_types_and_l2_clusters() {
        let cpus: Vec<_> = [0, 1, 2, 3, 8, 10, 12, 14].into_iter().map(alder_lake).collect();
        let cpus: Vec<_> = cpus
            .into_iter()
            .enumerate()
            .map(|(i, mut c)| {
                c.cpu = i;
                c
            })
            .collect();
        assert_eq!(cpus[0].source, TopologySource::Leaf1F);
        assert_eq!(cpus[0].core_type, CoreType::Performance);
        assert_eq!(cpus[5].core_type, CoreType::Efficiency);
        let t = build(&cpus);
        assert!(t.hybrid);
        assert_eq!(t.cpus[0].siblings, [1]);
        assert!(t.cpus[4].siblings.is_empty(), "E-cores have no SMT");
        assert_eq!(t.cores, 6);
        assert_eq!(t.l3.len(), 1);
        assert!(t.vcache_domains().next().is_none());
        // P-core L2 per core (2 domains), E-core L2 per 4-core module (1 domain).
        assert_eq!(t.l2.len(), 3);
        assert_eq!(t.l2[2].cpus, [4, 5, 6, 7]);
    }

    #[test]
    fn two_sockets_two_l3() {
        // 2 packages x 2 cores x 2 threads (QEMU -smp 8,sockets=2,cores=2,threads=2).
        let cpu = |apic: u32| {
            let mut f = Fake::new(b"GenuineIntel", 0x0d, 0x8000_0008);
            f.set(0x0b, 0, 1, 2, 1 << 8, apic).set(0x0b, 1, 2, 4, 2 << 8 | 1, apic);
            let (a, b, c) = cache_leaf(3, 3, 4, 16, 64, 16384);
            f.set(4, 0, a, b, c, 0);
            probe(apic as usize, f.cpuid())
        };
        let t = build(&(0..8).map(cpu).collect::<Vec<_>>());
        assert_eq!((t.packages, t.cores, t.threads_per_core()), (2, 4, 2));
        assert_eq!(t.l3.iter().map(|d| d.cpus.clone()).collect::<Vec<_>>(), [vec![0, 1, 2, 3], vec![4, 5, 6, 7]]);
        assert_eq!(t.cpus[5].package, 1);
    }

    #[test]
    fn legacy_and_size_only_fallbacks() {
        let mut f = Fake::new(b"AuthenticAMD", 1, 0x8000_0006);
        f.set(1, 0, 0, (3 << 24) | (4 << 16), 0, 0);
        f.set(0x8000_0006, 0, 0, 0, 512 << 16, 64 << 18);
        let c = probe(3, f.cpuid());
        assert_eq!(c.source, TopologySource::Legacy);
        assert_eq!((c.x2apic_id, c.package_shift), (3, 2));
        assert_eq!(c.cache(2).map(|c| c.size), Some(512 << 10));
        assert_eq!(c.cache(3).map(|c| c.size), Some(32 << 20));
        assert_eq!(c.cache_domain(3), Some(2 << 32), "unknown sharing = whole package (shift 2, id 0)");
        assert_eq!(c.cache_domain(2), Some(3), "size-only L2 = per core (shift 0, id 3)");
    }

    #[test]
    fn ceil_log2_values() {
        assert_eq!([0, 1, 2, 3, 4, 5, 16, 17].map(ceil_log2), [0, 0, 1, 2, 2, 3, 4, 5]);
    }
}
