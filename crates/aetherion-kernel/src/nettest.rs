//! Raw-lane self-test (feature `selftest-netraw`), under VT-d or AMD-Vi, on
//! one `virtio-net-pci,iommu_platform=on,disable-legacy=on` NIC behind
//! QEMU's user-mode network (slirp), driven from Ring 3 by `/bin/nt-test`:
//!
//! 1. `nt-test net` opens a raw lane on `/dev/aetherion-net` and runs its own
//!    TCP/IP stack: a DHCP lease from slirp, `SET_IPV4`, ARP for the
//!    gateway (answering slirp's ARP for its address), `localhost` resolved
//!    through slirp's DNS, a TCP connection to the `guestfwd` echo target
//!    (10.0.2.100:7, a `cat` per connection) opened, echoed and closed both
//!    ways. Then the Ring-0 policy: a SYN to :4317 is blackholed by the
//!    built-in OTLP rule (`-EPERM`, never handed to the device), a block
//!    rule added with `POLICY_ADD` stops the next DNS query, `POLICY_DEL`
//!    removes it, and built-in rule 1 cannot be removed.
//! 2. `nt-test net ro` (a read-only process): `NIC_INFO` answers, a raw lane
//!    and `POLICY_ADD` are refused with `EACCES`.
//! 3. `nt-test provider` registers on `/dev/aetherion-inet` and serves, on
//!    the same raw lane, the `AF_INET` sockets of a child (`nt-test
//!    inet-remote`: std's `TcpStream::connect_timeout` to the echo target,
//!    a UDP DNS query); a child whose mesh capability is READ is refused
//!    (`EACCES`) beyond loopback. The provider's own sockets reach loopback
//!    only.
//! 4. `nt-test kmsg` reads the boot's records through `/dev/kmsg` (in
//!    order, the xHCI, NVMe and NIC attach lines among them) and `syslog`;
//!    `nt-test kmsg ro` is refused both.
//! 5. `lxtest sysinfo` checks `/proc/cpuinfo` and `/sys` against what the
//!    kernel passes it: the CPUID brand string, the NIC's MAC, namespace 1's
//!    size, the virtio-net and xHCI (a bare `qemu-xhci`) PCI functions; every
//!    node refuses writes. `lxtest sysinfo ro` (a read-only process) is
//!    refused the NVMe serial number (`EACCES`).
//!
//! After each run the NIC has its boot address again, no raw lane, the
//! policy table its five built-in rules. Leaks: every count (frames, page
//! tables, heap blocks, agents, capabilities, threads, streams, NIC IOVA
//! pages, Ring-3 mesh lanes) is taken after runs 2, 3 and 4, and runs 3 and
//! 4 must each leave all of them exactly as the run before.

use cherub_cap::Rights;
use ophanim_agent::{sched, with_registry};
use seraph_frame::mem;
use virtue_linux::ExitStatus;

use crate::storage::STORAGE;
use crate::{kprintln, linux, net, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
const NT: &str = "/bin/nt-test";
const LXTEST: &str = "/bin/lxtest";
/// The address `net::init` gives NIC 0.
const BOOT_IP: [u8; 4] = [10, 77, 0, 1];

/// Counts that must not drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    personality_caps: usize,
    sched_threads: usize,
    streams: usize,
    nic_pages: usize,
    rules: usize,
    net_lanes: usize,
}

fn usage() -> Usage {
    {
        let mut st = STORAGE.lock();
        if let Some(vol) = st.volume.as_mut() {
            let fs = vol.fs();
            fs.gc().expect("selftest: gc");
            fs.drop_caches();
        }
    }
    sched::reap();
    let c = mem::census();
    let h = cherub_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let (agents, personality_caps) = with_registry(|r| {
        let caps = linux::agent().and_then(|a| r.agent(a).map(|a| r.caps().len(a.caps()))).unwrap_or(0);
        (r.agents().count(), caps)
    });
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        personality_caps,
        sched_threads: sched::live_threads(),
        streams: net::streams(),
        nic_pages: net::nic_info(0).map_or(0, |n| n.mapped_pages),
        rules: net::policy().map_or(0, |p| p.0.len()),
        net_lanes: linux::snapshot().expect("personality").net_lanes,
    }
}

/// Run `nt-test args...` with `rights` to completion; its exit status.
fn nt(args: &[&str], rights: Rights) -> Option<ExitStatus> {
    let mut argv = alloc::vec!["nt-test"];
    argv.extend_from_slice(args);
    let pid = linux::spawn(NT, &argv, ENV, rights).expect("selftest: spawn /bin/nt-test");
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    status
}

/// `lxtest sysinfo` with what the kernel knows, then `lxtest sysinfo ro`.
fn sysinfo(run: u32) {
    let mut buf = [0u8; 48];
    let brand = alloc::string::String::from(seraph_frame::cpu::brand_string(&mut buf));
    let m = net::nic_info(0).expect("nic").mac;
    let mac = alloc::format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
    let sectors = crate::storage::served_nvme()
        .and_then(|c| c.namespaces.iter().find(|n| n.0 == 1).map(|n| n.1))
        .expect("selftest: no NVMe namespace 1");
    let find = |f: &dyn Fn(&seraph_hal::pci::PciDevice) -> bool| {
        platform::devices().iter().find(|d| f(d)).map(|d| alloc::format!("{}", d.addr))
    };
    let nic = find(&|d| (d.vendor, d.device) == (0x1af4, 0x1041)).expect("selftest: no virtio-net function");
    let xhci = find(&|d| (d.class, d.subclass, d.prog_if) == (0x0c, 0x03, 0x30)).expect("selftest: no xHCI function");
    let sectors = alloc::format!("{sectors}");
    let argv = ["lxtest", "sysinfo", brand.as_str(), mac.as_str(), sectors.as_str(), nic.as_str(), xhci.as_str()];
    let rw = Rights::READ | Rights::WRITE;
    let pid = linux::spawn(LXTEST, &argv, ENV, rw).expect("selftest: spawn lxtest sysinfo");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest sysinfo run {run}");
    crate::selftest::wait_threads_gone();
    let pid =
        linux::spawn(LXTEST, &["lxtest", "sysinfo", "ro"], ENV, Rights::READ).expect("selftest: spawn sysinfo ro");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest sysinfo ro run {run}");
    crate::selftest::wait_threads_gone();
    kprintln!(
        "selftest: netraw run {run}: /proc/cpuinfo and /sys checked from Ring 3 (NVMe serial withheld from a reader)"
    );
}

fn run_once(run: u32) {
    let start = platform::now_ns();
    let blocked0 = net::policy().expect("policy").1;
    let rx0 = net::nic_info(0).expect("nic").driver.rx_frames;
    let rw = Rights::READ | Rights::WRITE;
    assert_eq!(nt(&["net"], rw), Some(ExitStatus::Code(0)), "selftest: nt-test net run {run}");
    assert_eq!(nt(&["net", "ro"], Rights::READ), Some(ExitStatus::Code(0)), "selftest: nt-test net ro run {run}");
    assert_eq!(nt(&["provider"], rw), Some(ExitStatus::Code(0)), "selftest: nt-test provider run {run}");
    assert_eq!(nt(&["kmsg"], rw), Some(ExitStatus::Code(0)), "selftest: nt-test kmsg run {run}");
    assert_eq!(nt(&["kmsg", "ro"], Rights::READ), Some(ExitStatus::Code(0)), "selftest: nt-test kmsg ro run {run}");
    let (first, next) = crate::console::kmsg().bounds();
    kprintln!(
        "selftest: netraw run {run}: /dev/kmsg + syslog read from Ring 3 (records {first}..{next}), refused to a reader"
    );
    let snap = linux::snapshot().expect("personality");
    assert_eq!(snap.inet, (false, 0, 0), "selftest: the network provider left a registration, ring or event");
    assert_eq!(snap.sockets, (0, 0), "selftest: a provided socket outlived its process");
    kprintln!(
        "selftest: netraw run {run}: nt-test provider carried a child's TCP echo + DNS query from Ring 3, a reader refused; no registration, ring or socket left"
    );
    sysinfo(run);
    let (rules, blocked1, _) = net::policy().expect("policy");
    let n = net::nic_info(0).expect("nic");
    assert!(blocked1 - blocked0 >= 2, "selftest: the OTLP SYN and the user rule's DNS query were not blackholed");
    assert_eq!(rules.len(), 5, "selftest: Ring-3 rules left in the table");
    assert!(rules.iter().all(|r| r.builtin), "selftest: a non-built-in rule left");
    assert_eq!((n.raw, n.ip, n.gw), (None, BOOT_IP, None), "selftest: NIC 0 not back to its boot state");
    assert_eq!(net::streams(), 0, "selftest: a lane outlived nt-test");
    kprintln!(
        "selftest: netraw run {}: DHCP + ARP + DNS + TCP from Ring 3 on a raw lane ({} frames received by the NIC), {} frame(s) blackholed in Ring 0, NIC 0 back at 10.77.0.1 in {} ms",
        run,
        n.driver.rx_frames - rx0,
        blocked1 - blocked0,
        (platform::now_ns() - start) / 1_000_000
    );
}

/// Boot-time self-test entry.
pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality (is an AetherionFS volume attached?)");
    assert_eq!(net::nics(), 1, "selftest: want one NIC (virtio-net on slirp)");
    let n = net::nic_info(0).expect("nic");
    kprintln!(
        "selftest: netraw NIC 0: {} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, {} IOVA pages mapped, {} receive slots posted",
        n.kind,
        n.mac[0],
        n.mac[1],
        n.mac[2],
        n.mac[3],
        n.mac[4],
        n.mac[5],
        n.mapped_pages,
        n.posted
    );
    run_once(1);
    run_once(2);
    let u2 = usage();
    run_once(3);
    let u3 = usage();
    run_once(4);
    let u4 = usage();
    let (first, second) = (u3, u4);
    kprintln!(
        "selftest: netraw teardown (runs 2 -> 3 -> 4): heap blocks {} -> {} -> {}",
        u2.heap_blocks,
        u3.heap_blocks,
        u4.heap_blocks
    );
    kprintln!(
        "selftest: netraw teardown (run 4): frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, personality caps {} -> {}, threads {} -> {}, streams {} -> {}, NIC IOVA pages {} -> {}, rules {} -> {}, Ring-3 mesh lanes {} -> {}",
        first.owned_frames,
        second.owned_frames,
        first.page_tables,
        second.page_tables,
        first.heap_blocks,
        second.heap_blocks,
        first.agents,
        second.agents,
        first.personality_caps,
        second.personality_caps,
        first.sched_threads,
        second.sched_threads,
        first.streams,
        second.streams,
        first.nic_pages,
        second.nic_pages,
        first.rules,
        second.rules,
        first.net_lanes,
        second.net_lanes,
    );
    assert_eq!(u2, u3, "selftest: netraw run 3 leaked");
    assert_eq!(first, second, "selftest: netraw run 4 leaked");
    assert_eq!((second.streams, second.net_lanes), (0, 0), "selftest: netraw residue");
    kprintln!("selftest: netraw runs 3 and 4 each left every count as the run before: zero leaks");
    kprintln!("selftest: netraw OK");
}
