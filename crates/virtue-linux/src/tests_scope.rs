//! `/dev/aetherion-bus` (kernel and Ring-3 intents), `PR_AETHERION_CAPS`
//! (listing, irreversible restriction, child scopes) and directory
//! snapshots (`'P'` ioctls).

use super::*;
use crate::bus::{self, Command, Event, Field, Spec, Value};
use crate::caps::{self, kind};
use crate::dirsnap;
use dominion_bus::FieldType;

const O_RDONLY: u64 = 0;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200000;
const O_NONBLOCK: u64 = 0o4000;

impl World {
    fn bus_open(&mut self, pid: Id) -> i64 {
        let fd = self.open(pid, "/dev/aetherion-bus", O_RDWR | O_NONBLOCK);
        assert!(fd >= 0, "open /dev/aetherion-bus: {fd}");
        fd
    }

    fn bus_send(&mut self, pid: Id, fd: i64, c: &Command) -> i64 {
        let rec = bus::encode(c);
        let b = self.scratch(pid, rec.len().next_multiple_of(4096) as u64);
        self.poke(pid, b, &rec);
        let n = self.call(pid, nr::WRITE, &[fd as u64, b, rec.len() as u64]);
        if n >= 0 {
            assert_eq!(n as usize, rec.len(), "a record is written whole");
        }
        n
    }

    fn bus_recv(&mut self, pid: Id, fd: i64) -> Result<Event, i64> {
        let b = self.scratch(pid, 16384);
        let n = self.call(pid, nr::READ, &[fd as u64, b, 16384]);
        if n < 0 {
            return Err(n);
        }
        Ok(bus::parse_event(&self.peek(pid, b, n as usize)).expect("well-formed event"))
    }

    fn caps_list(&mut self, pid: Id) -> Vec<(u32, u32, u64)> {
        let b = self.scratch(pid, 4096);
        let n = self.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::LIST, b, 64]);
        assert!(n >= 0, "LIST: {n}");
        let raw = self.peek(pid, b, n as usize * caps::ENTRY);
        raw.chunks(caps::ENTRY).map(|e| (g32(e, 0), g32(e, 4), g64(e, 8))).collect()
    }

    fn rights_of(&mut self, pid: Id, k: u32) -> Option<u32> {
        self.caps_list(pid).into_iter().find(|e| e.0 == k).map(|e| e.1)
    }

    fn caps_op(&mut self, pid: Id, op: u64, a: u64, b: u64) -> i64 {
        self.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, op, a, b])
    }

    fn proc_audits(&self, pid: Id, kind: AuditKind) -> usize {
        let agent = self.l.procs[&pid].agent;
        self.h.reg.agent(agent).map_or(0, |a| a.audit().count(kind))
    }

    fn put(&mut self, pid: Id, path: &str, data: &[u8]) {
        let fd = self.open(pid, path, O_CREAT | O_WRONLY | O_TRUNC);
        assert!(fd >= 0, "create {path}: {fd}");
        assert_eq!(self.write_str(pid, fd, data), data.len() as i64);
        assert_eq!(self.call(pid, nr::CLOSE, &[fd as u64]), 0);
    }

    fn snap_create(&mut self, pid: Id, dir: i64) -> Result<(u64, [u8; 32]), i64> {
        let (r, out) = self.ioctl_raw(pid, dir, dirsnap::SNAP_CREATE, &[0; 40]);
        if r < 0 {
            return Err(r);
        }
        Ok((g64(&out, 0), out[8..40].try_into().unwrap()))
    }

    fn snap_id(&mut self, pid: Id, dir: i64, req: u32, id: u64) -> i64 {
        self.ioctl_raw(pid, dir, req, &id.to_le_bytes()).0
    }

    fn snap_list(&mut self, pid: Id, dir: i64) -> Vec<(u64, u64, [u8; 32])> {
        let buf = self.scratch(pid, 4096);
        let mut arg = [0u8; 16];
        p64(&mut arg, 0, buf);
        p32(&mut arg, 8, 64);
        let (r, out) = self.ioctl_raw(pid, dir, dirsnap::SNAP_LIST, &arg);
        assert_eq!(r, 0, "SNAP_LIST");
        let n = g32(&out, 12) as usize;
        let raw = self.peek(pid, buf, n * dirsnap::LIST_ENTRY);
        raw.chunks(dirsnap::LIST_ENTRY).map(|e| (g64(e, 0), g64(e, 8), e[16..48].try_into().unwrap())).collect()
    }
}

fn call(tag: u64, name: &str, fields: Vec<Field>) -> Command {
    Command::Call { tag, name: name.into(), fields }
}

fn inspect_schema(public: bool, name: &str) -> Command {
    Command::Register {
        name: name.into(),
        version: 1,
        public,
        fields: vec![Spec { name: "query".into(), ty: FieldType::Str { max: 64 }, required: true }],
    }
}

#[test]
fn bus_kernel_and_ring3_intents() {
    let mut w = world();
    let server = w.start("/bin/prog", &["server"], rw());
    let client = w.start("/bin/prog", &["client"], Rights::READ);
    let (sfd, cfd) = (w.bus_open(server), w.bus_open(client));
    assert_eq!(w.bus_recv(client, cfd), Err(-EAGAIN), "nothing queued");

    // A kernel intent: every process may call it, the kernel answers.
    assert!(w.bus_send(client, cfd, &call(7, "sys.status", vec![])) > 0);
    assert_eq!(w.bus_recv(client, cfd), Ok(Event::Reply { tag: 7, result: SYS_STATUS, data: vec![] }));
    assert_eq!(w.proc_audits(client, AuditKind::IntentSent), 1);
    // A field of the wrong type is refused before anything is sent.
    let bad = call(8, "sys.status", vec![Field { index: 0, value: Value::U64(1) }]);
    assert_eq!(w.bus_send(client, cfd, &bad), -EINVAL);
    assert_eq!(w.proc_audits(client, AuditKind::IntentRejected), 1);

    // Ring-3 intents live in `app`: writers register, readers cannot.
    assert_eq!(w.bus_send(client, cfd, &inspect_schema(false, "app.ai.inspect")), -EACCES);
    assert_eq!(w.bus_send(server, sfd, &inspect_schema(false, "sys.inspect")), -EPERM);
    assert!(w.bus_send(server, sfd, &inspect_schema(false, "app.ai.inspect")) > 0);
    assert_eq!(w.bus_send(server, sfd, &inspect_schema(false, "app.ai.inspect")), -EEXIST);

    // Discovery conveys no authority; calling needs EXECUTE (audited).
    assert!(w.bus_send(client, cfd, &Command::Describe { tag: 9, name: "app.ai.inspect".into() }) > 0);
    match w.bus_recv(client, cfd).unwrap() {
        Event::Schema { tag: 9, name, flags, fields, .. } => {
            assert_eq!(name, "app.ai.inspect");
            assert_eq!(flags, bus::schema_flags::RING3, "served from Ring 3, not callable");
            assert_eq!(fields.len(), 1);
        }
        e => panic!("{e:?}"),
    }
    let q = |s: &str| vec![Field { index: 0, value: Value::Str(s.as_bytes().to_vec()) }];
    assert_eq!(w.bus_send(client, cfd, &call(10, "app.ai.inspect", q("why"))), -EACCES);
    assert_eq!(w.proc_audits(client, AuditKind::IntentDenied), 1);

    // The handler grants EXECUTE to that process; the call is delivered.
    let grant = Command::Grant { pid: client as u32, rights: 4, name: "app.ai.inspect".into() };
    assert!(w.bus_send(server, sfd, &grant) > 0);
    assert!(w.bus_send(client, cfd, &call(11, "app.ai.inspect", q("why"))) > 0);
    let token = match w.bus_recv(server, sfd).unwrap() {
        Event::Delivery { token, pid, name, fields } => {
            assert_eq!((pid, name.as_str(), fields), (client as u32, "app.ai.inspect", q("why")));
            token
        }
        e => panic!("{e:?}"),
    };
    let answer = Command::Answer { token, result: 3, data: b"three reasons".to_vec() };
    assert!(w.bus_send(server, sfd, &answer) > 0);
    assert_eq!(w.bus_send(server, sfd, &answer), -ENOENT, "answered once");
    assert_eq!(w.bus_recv(client, cfd), Ok(Event::Reply { tag: 11, result: 3, data: b"three reasons".to_vec() }));
    assert_eq!(w.proc_audits(server, AuditKind::IntentHandled), 1);

    // A blocking reader is woken by the delivery.
    assert_eq!(w.call(server, nr::FCNTL, &[sfd as u64, 4, O_RDWR]), 0);
    let buf = w.scratch(server, 16384);
    assert_eq!(w.sys(server, nr::READ, &[sfd as u64, buf, 16384]), Out::Blocked(None));
    assert!(w.bus_send(client, cfd, &call(12, "app.ai.inspect", q("again"))) > 0);
    assert!(w.take_woken(server));
    let n = match w.resume(server) {
        Out::Val(n) => n as usize,
        o => panic!("{o:?}"),
    };
    let Event::Delivery { token, .. } = bus::parse_event(&w.peek(server, buf, n)).unwrap() else { panic!() };
    // The handler goes away: pending callers get ECONNRESET, the schema is
    // withdrawn after the lock.
    let _ = token;
    assert_eq!(w.call(server, nr::CLOSE, &[sfd as u64]), 0);
    assert_eq!(w.bus_recv(client, cfd), Ok(Event::Reply { tag: 12, result: -ECONNRESET, data: vec![] }));
    assert!(w.h.bus.find("app.ai.inspect").is_none(), "withdrawn");

    // A PUBLIC intent: anyone may call (an EXECUTE copy is minted for them).
    let sfd = w.bus_open(server);
    assert!(w.bus_send(server, sfd, &inspect_schema(true, "app.ai.public")) > 0);
    assert!(w.bus_send(client, cfd, &call(13, "app.ai.public", q("hi"))) > 0);
    let Event::Delivery { token, .. } = w.bus_recv(server, sfd).unwrap() else { panic!() };
    assert!(w.bus_send(server, sfd, &Command::Answer { token, result: 0, data: vec![] }) > 0);
    assert_eq!(w.bus_recv(client, cfd), Ok(Event::Reply { tag: 13, result: 0, data: vec![] }));
    assert!(w.caps_list(client).iter().filter(|e| e.0 == kind::INTENT).count() >= 2, "kernel + public intent");
    assert!(w.bus_send(server, sfd, &Command::Retire { name: "app.ai.public".into() }) > 0);
    assert_eq!(w.bus_send(client, cfd, &call(14, "app.ai.public", q("hi"))), -ENOENT);
    // Malformed records are refused whole.
    let b = w.scratch(client, 4096);
    w.poke(client, b, &[1, 0, 0, 0, 24, 0, 0, 0]);
    assert_eq!(w.call(client, nr::WRITE, &[cfd as u64, b, 8]), -EINVAL);

    for (pid, fd) in [(server, sfd), (client, cfd)] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
        w.exit(pid, 0);
        w.l.reap(pid);
    }
    assert_eq!(w.l.bus_residue(), (0, 0, 0));
    w.assert_no_leaks();
}

#[test]
fn caps_restrict_and_child_scope() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let held = w.caps_list(pid);
    assert_eq!(w.rights_of(pid, kind::VOLUME), Some(7), "writers: READ | WRITE | EXECUTE");
    assert_eq!(w.rights_of(pid, kind::APP_NAMESPACE), Some(2));
    assert_eq!(w.rights_of(pid, kind::NET_POLICY), Some(3));
    assert_eq!(held.iter().filter(|e| e.0 == kind::INTENT).map(|e| e.1).collect::<Vec<_>>(), vec![4]);
    // Every handle names a live capability in the process's own table.
    let agent = w.l.procs[&pid].agent;
    let vol = w.l.procs[&pid].vol.unwrap();
    assert_eq!(held.iter().find(|e| e.0 == kind::VOLUME).unwrap().2, vol.handle());
    assert!(w.h.reg.lookup(agent, vol, Rights::WRITE).is_ok());

    // A child scope: children of this process may only read the volume.
    assert_eq!(w.caps_op(pid, caps::op::SET_CHILD_SCOPE, u64::from(kind::VOLUME), 1), 0);
    assert_eq!(w.caps_op(pid, caps::op::GET_CHILD_SCOPE, u64::from(kind::VOLUME), 0), 1);
    assert_eq!(w.caps_op(pid, caps::op::SET_CHILD_SCOPE, 99, 1), -EINVAL);
    assert_eq!(w.caps_op(pid, caps::op::SET_CHILD_SCOPE, 1, 8), -EINVAL, "GRANT is not the process's");
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.rights_of(child, kind::VOLUME), Some(1));
    assert_eq!(w.open(child, "/tmp/child", O_CREAT | O_WRONLY), -EACCES);
    assert_eq!(w.slurp(child, "/etc/motd"), b"hello aetherion\n");
    // A read-only volume makes it a reader: the reader's set of the rest.
    assert_eq!(w.rights_of(child, kind::APP_NAMESPACE), None);
    assert_eq!(w.rights_of(child, kind::NET), Some(1));
    assert_eq!(w.rights_of(child, kind::INPUT), Some(1));
    assert_eq!(w.caps_op(child, caps::op::GET_CHILD_SCOPE, u64::from(kind::VOLUME), 0), 1, "inherited");
    w.exit(child, 0);
    w.l.reap(child);

    // The parent restricts itself: irreversible, descriptors opened before
    // keep theirs.
    let early = w.open(pid, "/tmp/early", O_CREAT | O_WRONLY);
    assert!(early >= 0);
    assert_eq!(w.caps_op(pid, caps::op::RESTRICT, u64::from(kind::VOLUME), 1 | 4), 0);
    assert_eq!(w.rights_of(pid, kind::VOLUME), Some(5));
    assert_eq!(w.open(pid, "/tmp/x", O_CREAT | O_WRONLY), -EACCES);
    assert_eq!(w.write_str(pid, early, b"still mine"), 10);
    assert_eq!(w.caps_op(pid, caps::op::RESTRICT, u64::from(kind::VOLUME), 7), 0, "no-op");
    assert_eq!(w.rights_of(pid, kind::VOLUME), Some(5), "never widened");
    assert!(w.h.reg.lookup(agent, vol, Rights::READ).is_err(), "the old capability is gone");
    assert_eq!(w.caps_op(pid, caps::op::RESTRICT, u64::from(kind::POWER), 0), 0);
    assert_eq!(w.rights_of(pid, kind::POWER), None, "dropped entirely");
    assert_eq!(w.caps_op(pid, caps::op::RESTRICT, u64::from(kind::POWER), 0), -ENOENT);
    assert_eq!(w.caps_op(pid, caps::op::RESTRICT, u64::from(kind::INTENT), 0), -EINVAL);
    assert!(w.l.procs[&pid].narrowed);
    assert_eq!(w.call(pid, nr::CLOSE, &[early as u64]), 0);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn revoking_the_personality_reaches_every_child() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.caps_op(pid, caps::op::SET_CHILD_SCOPE, 0, 1 | 2 | 4), 0);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.slurp(child, "/etc/motd"), b"hello aetherion\n");
    let root = w.l.config().vol.unwrap();
    let me = w.me;
    assert!(w.h.reg.revoke(me, root).unwrap() >= 2);
    for p in [pid, child] {
        assert_eq!(w.open(p, "/etc/motd", O_RDONLY), -EACCES);
        assert_eq!(w.rights_of(p, kind::VOLUME), None, "listed only while live");
    }
    for p in [child, pid] {
        w.exit(p, 0);
        w.l.reap(p);
    }
}

#[test]
fn directory_snapshots_rewind_only_their_scope() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let d = w.cstr(pid, "/tmp/scope");
    assert_eq!(w.call(pid, nr::MKDIR, &[d, 0o755]), 0);
    w.put(pid, "/tmp/scope/a", b"original");
    w.put(pid, "/tmp/outside", b"before");
    let dir = w.open(pid, "/tmp/scope", O_RDONLY | O_DIRECTORY);
    assert!(dir >= 0);
    let (id, digest) = w.snap_create(pid, dir).unwrap();
    assert_eq!(w.snap_list(pid, dir), vec![(id, w.snap_list(pid, dir)[0].1, digest)]);

    w.put(pid, "/tmp/scope/a", b"changed!");
    w.put(pid, "/tmp/scope/new", b"created after");
    w.put(pid, "/tmp/outside", b"after");
    // A file cache would keep the old bytes: refused while one lives.
    let f = w.open(pid, "/tmp/scope/a", O_RDWR);
    let m = w.call(pid, nr::MMAP, &[0, 4096, 3, 1, f as u64, 0]);
    assert!(m > 0);
    assert_eq!(w.snap_id(pid, dir, dirsnap::SNAP_ROLLBACK, id), -EBUSY);
    assert_eq!(w.call(pid, nr::MUNMAP, &[m as u64, 4096]), 0);
    assert_eq!(w.call(pid, nr::CLOSE, &[f as u64]), 0);
    w.l.shm_note();
    w.l.shm_sweep();
    w.pump();
    assert_eq!(w.snap_id(pid, dir, dirsnap::SNAP_ROLLBACK, id), 0);
    assert_eq!(w.slurp(pid, "/tmp/scope/a"), b"original");
    assert_eq!(w.open(pid, "/tmp/scope/new", O_RDONLY), -ENOENT);
    assert_eq!(w.slurp(pid, "/tmp/outside"), b"after", "outside the scope: untouched");
    assert_eq!(w.snap_id(pid, dir, dirsnap::SNAP_ROLLBACK, id + 1000), -ENOENT);

    // Another directory does not see this one's snapshots.
    let tmp = w.open(pid, "/tmp", O_RDONLY | O_DIRECTORY);
    assert!(w.snap_list(pid, tmp).is_empty());
    assert_eq!(w.snap_id(pid, tmp, dirsnap::SNAP_ROLLBACK, id), -ENOENT);
    assert_eq!(w.call(pid, nr::CLOSE, &[tmp as u64]), 0);

    // Readers list, writers create / rewind / drop.
    let reader = w.start("/bin/prog", &["reader"], Rights::READ);
    let rdir = w.open(reader, "/tmp/scope", O_RDONLY | O_DIRECTORY);
    assert_eq!(w.snap_list(reader, rdir).len(), 1);
    assert_eq!(w.snap_create(reader, rdir), Err(-EACCES));
    assert_eq!(w.snap_id(reader, rdir, dirsnap::SNAP_DROP, id), -EACCES);
    assert_eq!(w.call(reader, nr::CLOSE, &[rdir as u64]), 0);
    w.exit(reader, 0);
    w.l.reap(reader);

    assert_eq!(w.snap_id(pid, dir, dirsnap::SNAP_DROP, id), 0);
    assert!(w.snap_list(pid, dir).is_empty());
    // A regular file is not a scope.
    let f = w.open(pid, "/tmp/outside", O_RDONLY);
    assert_eq!(w.ioctl_raw(pid, f, dirsnap::SNAP_CREATE, &[0; 40]).0, -ENOTTY);
    for fd in [f, dir] {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    }
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
