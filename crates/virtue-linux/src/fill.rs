//! Demand paging of file-backed memory: the personality's half.
//!
//! [`Mm`](crate::mm::Mm) records which file bytes belong where (program
//! images pinned to what was measured, read-only private file mappings);
//! a page that needs them fails a fault or a kernel copy with the internal
//! [`EFILL`] and records a [`FillReq`]. Under the personality lock nothing
//! can read the volume, so the fill is a job:
//!
//! * **A Ring-3 fault** ([`Linux::fault`]) returns
//!   [`Dispatch::Job`](crate::Dispatch::Job); the kernel runs it without
//!   the lock, hands it back with
//!   [`Linux::job_done`] (which installs the pages into the address space,
//!   if it still wants them) and dispatches the fault again.
//! * **A kernel copy** inside a system call (`write` from `.rodata`, a path
//!   in a mapped file) makes the call return `EFILL`, whatever the handler
//!   did with the error: [`Linux::syscall`] runs the fill and replays the
//!   call. Fills leave nothing in the call's job log (they only add pages
//!   the call would have read anyway), so the replay rule holds: a handler
//!   reads user memory before it changes anything, and a kernel *write*
//!   never needs a fill (writable file pages are filled eagerly, and
//!   `mprotect` adding write fills its range first).
//!
//! A fill that fails (an I/O error, or a pinned program whose file no
//! longer matches its measurement) marks its pages: a fault there is
//! `SIGBUS` (`BUS_ADRERR`), a copy `EFAULT`.
//!
//! Files that back memory are protected like Linux protects running
//! programs: opening a program image for writing or truncating it is
//! `ETXTBSY`, and unlinking or renaming over a mapped file first reads in
//! every page not filled yet ([`Linux::before_removal`]), then lets go of
//! the file once it is gone ([`Linux::after_removal`],
//! [`Mm::detach`](crate::mm::Mm::detach)), so the old contents stay.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use cherub_cap::CapId;
use cherub_fs::ObjectKind;
use ophanim_agent::AgentId;

use crate::errno::Errno;
use crate::jobs::{EDEFER, FsJob, FsVal, Job};
use crate::linux::{Id, Linux};
use crate::mm::{EFILL, FILL_POOL, FillBufs, FillReq, UserSpace};

/// Internal "wait for an address space a job has checked out" marker.
pub(crate) const EMMWAIT: Errno = (1 << 20) | 2;

impl<S: UserSpace> Linux<S> {
    /// A fill some address space asked for (the first; the others ask again
    /// on the replay), as a job.
    pub(crate) fn take_fill(&mut self) -> Option<Job<S>> {
        let mut found = None;
        for (&id, slot) in self.mms.iter_mut() {
            let Some(mm) = slot.mm.as_mut() else { continue };
            if let Some(req) = mm.take_want()
                && found.is_none()
            {
                found = Some((id, req));
            }
        }
        found.map(|(id, req)| self.fill_job(id, req))
    }

    /// The fill for address space `mm` is back.
    pub(crate) fn fill_done(&mut self, mm: u64, req: &FillReq, data: Result<&[u8], Errno>) {
        self.stats.file_fills += 1;
        if data.is_err() {
            self.stats.fill_errors += 1;
        }
        if let Some(m) = self.mms.get_mut(&mm).and_then(|s| s.mm.as_mut()) {
            m.install(req, data);
        }
    }

    /// The fill a Ring-3 fault on `tid` needs, as a job.
    pub(crate) fn fault_fill(&mut self, tid: Id) -> Option<Job<S>> {
        let id = self.mm_id(tid).ok()?;
        let req = self.mms.get_mut(&id)?.mm.as_mut()?.take_want()?;
        Some(self.fill_job(id, req))
    }

    /// A fill job for `mm`, with a pooled buffer set when there is one.
    fn fill_job(&mut self, mm: u64, req: FillReq) -> Job<S> {
        let bufs = match self.fill_pool.pop() {
            Some(b) => {
                self.stats.fill_buffers_reused += 1;
                b
            }
            None => FillBufs::default(),
        };
        Job::fill(mm, req, bufs)
    }

    /// A fill job's buffers are back: kept for the next fill, or (pool
    /// full, or no process left to fault) released after the lock drops.
    pub(crate) fn fill_pool_put(&mut self, bufs: FillBufs) {
        if self.fill_pool.len() < FILL_POOL && !self.procs.is_empty() {
            self.fill_pool.push(bufs);
        } else {
            self.deferred.fill_bufs.push(bufs);
        }
    }

    /// File backings still held by anything (0 once every process and
    /// checkpoint is gone and the deferred work ran).
    pub fn backing_residue(&self) -> usize {
        self.tally.live()
    }

    /// Objects mapped by some address space (`pinned`: program images, which
    /// cannot be opened for writing: `ETXTBSY`). A space checked out by a job
    /// is not seen: it is a fork's parent, whose child maps the same.
    pub(crate) fn mapped_objects(&self, pinned: bool) -> Vec<u64> {
        let mut set = BTreeSet::new();
        for slot in self.mms.values() {
            if let Some(mm) = &slot.mm {
                set.extend(mm.objects(pinned));
            }
        }
        set.into_iter().collect()
    }

    /// Before object `obj` leaves the volume (unlink, rename over it): read
    /// in every page of it that is not filled yet, in every address space
    /// (`EFILL` while one is missing; `EMMWAIT` while a space is checked
    /// out). Changes nothing but filled pages, so the call's jobs replay
    /// the same way. `true`: something maps it.
    fn fill_object(&mut self, obj: u64) -> Result<bool, Errno> {
        if !self.mms.values().any(|s| s.mm.as_ref().is_some_and(|m| m.maps_object(obj))) {
            return Ok(false);
        }
        if let Some((&id, _)) = self.mms.iter().find(|(_, s)| s.mm.is_none()) {
            let who = self.caller;
            if let Some(slot) = self.mms.get_mut(&id) {
                slot.waiters.insert(who);
            }
            return Err(EMMWAIT);
        }
        for slot in self.mms.values_mut() {
            let Some(mm) = slot.mm.as_mut() else { continue };
            if let Some(req) = mm.unfilled_of(obj) {
                mm.set_want(req);
                return Err(EFILL);
            }
        }
        Ok(true)
    }
}

impl<S: UserSpace> Linux<S> {
    /// File `path` may be about to leave the volume (unlink, rename over
    /// it): if it backs memory, read that memory in first (jobs: a stat
    /// with the caller's authority, then fills). Nothing to do if it is
    /// not mapped or does not exist (the operation itself reports that).
    /// `Some(obj)`: once the removal succeeded (the call's last job), hand
    /// it to [`after_removal`](Self::after_removal).
    pub(crate) fn before_removal(&mut self, agent: AgentId, vol: CapId, path: &str) -> Result<Option<u64>, Errno> {
        if self.mapped_objects(false).is_empty() {
            return Ok(None);
        }
        let st = match self.fs(FsJob::Stat { agent, vol, path: path.into() }) {
            Ok(FsVal::Stat(st)) => st,
            Err(EDEFER) => return Err(EDEFER),
            _ => return Ok(None),
        };
        // Another name keeps the file (a hard link): nothing leaves.
        if st.kind != ObjectKind::File || st.nlink > 1 {
            return Ok(None);
        }
        Ok(self.fill_object(st.obj)?.then_some(st.obj))
    }

    /// Object `obj` left the volume: every address space lets go of it
    /// (its pages, all filled by [`before_removal`](Self::before_removal),
    /// stay as private copies). A space a fork had checked out meanwhile
    /// keeps its pieces: a later fill of them fails (`SIGBUS`), as after a
    /// directory rollback.
    pub(crate) fn after_removal(&mut self, obj: Option<u64>) {
        let Some(obj) = obj else { return };
        for slot in self.mms.values_mut() {
            if let Some(mm) = slot.mm.as_mut() {
                mm.detach(obj);
            }
        }
    }
}
