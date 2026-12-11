//! Fixed-size ring entries (io_uring-style descriptors), encoded as words.

/// Largest entry, in 64-bit words.
pub const MAX_ENTRY_WORDS: usize = 16;

/// A fixed-size value stored in ring slots.
pub trait Entry: Copy {
    /// Encoded size in words (1..=[`MAX_ENTRY_WORDS`]).
    const WORDS: usize;
    /// Encode into exactly `WORDS` words.
    fn encode(&self, out: &mut [u64]);
    /// Decode from exactly `WORDS` words. Total: any bit pattern decodes
    /// (entries may come from untrusted peers).
    fn decode(words: &[u64]) -> Self;
}

impl Entry for u64 {
    const WORDS: usize = 1;
    fn encode(&self, out: &mut [u64]) {
        out[0] = *self;
    }
    fn decode(words: &[u64]) -> Self {
        words[0]
    }
}

/// Submission-queue entry (4 words, 32 bytes):
///
/// | word | bits   | field                     |
/// |------|--------|---------------------------|
/// | 0    | 0..16  | `opcode`                  |
/// | 0    | 16..32 | `flags`                   |
/// | 0    | 32..64 | `len`                     |
/// | 1    |        | `user_data` (echoed back) |
/// | 2    |        | `addr` (e.g. buffer offset)|
/// | 3    |        | `arg`                     |
///
/// Payloads are never inside the entry: `addr`/`len` name bytes in a shared
/// buffer that the consumer reads in place (zero-copy).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sqe {
    /// Operation.
    pub opcode: u16,
    /// Operation flags.
    pub flags: u16,
    /// Payload length in bytes.
    pub len: u32,
    /// Opaque tag returned in the completion.
    pub user_data: u64,
    /// Payload address/offset.
    pub addr: u64,
    /// Extra argument.
    pub arg: u64,
}

impl Entry for Sqe {
    const WORDS: usize = 4;
    fn encode(&self, out: &mut [u64]) {
        out[0] = u64::from(self.opcode) | (u64::from(self.flags) << 16) | (u64::from(self.len) << 32);
        out[1] = self.user_data;
        out[2] = self.addr;
        out[3] = self.arg;
    }
    fn decode(w: &[u64]) -> Self {
        Self {
            opcode: w[0] as u16,
            flags: (w[0] >> 16) as u16,
            len: (w[0] >> 32) as u32,
            user_data: w[1],
            addr: w[2],
            arg: w[3],
        }
    }
}

/// Completion-queue entry (2 words, 16 bytes): the submission's
/// `user_data` and a result (negative = error).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cqe {
    /// `user_data` of the submission this completes.
    pub user_data: u64,
    /// Result (negative errno-style codes for errors).
    pub result: i64,
}

impl Entry for Cqe {
    const WORDS: usize = 2;
    fn encode(&self, out: &mut [u64]) {
        out[0] = self.user_data;
        out[1] = self.result as u64;
    }
    fn decode(w: &[u64]) -> Self {
        Self { user_data: w[0], result: w[1] as i64 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqe_and_cqe_round_trip() {
        let s = Sqe { opcode: 7, flags: 0x8001, len: 0xdead_beef, user_data: u64::MAX, addr: 0x1000, arg: 42 };
        let mut w = [0; 4];
        s.encode(&mut w);
        assert_eq!(w[0], 7 | (0x8001 << 16) | (0xdead_beef << 32));
        assert_eq!(Sqe::decode(&w), s);
        let c = Cqe { user_data: 9, result: -38 };
        let mut w = [0; 2];
        c.encode(&mut w);
        assert_eq!(Cqe::decode(&w), c);
    }
}
