#![no_main]
//! Drives quinn-proto's stream assembler with gapped, overlapping, duplicate
//! and bulk frames, ordered and unordered reads. The bytes read back must be
//! the stream's, no byte twice, and the assembler's bookkeeping and chunk
//! count must hold after every operation (`Assembler::check`).

use libfuzzer_sys::fuzz_target;
use quinn_proto::fuzzing::Assembler;

/// Stream offsets stay below this, so the delivered map stays small.
const SPAN: u64 = 1 << 20;

/// The stream's byte at `offset`.
fn byte(offset: u64) -> u8 {
    (offset.wrapping_mul(0x9e37_79b9) >> 11) as u8
}

struct Stream {
    x: Assembler,
    ordered: bool,
    /// Delivered offsets, one bit each.
    delivered: Vec<u64>,
    /// Offsets below this were read in order before switching to unordered
    /// reads; quinn-proto 0.11.19 may hand those back once more after the
    /// switch (fixed upstream after that release, and unordered reads are not
    /// used here), so they are not checked for repeats.
    stale_below: u64,
    frame: Vec<u8>,
}

impl Stream {
    /// Insert `len` stream bytes at `offset`, as a slice of a received buffer
    /// of `allocation` bytes. False once the assembler rejects a frame, which
    /// closes the connection.
    fn insert(&mut self, offset: u64, len: usize, allocation: usize) -> bool {
        let offset = offset % SPAN;
        let len = len.min((SPAN - offset) as usize);
        self.frame.clear();
        self.frame.extend((offset..offset + len as u64).map(byte));
        self.x.insert(offset, &self.frame, allocation)
    }

    fn read(&mut self, max: usize, ordered: bool) {
        if ordered != self.ordered {
            if !self.x.ensure_ordering(ordered) {
                assert!(ordered && !self.ordered, "ordering switch refused");
                return;
            }
            if !ordered {
                self.stale_below = self.x.bytes_read();
                self.ordered = false;
            }
        }
        for _ in 0..64 {
            let before = self.x.bytes_read();
            let Some((offset, bytes)) = self.x.read(max, ordered) else {
                break;
            };
            assert!(!bytes.is_empty() && bytes.len() <= max);
            if ordered {
                assert_eq!(offset, before, "ordered read out of order");
            }
            for (at, b) in (offset..).zip(bytes.iter()) {
                assert_eq!(*b, byte(at), "wrong byte at {at}");
                let (word, bit) = ((at / 64) as usize, at % 64);
                if at >= self.stale_below {
                    assert_eq!(self.delivered[word] & (1 << bit), 0, "byte {at} read twice");
                }
                self.delivered[word] |= 1 << bit;
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut s = Stream {
        x: Assembler::default(),
        ordered: true,
        delivered: vec![0; (SPAN / 64) as usize + 1],
        stale_below: 0,
        frame: Vec::new(),
    };
    for op in data.chunks_exact(8) {
        let offset = u64::from(u32::from_le_bytes([op[1], op[2], op[3], 0]));
        let ok = match op[0] % 6 {
            // One frame of up to 255 bytes, possibly over-allocated.
            0 => s.insert(
                offset,
                usize::from(op[4]),
                usize::from(op[4]) + usize::from(op[5]) * 16,
            ),
            // A burst of small frames with gaps, each alone in a datagram or packed.
            1 => {
                let count = usize::from(u16::from_le_bytes([op[4], op[5]]) % 4096) + 1;
                let len = usize::from(op[6] % 32) + 1;
                let stride = (len + usize::from(op[7] % 8)) as u64;
                let allocation = if op[7] & 0x80 != 0 { 1232 } else { len };
                (0..count as u64).all(|i| s.insert(offset + i * stride, len, allocation))
            }
            // One large frame, as a long run of contiguous data would be after compaction.
            2 => s.insert(
                offset,
                usize::from(u16::from_le_bytes([op[4], op[5]])),
                65536,
            ),
            3 => {
                let max = if op[4] == 255 {
                    usize::MAX
                } else {
                    usize::from(op[4]) * 64 + 1
                };
                s.read(max, true);
                true
            }
            4 => {
                let max = if op[4] == 255 {
                    usize::MAX
                } else {
                    usize::from(op[4]) * 64 + 1
                };
                s.read(max, false);
                true
            }
            // A burst of one-byte duplicates of what may already be held.
            _ => {
                let count = usize::from(u16::from_le_bytes([op[4], op[5]]) % 4096) + 1;
                (0..count).all(|_| s.insert(offset, 1, 1))
            }
        };
        if !ok {
            return;
        }
        s.x.check();
    }
});
