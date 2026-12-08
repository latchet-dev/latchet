// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Reuse of the large buffers whole maps are written into.
//!
//! A whole map of a few thousand peers is hundreds of kilobytes. The static
//! build's allocator serves every allocation of that size with a fresh memory
//! mapping and unmaps it on free, so each map paid for zeroing and faulting in
//! every page and for an unmap that stalls the other build threads. A join
//! burst writes thousands of such maps; handing the written buffers back keeps
//! their pages mapped for the next build.
//!
//! The pool is small and bounded: it holds at most [POOLED] buffers of at most
//! one control frame each, whatever the burst. Only the length of a buffer is
//! ever read, so the bytes of an earlier map left in its spare capacity are
//! never sent.

use std::sync::Mutex;

use latchet_proto::control::LENGTH_PREFIX_LEN;
use latchet_proto::limits::MAX_CONTROL_FRAME;

/// Buffers kept for reuse. A few build workers each hold one while building
/// and connections hold one while writing it; beyond this the allocator is
/// used as usual.
const POOLED: usize = 8;

/// Below this the allocator keeps freed memory itself, so pooling gains
/// nothing.
const MIN_POOLED: usize = 128 * 1024;

/// The largest buffer worth keeping: one framed control frame.
const MAX_POOLED: usize = MAX_CONTROL_FRAME + LENGTH_PREFIX_LEN;

static POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// An empty buffer that can hold at least `capacity` bytes, reused when the
/// request is large enough to matter.
pub(crate) fn take(capacity: usize) -> Vec<u8> {
    if !(MIN_POOLED..=MAX_POOLED).contains(&capacity) {
        return Vec::with_capacity(capacity);
    }
    let reused = POOL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pop();
    let mut buffer = reused.unwrap_or_default();
    buffer.clear();
    buffer.reserve(capacity);
    buffer
}

/// Returns written frames so their memory serves the next map.
pub fn recycle(frames: Vec<Vec<u8>>) {
    for frame in frames {
        if !(MIN_POOLED..=MAX_POOLED).contains(&frame.capacity()) {
            continue;
        }
        let mut pool = POOL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if pool.len() >= POOLED {
            return;
        }
        pool.push(frame);
    }
}
