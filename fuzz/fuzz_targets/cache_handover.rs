//! What a process that takes over reads of the cache in memory of the one before.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| upstreamer::fuzz::cache_handover::input(data));
