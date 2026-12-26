//! The index a cache on disk leaves to the next process, with a checksum that holds.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| upstreamer::fuzz::cache_index::input(data));
