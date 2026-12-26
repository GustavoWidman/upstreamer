//! The cache's rules: an origin's response, two requests, a 304 and a clock.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| upstreamer::fuzz::cache_policy::input(data));
