//! A tunnel's message between a predecessor and its successor, as the successor decodes it:
//! whatever the bytes are, an error or a tunnel within its bounds that encodes back to them.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| upstreamer::fuzz::tunnel::input(data));
