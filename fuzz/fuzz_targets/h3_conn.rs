//! HTTP/3 connections: the streams a client opens and what it sends on each, through the
//! HTTP/3 layer to the driver's judgment of every request head.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| upstreamer::fuzz::h3::input(data));
