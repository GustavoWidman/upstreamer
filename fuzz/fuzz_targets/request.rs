#![no_main]

use libfuzzer_sys::fuzz_target;
use std::cell::RefCell;
use upstreamer::codec::Requests;

thread_local! {
    static REQUESTS: RefCell<Requests> = RefCell::new(Requests::default());
}

fuzz_target!(|data: &[u8]| REQUESTS.with_borrow_mut(|r| r.check(data)));
