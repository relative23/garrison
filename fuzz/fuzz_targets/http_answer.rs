//! A server's answer to an HTTP request, as Garrison's own client reads it
//! (`garrison_checks::fetch`): no input panics, an answer is read only once
//! its head is whole, a whole answer has a whole head, a body unpacks to no
//! more than its limit, and an answer is said to be cut only where the server
//! sent its body compressed.
#![no_main]

use garrison_collector::fetch::{Needs, enough, parse};
use libfuzzer_sys::fuzz_target;

/// What a compressed body may unpack to (`UNPACKED` in `fetch/answer.rs`).
const UNPACKED: usize = 4 * 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    let head = enough(data, Needs::Head);
    if enough(data, Needs::Whole) {
        assert!(head, "a whole answer without a whole head");
    }
    let Some(answer) = parse(data) else {
        return;
    };
    assert!(head, "an answer read before its head ended");
    // Text read from bytes that are not UTF-8 takes up to three bytes for
    // each byte it replaces.
    let most = 3 * data.len().max(UNPACKED);
    assert!(answer.body.len() <= most, "{} > {most}", answer.body.len());
    if answer.cut.is_some() {
        let end = data
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or(data.len());
        let said = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
        assert!(said.contains("gzip"), "cut without a compressed body");
    }
});
