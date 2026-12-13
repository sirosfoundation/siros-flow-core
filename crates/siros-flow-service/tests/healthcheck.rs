//! The container health probe's own tests (issue #25): a std-only
//! HTTP responder stands in for the service on a loopback port — the
//! probe exits 0 against a healthy `/healthz`, 1 against a refused
//! port, 1 against a non-200 status, all through the same `healthcheck`
//! module the binary's subcommand dispatches (the issuer service's
//! `service/tests/healthcheck.rs` shape, mirrored).

use std::io::{Read, Write};
use std::net::TcpListener;

use siros_flow_service::healthcheck::{probe, DEFAULT_ADDR};

/// A tiny std HTTP responder: answers every request with `status`.
fn serve(status: &'static str) -> std::io::Result<String> {
    serve_with(status, false)
}

/// The same responder, optionally never closing the connection — the
/// probe must decide on the STATUS LINE alone, never wait for EOF.
fn serve_with(status: &'static str, keep_open: bool) -> std::io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener
        .local_addr()
        .expect("the listener's address")
        .to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (mut stream, _) = match stream.peek(&mut [0u8; 1]) {
                Ok(_) => (stream, ()),
                Err(_) => continue,
            };
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let _ = stream
                .write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes());
            let _ = stream.flush();
            if keep_open {
                // Park the connection: the probe decides on the line,
                // never on EOF (the old read_to_end hung here).
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
        }
    });
    Ok(addr)
}

#[test]
fn the_probe_passes_a_healthy_healthz() {
    let addr = serve("200 OK").expect("the test responder");
    assert_eq!(
        probe(Some(&addr)),
        0,
        "a healthy /healthz exits 0 (the HEALTHCHECK's own contract)"
    );
}

#[test]
fn the_probe_decides_on_the_status_code_never_the_phrase() {
    // The code alone decides: a lying reason phrase ("503 upstream
    // returned 200 OK") must fail, a nonstandard phrase on 200
    // ("200 Healthy") must pass.
    for (status, expect) in [
        ("200 OK", 0),
        ("200 Healthy", 0),
        ("503 Service Unavailable", 1),
        ("503 upstream returned 200 OK", 1),
    ] {
        let addr = serve(status).expect("the test responder");
        assert_eq!(
            probe(Some(&addr)),
            expect,
            "the status line {status:?} must exit {expect}"
        );
    }
}

#[test]
fn the_probe_refuses_a_refused_port() {
    // A listener bound then dropped: the port answers nothing.
    let addr = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the listener");
        listener.local_addr().expect("the address").to_string()
    };
    assert_eq!(
        probe(Some(&addr)),
        1,
        "a refused port must fail the HEALTHCHECK (the old default backend's recursion was worse: it hung)"
    );
}

#[test]
fn the_default_address_is_the_images_bind() {
    assert_eq!(DEFAULT_ADDR, "127.0.0.1:8080");
}

/// A raw-bytes responder: writes `payload`, then closes (or parks).
fn serve_raw(payload: &'static str, keep_open: bool) -> std::io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener
        .local_addr()
        .expect("the listener's address")
        .to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (mut stream, _) = match stream.peek(&mut [0u8; 1]) {
                Ok(_) => (stream, ()),
                Err(_) => continue,
            };
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(payload.as_bytes());
            let _ = stream.flush();
            if keep_open {
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
        }
    });
    Ok(addr)
}

#[test]
fn the_probe_refuses_a_truncated_status_line() {
    // A responder that answers `HTTP/1.1 200 OK` WITHOUT the line
    // terminator and closes: the cut-mid-line answer is malformed,
    // never healthy (a truncated `2000` could otherwise parse `200`).
    let addr = serve_raw("HTTP/1.1 200 OK\r", false).expect("the test responder");
    assert_eq!(probe(Some(&addr)), 1, "a truncated status line refuses");
}

#[test]
fn the_probe_refuses_an_unterminated_budget_overflow() {
    // More than LINE_BUDGET bytes with no terminator: the budget cuts
    // the line early — INSIDE the window, before the reads can park
    // until it closes (the responder never sends \n and never closes).
    let mut payload = String::from("HTTP/1.1 200 ");
    payload.push_str(&"x".repeat(512));
    let addr = serve_raw_leaky(&payload);
    let started = std::time::Instant::now();
    assert_eq!(
        probe(Some(&addr)),
        1,
        "a line over the budget without a terminator refuses"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "the budget cuts it off inside the window (the responder never closes)"
    );
}

/// The budget-overflow responder: a runtime payload (String), parked
/// after writing — `serve_raw` takes &'static str, this one leaks the
/// payload into it.
fn serve_raw_leaky(payload: &str) -> String {
    let payload: &'static str = Box::leak(payload.to_owned().into_boxed_str());
    serve_raw(payload, true).expect("the test responder")
}

#[test]
fn a_name_that_resolves_nowhere_refuses_inside_the_window() {
    // The resolution is bounded by the window (the worker thread is
    // abandoned with the one-shot process when the window closes).
    let started = std::time::Instant::now();
    assert_eq!(
        probe(Some("name-that-resolves-nowhere.invalid:8080")),
        1,
        "an unresolvable name refuses"
    );
    // The window plus scheduling slack: a stalling resolver IS the
    // window expiring (correct behavior — 1), so the elapsed time is
    // the full 3s, and the assertion must allow for it.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3) + std::time::Duration::from_secs(1),
        "the resolution refuses within the window plus slack"
    );
}

#[test]
fn the_probe_decides_on_the_status_line_never_eof() {
    // A responder that answers 200 but never closes: the probe decides
    // on the line alone (the old read_to_end outlived every window).
    let addr = serve_with("200 OK", true).expect("the test responder");
    let started = std::time::Instant::now();
    assert_eq!(probe(Some(&addr)), 0, "the status line alone decides");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "the probe answers within its window even against a parked connection"
    );
}

#[test]
fn the_probe_tries_every_resolved_address() {
    // `localhost` may resolve ::1 FIRST while the service binds IPv4
    // only: the probe must fall through the resolutions to the
    // listener that actually answers, not fail on the first miss.
    let addr = serve("200 OK").expect("the test responder");
    let port = addr.rsplit(':').next().expect("the port").to_owned();
    assert_eq!(
        probe(Some(&format!("localhost:{port}"))),
        0,
        "a localhost word must reach the 127.0.0.1 listener whichever order /etc/hosts resolves"
    );
}

/// A trickle responder: one byte every `interval` up to `count`, then
/// parked — no terminator, no budget overflow, just a slow drip. A
/// per-read timeout would let it outlive the probe's total window.
fn serve_trickle(count: usize, interval: std::time::Duration) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("the listener");
    let addr = listener
        .local_addr()
        .expect("the listener's address")
        .to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = match stream.peek(&mut [0u8; 1]) {
                Ok(_) => stream,
                Err(_) => continue,
            };
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            for _ in 0..count {
                let _ = stream.write_all(b"x");
                let _ = stream.flush();
                std::thread::sleep(interval);
            }
            // Park: never the terminator, never EOF.
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    });
    addr
}

#[test]
fn the_probe_bounds_a_trickling_responder_by_the_total_window() {
    // One byte every 300ms, forever (no terminator, no budget cap): a
    // fresh per-read timeout would outlive Docker's 5s window — the
    // shared ELAPSED deadline must cut it off at 3s.
    let addr = serve_trickle(usize::MAX, std::time::Duration::from_millis(300));
    let started = std::time::Instant::now();
    assert_eq!(
        probe(Some(&addr)),
        1,
        "a trickling responder without a status line refuses"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3) + std::time::Duration::from_secs(1),
        "the SHARED deadline (not per-read) bounds the trickle, well before Docker's 5s"
    );
}

#[test]
fn a_malformed_http_version_refuses() {
    // The version token must be `HTTP/1.<one ASCII digit>:
    // `HTTP/1.garbage` with a 200 code is malformed, not healthy.
    // (The raw responder — serve_with would prefix a well-formed
    // version and bury the case.)
    let addr = serve_raw("HTTP/1.garbage 200 OK\r\n", false).expect("the test responder");
    assert_eq!(probe(Some(&addr)), 1, "a malformed version refuses");
}
