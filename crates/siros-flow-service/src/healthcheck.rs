//! The container health probe (issue #25): `siros-flow-service
//! healthcheck [addr]` GETs `/healthz` over a std TCP stream and exits
//! 0/1 — the scratch image's `HEALTHCHECK`, replacing the Debian
//! image's `curl` (scratch ships no shell, no curl). A library module
//! so the tests drive the same code the binary runs
//! (`tests/healthcheck.rs`); the issuer service's design (`service/src/
//! healthcheck.rs` in siros-issuer-core), mirrored so the family's
//! images behave identically down to the probe's name, exit semantics,
//! and the address word.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// The probe's default address: the image's bind on the loopback.
pub const DEFAULT_ADDR: &str = "127.0.0.1:8080";

/// The probe's total window: every phase (connect across ALL resolved
/// addresses, write, read) shares it. The chain it fits: this 3s < the
/// Docker HEALTHCHECK's 5s, and the handler's own issuer request allows
/// 2s (`IssuerClient::reachable`) < this — the handler always finishes
/// before the probe expires.
const WINDOW: Duration = Duration::from_secs(3);

/// The status line's byte budget: a health route answers a tiny line;
/// a responder that never ends its line is bounded by this, not the
/// window alone.
const LINE_BUDGET: usize = 256;

/// Probe one `/healthz` endpoint over plain localhost HTTP: `addr` (a
/// `host:port` word, or [`DEFAULT_ADDR`] when absent), a **3-second
/// elapsed window** across every phase (not per-read — a trickling
/// responder cannot outlive it), and the STATUS CODE as the contract
/// (never the reason phrase — a rewriting proxy can lie in the text;
/// the three-digit code is the machine-readable truth): `HTTP/1.x 200`
/// exits 0, anything else (or a failure of any phase) exits 1. Std-only
/// by design: the probe rides the static musl binary with zero
/// dependency surface (no TLS on the loopback, no redirects — a health
/// route answering a redirect is not healthy).
pub fn probe(addr: Option<&str>) -> i32 {
    let addr = addr.unwrap_or(DEFAULT_ADDR);
    // The deadline starts BEFORE resolution: every phase — the DNS
    // lookup included — shares the window. A blocking `to_socket_addrs`
    // has no timeout of its own, so the resolver runs on a worker
    // thread waited on with the remaining window; a hanging lookup is
    // abandoned with the process (the probe is one-shot — the
    // HEALTHCHECK execs it fresh; no thread accumulates across runs).
    let deadline = Instant::now() + WINDOW;
    let addresses = {
        let (tx, rx) = std::sync::mpsc::channel();
        let word = addr.to_owned();
        std::thread::spawn(move || {
            let _ = tx.send(word.to_socket_addrs().map(|it| it.collect::<Vec<_>>()));
        });
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(Ok(addresses)) => addresses,
            Ok(Err(e)) => {
                eprintln!("siros-flow-service healthcheck: resolving {addr}: {e}");
                return 1;
            }
            Err(_) => {
                eprintln!(
                    "siros-flow-service healthcheck: resolving {addr}: the window closed before an answer"
                );
                return 1;
            }
        }
    };
    // EVERY resolved address, not the first: `localhost` can resolve
    // `::1` first while the service binds IPv4 only — the first
    // address failing must fall through to the next.
    if addresses.is_empty() {
        eprintln!("siros-flow-service healthcheck: resolving {addr}: no address");
        return 1;
    }

    // Connect: every address, the FAIR SHARE of the remaining window
    // bounding each try — a hanging first address (`::1` answering
    // nothing) cannot starve the healthy fallback behind it.
    let Some(mut stream) = connect_fair_share(&addresses, deadline) else {
        eprintln!(
            "siros-flow-service healthcheck: connect {addr}: no address answered within {WINDOW:?}"
        );
        return 1;
    };

    // Write the request, bounded by the remaining window.
    let remaining = deadline.saturating_duration_since(Instant::now());
    let _ = stream.set_write_timeout(Some(remaining));
    if let Err(e) = stream.write_all(
        format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    ) {
        eprintln!("siros-flow-service healthcheck: write: {e}");
        return 1;
    }

    // Read the STATUS LINE ONLY — never `read_to_end`: each read is
    // bounded by the remaining window, so the whole probe answers
    // within WINDOW even against a responder that never closes.
    let mut line: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    let mut terminated = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            eprintln!(
                "siros-flow-service healthcheck: read: the window closed before the status line"
            );
            return 1;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut byte) {
            // EOF without the terminator below is a TRUNCATED line —
            // handled after the loop, never parsed as healthy.
            Ok(0) => break,
            Ok(_) => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    terminated = true;
                    break;
                }
                if line.len() >= LINE_BUDGET {
                    break;
                }
            }
            Err(e) => {
                eprintln!("siros-flow-service healthcheck: read: {e}");
                return 1;
            }
        }
    }
    // A line truncated by EOF or the budget must never parse as
    // healthy: the terminator is the line's end of evidence — a
    // cut-mid-line `HTTP/1.1 200` is malformed, not a success.
    if !terminated {
        eprintln!(
            "siros-flow-service healthcheck: the status line arrived truncated ({} bytes, no terminator)",
            line.len()
        );
        return 1;
    }

    // The status line, read by its CODE token — `HTTP/1.1 503 upstream
    // returned 200 OK` (a lying reason phrase) fails, `HTTP/1.1 200
    // Healthy` (a nonstandard phrase) passes.
    let text = String::from_utf8_lossy(&line).into_owned();
    let mut parts = text.split_whitespace();
    let healthy = parts
        .next()
        // `HTTP/1.` + exactly ONE ASCII digit: `HTTP/1.garbage` is
        // malformed, not a version.
        .is_some_and(|version| {
            version.len() == 8
                && version.starts_with("HTTP/1.")
                && version.as_bytes()[7].is_ascii_digit()
        })
        && parts.next() == Some("200");
    if healthy {
        0
    } else {
        eprintln!("siros-flow-service healthcheck: unexpected status: {text}");
        1
    }
}

/// This attempt's share of the window: the remaining time divided by
/// the addresses still untried (never zero, never above the
/// remaining) — the starvation rule: a hanging address leaves the
/// window to the next, never consumes it.
fn fair_share(remaining: Duration, untried: usize) -> Duration {
    let untried = untried.max(1) as u64;
    Duration::from_millis((remaining.as_millis() as u64 / untried).max(1))
}

/// Connect through the resolved addresses under a shared deadline:
/// each attempt gets its [`fair_share`] of the window, so a timed-out
/// address cannot starve the fallbacks behind it.
fn connect_fair_share(addresses: &[std::net::SocketAddr], deadline: Instant) -> Option<TcpStream> {
    let total = addresses.len().max(1);
    for (index, address) in addresses.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let share = fair_share(remaining, total - index);
        if let Ok(connected) = TcpStream::connect_timeout(address, share) {
            return Some(connected);
        }
    }
    None
}
