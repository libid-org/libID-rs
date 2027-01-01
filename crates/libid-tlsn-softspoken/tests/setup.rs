//! Which provers and verifiers set up a session with each other.

use std::{
    sync::atomic::{
        AtomicBool,
        Ordering,
    },
    time::Duration,
};

use tokio::{
    io::{
        duplex,
        DuplexStream,
    },
    time::timeout,
};

/// Longer than a setup takes in a debug build.
const LIMIT: Duration = Duration::from_secs(60);

/// A prover of `$tlsn` over `$socket`: whether its setup with the peer
/// completed. The server it names has no listener, so the session ends there.
macro_rules! sets_up {
    ($tlsn:ident, $socket:expr) => {{
        let socket: DuplexStream = $socket;
        let request = $tlsn::HttpRequest::builder()
            .uri("https://localhost/")
            .body($tlsn::HttpBody::new($tlsn::Bytes::new()))
            .expect("valid request");
        let complete = AtomicBool::new(false);
        let session = $tlsn::prover_generic(
            socket,
            request,
            |_, _| unreachable!("no server answers"),
            |step| {
                if step == $tlsn::ProverStep::MpcSetupComplete {
                    complete.store(true, Ordering::Relaxed);
                }
            },
        );
        timeout(LIMIT, session)
            .await
            .expect("the session ends by itself")
            .err()
            .expect("no server listens");
        complete.into_inner()
    }};
}

#[tokio::test(flavor = "multi_thread")]
async fn a_softspoken_prover_sets_up_with_a_softspoken_verifier() {
    let (prover, verifier) = duplex(1 << 23);
    let verifier = tokio::spawn(libid_tlsn_softspoken::verifier(verifier));
    assert!(sets_up!(libid_tlsn_softspoken, prover));
    verifier.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kos_prover_is_refused_by_a_softspoken_verifier() {
    let (prover, verifier) = duplex(1 << 23);
    let verifier = tokio::spawn(libid_tlsn_softspoken::verifier(verifier));
    assert!(!sets_up!(libid_tlsn, prover));
    verifier.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_softspoken_prover_is_refused_by_a_kos_verifier() {
    let (prover, verifier) = duplex(1 << 23);
    let verifier = tokio::spawn(libid_tlsn::verifier(verifier));
    assert!(!sets_up!(libid_tlsn_softspoken, prover));
    verifier.abort();
}
