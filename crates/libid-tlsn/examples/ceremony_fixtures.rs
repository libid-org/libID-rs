//! The ceremony session fixtures the contracts verify, generated.
//!
//! Four records, two per launch platform, built the way a ceremony builds
//! them minus the MPC. Each request is composed as the browser composes it,
//! the token body from the profile's field list, and driven through hyper's
//! http1 client, the encoder under tlsn's prover, against a scripted platform
//! answering as X and GitHub answer. The reveal layouts are
//! `libid_transcript::ceremony`'s, the commitments are tlsn's SHA-256
//! plaintext hashes, the record is `AttestedData::from_observed`, which is
//! the notary's path, and the signature is the notary's: EIP-191 over the
//! record's keccak, by anvil #0, the key the contract tests trust.
//!
//! What a real session adds is the MPC and the platform's own bytes. What
//! this adds over the hand-composed fixtures is everything else: hyper's
//! spelling of the head, the layouts as the crate computes them, the record
//! as the notary encodes it, and a verifier derived from the same digest the
//! contracts derive, so the records verify with these signatures unedited.
//!
//! Deterministic: a fixed clock, fixed blinders, fixed bodies. Regenerate and
//! compare.
//!
//! ```sh
//! cargo run -p libid-tlsn --example ceremony_fixtures -- <dir>
//! ```

use std::path::PathBuf;

use http_body_util::{
    BodyExt,
    Full,
};
use hyper::{
    body::Bytes,
    client::conn::http1,
};
use hyper_util::rt::TokioIo;
use libid_crypto::{
    hex_to_signing_key,
    keccak256,
    EthClaimSigner,
    EthPublicKey,
};
use libid_tlsn::{
    attest::{
        FromObserved,
        ObservedSession,
    },
    CommitmentOpening,
};
use libid_transcript::{
    attestation::AttestedData,
    ceremony::{
        profiles,
        Layout,
        TokenBody,
    },
    AttestationWire,
};
use serde::Serialize;
use tlsn::{
    config::prove::ProveConfig,
    hash::{
        HashAlgId,
        HashAlgorithm,
        Sha256,
        TypedHash,
    },
    transcript::{
        hash::PlaintextHash,
        Direction,
        Transcript,
        TranscriptCommitConfig,
        TranscriptCommitment,
        TranscriptCommitmentKind,
    },
};
use tokio::io::{
    duplex,
    AsyncReadExt,
    AsyncWriteExt,
};

#[path = "ceremony/common.rs"]
mod common;
#[path = "ceremony/witness.rs"]
mod witness;
use common::{
    code_verifier,
    hex0x,
    write_sorted,
    AttestationJson,
    Submission,
    BROWSER_AGENT,
    NOTARY_KEY,
};
use witness::{
    Held,
    Witness,
};

/// The clock the contract suites warp to.
const T0: u64 = 1_770_000_000;

/// The form a request goes on the wire in.
trait OriginForm {
    /// The same rewrite `prover_generic` applies before sending: the wire
    /// carries the request-target in origin-form.
    fn set_origin_form(&mut self);
}

impl<B> OriginForm for hyper::Request<B> {
    fn set_origin_form(&mut self) {
        let target = match self.uri().path_and_query() {
            Some(_) => {
                let mut parts = self.uri().clone().into_parts();
                parts.scheme = None;
                parts.authority = None;
                hyper::Uri::from_parts(parts).expect("origin-form")
            }
            None => hyper::Uri::default(),
        };
        *self.uri_mut() = target;
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn declared_length(head: &[u8]) -> usize {
    let lower = head.to_ascii_lowercase();
    let Some(at) = find(&lower, b"\r\ncontent-length:") else {
        return 0;
    };
    let rest = &lower[at + 17..];
    let end = find(rest, b"\r\n").unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end])
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Whether `sent` holds a whole request: its head and the body the head declares.
fn holds_request(sent: &[u8]) -> bool {
    find(sent, b"\r\n\r\n")
        .is_some_and(|at| sent.len() >= at + 4 + declared_length(&sent[..at]))
}

/// Puts a request on the wire.
trait Exchange {
    /// Drive the request through hyper's http1 client over an in-memory pipe
    /// and answer it with `response`. Returns the bytes the client put on the
    /// wire.
    async fn exchange(self, response: Vec<u8>) -> Vec<u8>;
}

impl Exchange for hyper::Request<Full<Bytes>> {
    async fn exchange(mut self, response: Vec<u8>) -> Vec<u8> {
        self.set_origin_form();
        let (client_io, mut server_io) = duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut sent = Vec::new();
            let mut buf = [0u8; 4096];
            while !holds_request(&sent) {
                let n = server_io.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                sent.extend_from_slice(&buf[..n]);
            }
            server_io.write_all(&response).await.expect("write");
            server_io.shutdown().await.expect("shutdown");
            sent
        });
        let (mut sender, connection) = http1::handshake(TokioIo::new(client_io))
            .await
            .expect("handshake");
        let connection = tokio::spawn(connection);
        let answer = sender.send_request(self).await.expect("send");
        assert_eq!(answer.status(), 200);
        let _ = answer.into_body().collect().await.expect("body");
        let _ = connection.await;
        server.await.expect("server")
    }
}

fn request(
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    body: &str,
) -> hyper::Request<Full<Bytes>> {
    let mut builder = hyper::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    builder
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("valid request")
}

/// A platform's answer: status, a JSON body under `content-length`.
fn answer(content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A fixed blinder per session and commitment, so the files reproduce.
fn blinder(session: &str, index: usize) -> [u8; 16] {
    let seed = keccak256(format!("libid ceremony fixture {session} {index}").as_bytes());
    seed[..16].try_into().expect("16 bytes")
}

/// `prover_generic`'s reveal and commit configuration, then the verifier's
/// record construction, with tlsn's own commitment hashes in between.
fn build(
    session: &str,
    sent: &[u8],
    recv: &[u8],
    (sl, rl): (&Layout, &Layout),
    authority: &str,
) -> Held {
    let transcript = Transcript::new(sent, recv);

    let mut commits = TranscriptCommitConfig::builder(&transcript);
    commits.default_kind(TranscriptCommitmentKind::Hash {
        alg: HashAlgId::SHA256,
    });
    for range in &sl.commit {
        commits.commit_sent(range).expect("sent commitment");
    }
    for range in &rl.commit {
        commits.commit_recv(range).expect("received commitment");
    }
    let commits = commits.build().expect("commit config");

    let mut prove = ProveConfig::builder(&transcript);
    prove.server_identity();
    for range in &sl.reveal {
        prove.reveal_sent(range).expect("sent reveal");
    }
    for range in &rl.reveal {
        prove.reveal_recv(range).expect("received reveal");
    }
    prove.transcript_commit(commits.clone());
    let prove = prove.build().expect("prove config");
    let (reveal_sent, reveal_recv) = prove.reveal().expect("reveals");
    let partial = transcript.to_partial(reveal_sent.clone(), reveal_recv.clone());

    // Sorted the way the record sorts them, so the blinder index is stable
    // whatever order the builder's set yields.
    // The type of the index is tlsn's and not nameable from here, so the
    // triple is left to inference: direction, tlsn's index, the plain ranges.
    let mut ordered = commits
        .iter_hash()
        .map(|((direction, idx), _)| {
            (direction.to_owned(), idx.clone(), idx.clone().into_inner())
        })
        .collect::<Vec<_>>();
    ordered.sort_by_key(|(direction, _, ranges)| {
        (*direction == Direction::Received, ranges[0].start)
    });

    let hasher = Sha256::default();
    let mut openings = Vec::new();
    let commitments: Vec<TranscriptCommitment> = ordered
        .iter()
        .enumerate()
        .map(|(index, (direction, idx, ranges))| {
            let bytes = match direction {
                Direction::Sent => sent,
                Direction::Received => recv,
            };
            let plaintext: Vec<u8> = ranges
                .iter()
                .flat_map(|r| bytes[r.clone()].to_vec())
                .collect();
            let blinder = blinder(session, index);
            let value = hasher.hash_prefixed(&plaintext, &blinder);
            // What `prover_generic` hands back for this commitment.
            openings.push(CommitmentOpening {
                direction: *direction,
                ranges: ranges.clone(),
                blinder: blinder.to_vec(),
            });
            TranscriptCommitment::Hash(PlaintextHash {
                direction: direction.to_owned(),
                idx: idx.clone(),
                hash: TypedHash {
                    alg: HashAlgId::SHA256,
                    value,
                },
            })
        })
        .collect();

    let data = AttestedData::from_observed(ObservedSession {
        transcript: &partial,
        authority,
        commitments: &commitments,
        created_at: T0,
    })
    .expect("record");
    Held {
        sent: sent.to_vec(),
        recv: recv.to_vec(),
        openings,
        record: data,
    }
}

/// One session as the fixture records it: the response as the wire carried
/// it, `0x` hex, and the attestation the notary would hand back.
#[derive(Serialize)]
struct SessionJson {
    received: String,
    #[serde(flatten)]
    attestation: AttestationJson,
}

impl SessionJson {
    fn of(held: &Held, sign: &dyn Fn(&[u8; 32]) -> Vec<u8>) -> Self {
        let attested_data = held.record.encode().expect("encode");
        let notary_signature = sign(&keccak256(&attested_data));
        Self {
            received: hex0x(&held.recv),
            attestation: AttestationJson::from(&AttestationWire {
                attested_data,
                notary_signature,
            }),
        }
    }
}

/// One platform's fixture: the submission its records bind to, the clock the
/// contract suites warp to, both records and the identity-link witness.
#[derive(Serialize)]
struct Fixture {
    #[serde(flatten)]
    submission: Submission,
    created_at: u64,
    token: SessionJson,
    identity: SessionJson,
    identity_link_witness: Witness,
}

#[tokio::main]
async fn main() {
    let out: PathBuf = std::env::args()
        .nth(1)
        .expect("usage: ceremony_fixtures <dir>")
        .into();
    std::fs::create_dir_all(&out).expect("output directory");
    let key = hex_to_signing_key(NOTARY_KEY).expect("notary key");
    let notary = hex0x(&key.verifying_key().eth_address());
    let sign = |digest: &[u8; 32]| key.sign_eth_claim(digest).expect("sign");
    let verifier = code_verifier();
    let submission = Submission::of(&notary);

    // ── X: the browser's two sessions ────────────────────────────────
    let x = profiles::X;
    let body = x
        .token
        .unwrap()
        .token_body(&[
            ("client_id", "myClient-1"),
            ("code", "abc123"),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", &verifier),
        ])
        .expect("x token body");
    // As `buildTokenRequest` sets them, `content-length` third and its own.
    let sent = request(
            "POST",
            "https://api.x.com/2/oauth2/token",
            &[
                ("Host", "api.x.com".into()),
                ("Content-Type", "application/x-www-form-urlencoded".into()),
                ("Content-Length", body.len().to_string()),
                ("Accept", "application/json".into()),
                ("Connection", "close".into()),
            ],
            &body,
        ).exchange(
        answer(
            "application/json;charset=utf-8",
            r#"{"token_type":"bearer","expires_in":7200,"access_token":"VGhpcyBpcyBub3QgYSByZWFsIGJlYXJlcg","scope":"users.read tweet.read"}"#,
        ),
    )
    .await;
    let recv = answer(
        "application/json;charset=utf-8",
        r#"{"token_type":"bearer","expires_in":7200,"access_token":"VGhpcyBpcyBub3QgYSByZWFsIGJlYXJlcg","scope":"users.read tweet.read"}"#,
    );
    let token = build(
        "x token",
        &sent,
        &recv,
        (
            &Layout::token_request(&sent).expect("token request layout"),
            &Layout::token_response(&recv).expect("x token response layout"),
        ),
        "api.x.com",
    );

    let recv = answer(
        "application/json;charset=utf-8",
        // Mixed case, so the fixture exercises the circuit's fold.
        r#"{"data":{"id":"2244994945","name":"Al Ice","username":"Alice_1"}}"#,
    );
    let sent = request(
        "GET",
        "https://api.x.com/2/users/me",
        &[
            (
                "Authorization",
                "Bearer VGhpcyBpcyBub3QgYSByZWFsIGJlYXJlcg".into(),
            ),
            ("Accept", "application/json".into()),
            ("Host", "api.x.com".into()),
            ("Connection", "close".into()),
        ],
        "",
    )
    .exchange(recv.clone())
    .await;
    let identity = build(
        "x identity",
        &sent,
        &recv,
        (
            &Layout::identity_request(&sent).expect("x identity layout"),
            &Layout::identity_response(&recv, &x.identity.unwrap())
                .expect("x identity response layout"),
        ),
        "api.x.com",
    );
    write_sorted(
        &out.join("x-ceremony-session.json"),
        &Fixture {
            submission: submission.clone(),
            created_at: T0,
            token: SessionJson::of(&token, &sign),
            identity: SessionJson::of(&identity, &sign),
            // For the circuit's tests.
            identity_link_witness: Witness::of(&x, &token, &identity)
                .expect("x identity-link witness"),
        },
    );

    // ── GitHub: the token exchange, the browser's identity read ──────
    let github = profiles::GITHUB;
    let body = github
        .token
        .unwrap()
        .token_body(&[
            ("client_id", "Iv1.8a61f9b3a7aba766"),
            ("code", "abc123"),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", &verifier),
            (
                "client_secret",
                "0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
        ])
        .expect("github token body");
    let recv = answer(
        "application/json; charset=utf-8",
        r#"{"access_token":"gho_VGhpcyBpcyBub3QgYSByZWFsIGJlYXJlcg","token_type":"bearer","scope":""}"#,
    );
    // The exchange's headers, lowercase; hyper appends the length.
    let sent = request(
        "POST",
        "https://github.com/login/oauth/access_token",
        &[
            ("host", "github.com".into()),
            ("content-type", "application/x-www-form-urlencoded".into()),
            ("accept", "application/json".into()),
            ("connection", "close".into()),
        ],
        &body,
    )
    .exchange(recv.clone())
    .await;
    let token = build(
        "github token",
        &sent,
        &recv,
        (
            &Layout::token_request(&sent).expect("token request layout"),
            &Layout::token_response(&recv).expect("github token response layout"),
        ),
        "github.com",
    );

    // As GitHub serves `/user` for the media type the profile pins: pretty
    // printed, a newline and two spaces before every member and a space after
    // every colon. A compact body here once let this fixture pass a verifier
    // that refused every real read; the formatting is the platform's, and
    // the fixture carries it.
    let recv = answer(
        "application/json; charset=utf-8",
        "{\n  \"login\": \"OctoCat\",\n  \"id\": 583231,\n  \"node_id\": \"MDQ6VXNlcjU4MzIzMQ==\",\n  \"avatar_url\": \"https://avatars.githubusercontent.com/u/583231?v=4\",\n  \"type\": \"User\",\n  \"name\": \"The Octocat\"\n}",
    );
    // As `identityRequest` sets them, the browser's own user-agent among them.
    let sent = request(
        "GET",
        "https://api.github.com/user",
        &[
            ("Host", "api.github.com".into()),
            (
                "Authorization",
                "Bearer gho_VGhpcyBpcyBub3QgYSByZWFsIGJlYXJlcg".into(),
            ),
            ("Accept", "application/vnd.github+json".into()),
            ("User-Agent", BROWSER_AGENT.into()),
            ("X-GitHub-Api-Version", "2022-11-28".into()),
            ("Connection", "close".into()),
        ],
        "",
    )
    .exchange(recv.clone())
    .await;
    let identity = build(
        "github identity",
        &sent,
        &recv,
        (
            &Layout::identity_request(&sent).expect("github identity layout"),
            &Layout::identity_response(&recv, &github.identity.unwrap())
                .expect("github identity response layout"),
        ),
        "api.github.com",
    );
    write_sorted(
        &out.join("github-ceremony-session.json"),
        &Fixture {
            submission,
            created_at: T0,
            token: SessionJson::of(&token, &sign),
            identity: SessionJson::of(&identity, &sign),
            identity_link_witness: Witness::of(&github, &token, &identity)
                .expect("github identity-link witness"),
        },
    );
    println!("wrote {}", out.display());
}
