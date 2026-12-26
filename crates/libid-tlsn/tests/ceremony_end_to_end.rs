//! The stitch between choosing a layout and what the verifier demands of it.
//!
//! Drives `ceremony` layouts through `attest` and asserts, on the decoded
//! record, the rules the Solidity side enforces. No TLS or MPC: sessions are
//! reproduced from the layouts with tlsn's own commitment hashes. Each
//! assertion names the check it mirrors.

#[path = "../examples/ceremony/common.rs"]
#[expect(
    dead_code,
    reason = "the examples write records with the rest of the module"
)]
mod common;
#[path = "../examples/ceremony/witness.rs"]
mod witness;

use common::hex0x;
use libid_tlsn::{
    attest::{
        FromObserved,
        ObservedSession,
    },
    CommitmentOpening,
};
use libid_transcript::{
    attestation::{
        AttestedData,
        DirectionBlock,
        RangeCommitment,
    },
    ceremony::{
        profiles,
        Layout,
        TokenBody,
    },
};
use rangeset::set::RangeSet;
use tlsn::{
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
        TranscriptCommitment,
    },
};
use witness::{
    Held,
    Witness,
};

/// The server name each session's profile pins: the record's authority.
const X_TOKEN_HOST: &str = profiles::X.token.unwrap().session.authority;
const X_ID_HOST: &str = profiles::X.identity.unwrap().session.authority;
const GITHUB_TOKEN_HOST: &str = profiles::GITHUB.token.unwrap().session.authority;
const GITHUB_ID_HOST: &str = profiles::GITHUB.identity.unwrap().session.authority;

const TOKEN_SENT: &[u8] = b"POST /2/oauth2/token HTTP/1.1\r\nhost: api.x.com\r\ncontent-type: application/x-www-form-urlencoded\r\ncontent-length: 157\r\n\r\ngrant_type=authorization_code&client_id=abc&code=abc123&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=5teBDl6cz4U77aFweV5PbMhBJ_lEFv6LLNKzqnDI5lo";
const TOKEN_RECV: &[u8] =
    b"HTTP/1.1 200 OK\r\n\r\n{\"token_type\":\"bearer\",\"access_token\":\"SECRETBEARER\"}";
const ID_SENT: &[u8] = b"GET /2/users/me HTTP/1.1\r\nhost: api.x.com\r\nauthorization: Bearer SECRETBEARER\r\nconnection: close\r\n\r\n";
const ID_RECV: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"data\":{\"id\":\"2244994945\",\"name\":\"Al\",\"username\":\"Alice_1\"}}";

/// GitHub's token exchange and `/user` read, pretty-printed as GitHub serves
/// it: whitespace after each colon, and before the `,` closing the id.
const GITHUB_TOKEN_SENT: &[u8] = b"POST /login/oauth/access_token HTTP/1.1\r\nhost: github.com\r\ncontent-type: application/x-www-form-urlencoded\r\ncontent-length: 109\r\n\r\nclient_id=Iv1.x&code=abc&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=xyz&client_secret=deadbeef";
const GITHUB_TOKEN_RECV: &[u8] =
    b"HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"gho_SECRETBEARER\",\"token_type\":\"bearer\",\"scope\":\"\"}";
const GITHUB_ID_SENT: &[u8] = b"GET /user HTTP/1.1\r\nhost: api.github.com\r\nauthorization: Bearer gho_SECRETBEARER\r\nconnection: close\r\n\r\n";
const GITHUB_ID_RECV: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\n  \"login\": \"OctoCat\",\n  \"id\": 583231 ,\n  \"node_id\": \"MDQ6VXNlcjU4MzIzMQ==\",\n  \"plan\": \"pro\"\n}";

/// When every session here was attested, in Unix seconds.
const CREATED_AT: u64 = 1_770_000_000;

/// Blinds the commitments of one direction.
trait Blinds {
    /// A distinct, fixed blinder per commitment, so the records reproduce.
    fn blinder(self, index: usize) -> [u8; 16];
}

impl Blinds for Direction {
    fn blinder(self, index: usize) -> [u8; 16] {
        let tag = match self {
            Direction::Sent => 0x50,
            Direction::Received => 0xA0,
        };
        std::array::from_fn(|i| tag ^ (index as u8) ^ (i as u8).wrapping_mul(17))
    }
}

/// A pair of layouts as the session MPC would leave: the transcript, the
/// prover's openings, and the record built from the [`ObservedSession`].
fn record(sent: &[u8], recv: &[u8], sl: &Layout, rl: &Layout, authority: &str) -> Held {
    let transcript = Transcript::new(sent, recv);
    let partial = transcript.to_partial(
        RangeSet::from(sl.reveal.clone()),
        RangeSet::from(rl.reveal.clone()),
    );

    let hasher = Sha256::default();
    let mut openings = Vec::new();
    let mut commitments = Vec::new();
    for (direction, bytes, commit) in [
        (Direction::Sent, sent, &sl.commit),
        (Direction::Received, recv, &rl.commit),
    ] {
        for (i, c) in commit.iter().enumerate() {
            let blinder = direction.blinder(i);
            commitments.push(TranscriptCommitment::Hash(PlaintextHash {
                direction,
                idx: RangeSet::from(c.clone()),
                hash: TypedHash {
                    alg: HashAlgId::SHA256,
                    value: hasher.hash_prefixed(&bytes[c.clone()], &blinder),
                },
            }));
            openings.push(CommitmentOpening {
                direction,
                ranges: vec![c.clone()],
                blinder: blinder.to_vec(),
            });
        }
    }

    let record = AttestedData::from_observed(ObservedSession {
        transcript: &partial,
        authority,
        commitments: &commitments,
        created_at: CREATED_AT,
    })
    .expect("the layouts produce an attestable session");
    Held {
        sent: sent.to_vec(),
        recv: recv.to_vec(),
        openings,
        record,
    }
}

fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

/// `CeremonyFields.normalizeJsonBytes`: each run of JSON whitespace goes when
/// the last byte kept before it, or the byte after it, is `:` `,` `{` `}` `[`
/// or `]`; any other run stays.
fn normalized(bytes: &[u8]) -> Vec<u8> {
    let structural = |b: &u8| b":,{}[]".contains(b);
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let run = bytes[i..]
            .iter()
            .take_while(|b| b" \t\n\r".contains(b))
            .count();
        let k = i + run.max(1);
        if run == 0
            || !(out.last().is_some_and(structural)
                || bytes.get(k).is_some_and(structural))
        {
            out.extend_from_slice(&bytes[i..k]);
        }
        i = k;
    }
    out
}

/// `CeremonyFields.t.sol`'s vectors: a run beside a structural byte goes, a
/// run between two tokens stays.
#[test]
fn normalization_is_the_contract_s() {
    let body = b"{\n  \"login\" \t: \"alice\",\r\n  \"id\" : 123 \n}";
    assert_eq!(normalized(body), br#"{"login":"alice","id":123}"#);
    assert_eq!(normalized(b"{\"id\":123 4}"), b"{\"id\":123 4}");
}

/// A string value closes on its quote.
fn quote(next: &[u8]) -> bool {
    next.starts_with(b"\"")
}

/// A bare integer closes on `,` or `}`, past JSON whitespace
/// (`_terminatedAt`).
fn terminator(next: &[u8]) -> bool {
    matches!(
        next.iter()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r')),
        Some(b',' | b'}')
    )
}

/// The rules the Solidity side holds one direction of a record to.
trait Verified {
    /// `CeremonyAttestation.requireExactCoverage`: revealed ranges and commitments
    /// account for `[0, length)` with no gap and no overlap.
    fn assert_tiles(&self, length: u32, what: &str);

    /// The revealed bytes of one direction, joined in offset order — what the
    /// verifier's cross-range delimiter count reads.
    fn joined(&self) -> Vec<u8>;

    /// The commitments `CeremonyAttestation.framing` anchors with `prefix`: a
    /// revealed range ends where the commitment starts, and ends, normalized, with
    /// `prefix`.
    fn anchored<'a>(&'a self, prefix: &[u8]) -> Vec<&'a RangeCommitment>;

    /// The revealed range starting at `at`, if one does.
    fn revealed_at(&self, at: u32) -> Option<&[u8]>;

    /// The prefix once across the revealed bytes, and exactly one commitment it
    /// anchors whose next revealed range `closes` accepts:
    /// `CeremonyAttestation.requireFramedCommitment` with [`quote`],
    /// `requireFramedInteger` with [`terminator`].
    fn framed<'a>(
        &'a self,
        prefix: &[u8],
        closes: fn(&[u8]) -> bool,
    ) -> &'a RangeCommitment;

    /// `CeremonyAttestation.requireBearerHeaderRequest`'s framing: exactly one
    /// commitment, a revealed range ending in the bearer prefix where it starts,
    /// and one starting with CRLF where it ends.
    fn framed_bearer(&self) -> &RangeCommitment;
}

impl Verified for DirectionBlock {
    fn assert_tiles(&self, length: u32, what: &str) {
        let mut spans: Vec<(u32, u32)> = self
            .revealed
            .iter()
            .map(|r| (r.start, r.start + r.bytes.len() as u32))
            .chain(self.commitments.iter().map(|c| (c.start, c.end)))
            .collect();
        spans.sort_by_key(|s| s.0);
        let mut at = 0u32;
        for (start, end) in spans {
            assert_eq!(start, at, "{what}: gap or overlap at {at}");
            assert!(end > start, "{what}: empty span at {start}");
            at = end;
        }
        assert_eq!(
            at, length,
            "{what}: coverage stops short of the signed length"
        );
    }

    fn joined(&self) -> Vec<u8> {
        let mut ranges: Vec<_> = self.revealed.iter().collect();
        ranges.sort_by_key(|r| r.start);
        ranges.iter().flat_map(|r| r.bytes.clone()).collect()
    }

    fn anchored<'a>(&'a self, prefix: &[u8]) -> Vec<&'a RangeCommitment> {
        self.commitments
            .iter()
            .filter(|c| {
                self.revealed.iter().any(|r| {
                    r.start + r.bytes.len() as u32 == c.start
                        && normalized(&r.bytes).ends_with(prefix)
                })
            })
            .collect()
    }

    fn revealed_at(&self, at: u32) -> Option<&[u8]> {
        self.revealed
            .iter()
            .find(|r| r.start == at)
            .map(|r| r.bytes.as_slice())
    }

    fn framed<'a>(
        &'a self,
        prefix: &[u8],
        closes: fn(&[u8]) -> bool,
    ) -> &'a RangeCommitment {
        assert_eq!(
            count(&normalized(&self.joined()), prefix),
            1,
            "AmbiguousFraming"
        );
        let framed: Vec<_> = self
            .anchored(prefix)
            .into_iter()
            .filter(|c| self.revealed_at(c.end).is_some_and(closes))
            .collect();
        let [framed] = framed.as_slice() else {
            panic!("{} commitments framed, not one", framed.len());
        };
        framed
    }

    fn framed_bearer(&self) -> &RangeCommitment {
        let [bearer] = self.commitments.as_slice() else {
            panic!(
                "NotOneCommitment: {} commitments in the identity request",
                self.commitments.len()
            );
        };
        let before = self
            .revealed
            .iter()
            .find(|r| r.start + r.bytes.len() as u32 == bearer.start)
            .expect("a revealed range ends where the commitment begins");
        // The contract's `BEARER_PREFIX`, spelled out rather than taken from the
        // crate under test.
        assert!(
            before.bytes.ends_with(b"\r\nauthorization: Bearer "),
            "BadBearerFraming"
        );
        let after = self
            .revealed_at(bearer.end)
            .expect("a revealed range begins where the commitment ends");
        assert!(after.starts_with(b"\r\n"), "BadBearerFraming");
        bearer
    }
}

/// The bytes a commitment covers, from the full transcript.
fn covered<'a>(recv: &'a [u8], c: &RangeCommitment) -> &'a [u8] {
    &recv[c.start as usize..c.end as usize]
}

/// A request's head and body, split at the blank line.
fn head_and_body(sent: &[u8]) -> (&str, &str) {
    let text = std::str::from_utf8(sent).unwrap();
    text.split_once("\r\n\r\n").unwrap()
}

/// Each token fixture's `content-length` is its body's length.
#[test]
fn the_token_fixtures_declare_their_body_length() {
    for sent in [TOKEN_SENT, GITHUB_TOKEN_SENT] {
        let (head, body) = head_and_body(sent);
        let declared = head
            .split("\r\n")
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap();
        assert_eq!(declared.parse::<usize>(), Ok(body.len()), "{head}");
    }
}

/// The token fixtures' bodies are what [`TokenBody`] serializes from each
/// profile's form.
#[test]
fn the_token_fixtures_carry_the_profile_forms() {
    let body = |sent: &[u8]| head_and_body(sent).1.to_owned();
    let x = profiles::X.token.unwrap().token_body(&[
        ("client_id", "abc"),
        ("code", "abc123"),
        ("redirect_uri", "https://app.example/cb"),
        (
            "code_verifier",
            "5teBDl6cz4U77aFweV5PbMhBJ_lEFv6LLNKzqnDI5lo",
        ),
    ]);
    assert_eq!(x, Ok(body(TOKEN_SENT)));
    let github = profiles::GITHUB.token.unwrap().token_body(&[
        ("client_id", "Iv1.x"),
        ("code", "abc"),
        ("redirect_uri", "https://app.example/cb"),
        ("code_verifier", "xyz"),
        ("client_secret", "deadbeef"),
    ]);
    assert_eq!(github, Ok(body(GITHUB_TOKEN_SENT)));
}

#[test]
fn the_token_session_produces_a_record_the_verifier_accepts() {
    let sl = Layout::token_request(TOKEN_SENT).unwrap();
    let rl = Layout::token_response(TOKEN_RECV).unwrap();
    let data = record(TOKEN_SENT, TOKEN_RECV, &sl, &rl, X_TOKEN_HOST).record;

    data.sent
        .assert_tiles(data.sent_transcript_length, "token request");
    data.received
        .assert_tiles(data.recv_transcript_length, "token response");

    // `_tokenBody`: ONE revealed sent range, anchored at the origin. Every
    // token request is revealed whole.
    assert_eq!(data.sent.revealed.len(), 1);
    assert_eq!(data.sent.revealed[0].start, 0);
    assert!(data.sent.commitments.is_empty());
    assert!(data.sent.revealed[0]
        .bytes
        .starts_with(b"POST /2/oauth2/token "));

    // `_tokenBody` again: exactly one head boundary, or the body is ambiguous.
    assert_eq!(count(&data.sent.revealed[0].bytes, b"\r\n\r\n"), 1);

    // REQ-COMMON-15A: the digest binding is the revealed `code_verifier`.
    assert_eq!(count(&data.sent.revealed[0].bytes, b"code_verifier="), 1);

    // `requireFramedCommitment`: exactly one commitment is framed as the
    // bearer, it covers exactly the bearer, and the bearer is not readable
    // anywhere.
    let bearer = data.received.framed(b"\"access_token\":\"", quote);
    assert_eq!(covered(TOKEN_RECV, bearer), b"SECRETBEARER");
    assert_eq!(count(&data.received.joined(), b"SECRETBEARER"), 0);
}

#[test]
fn the_identity_session_produces_a_record_the_verifier_accepts() {
    let sl = Layout::identity_request(ID_SENT).unwrap();
    let rl = Layout::identity_response(ID_RECV, &profiles::X.identity.unwrap()).unwrap();
    let data = record(ID_SENT, ID_RECV, &sl, &rl, X_ID_HOST).record;

    data.sent
        .assert_tiles(data.sent_transcript_length, "identity request");
    data.received
        .assert_tiles(data.recv_transcript_length, "identity response");

    // `_identitySession`: the request line sits at offset 0.
    let first = data.sent.revealed.iter().min_by_key(|r| r.start).unwrap();
    assert_eq!(first.start, 0);
    assert!(first.bytes.starts_with(b"GET /2/users/me "));

    // `requireBearerHeaderRequest`: exactly one commitment, framed by the
    // header bytes REQ-COMMON-40 names.
    let bearer = data.sent.framed_bearer();
    assert_eq!(covered(ID_SENT, bearer), b"SECRETBEARER");

    // REQ-COMMON-39, counted over the CONCATENATION: one authorization header.
    let mut normalized = data.sent.joined().to_ascii_lowercase();
    normalized.retain(|&b| b != b' ' && b != b'\t');
    assert_eq!(count(&normalized, b"\r\nauthorization:bearer"), 1);

    // `requireExactCoverage`: the response is tiled, and what it does not
    // reveal it commits -- so the account metadata beside the two members never
    // reaches the chain.
    assert!(
        !data.received.commitments.is_empty(),
        "the rest of the response must be committed, not published"
    );

    // The verifier reads each member's anchor once, and neither value.
    let body = data.received.joined();
    assert_eq!(count(&body, b"\"id\":\""), 1);
    assert_eq!(count(&body, b"\"username\":\""), 1);
    assert_eq!(count(&body, b"2244994945"), 0, "the id is committed");
    assert_eq!(count(&body, b"Alice_1"), 0, "the handle is committed");
    assert!(
        !body.windows(2).any(|w| w == b"Al"),
        "the display name must stay behind a commitment"
    );

    // `requireFramedCommitment`: each value is exactly one committed range,
    // framed by its revealed anchors, and covers exactly the value.
    let id = data.received.framed(b"\"id\":\"", quote);
    let handle = data.received.framed(b"\"username\":\"", quote);
    assert_eq!(covered(ID_RECV, id), b"2244994945");
    assert_eq!(covered(ID_RECV, handle), b"Alice_1");
}

/// `SHA256(value || blinder)`, with the `sha2` crate rather than tlsn's
/// hasher.
fn sha256(value: &[u8], blinder: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::new()
        .chain_update(value)
        .chain_update(blinder)
        .finalize()
        .into()
}

/// Links the two sessions of a profile.
trait Linked {
    /// The witness the identity-link circuit opens, built from the prover's
    /// openings, against the commitments the verifier's record carries.
    fn assert_the_witness_opens_the_record(&self, token: &Held, identity: &Held);
}

impl Linked for profiles::Profile {
    fn assert_the_witness_opens_the_record(&self, token: &Held, identity: &Held) {
        let witness =
            Witness::of(self, token, identity).expect("the witness opens the record");
        assert_eq!(witness.platform, self.platform);
        let json = serde_json::to_value(&witness).unwrap();
        assert_eq!(serde_json::from_value::<Witness>(json).unwrap(), witness);

        // Each value opens the commitment the verifier's rules select, recomputed
        // with `sha2` independently of the builder.
        let session = self.identity.unwrap();
        let id = match session.id_shape {
            profiles::IdShape::JsonString => identity
                .record
                .received
                .framed(format!("\"{}\":\"", session.id_field).as_bytes(), quote),
            profiles::IdShape::JsonInteger => identity
                .record
                .received
                .framed(format!("\"{}\":", session.id_field).as_bytes(), terminator),
        };
        let handle = identity
            .record
            .received
            .framed(format!("\"{}\":\"", session.handle_field).as_bytes(), quote);
        for (name, opened, bytes, framed) in [
            (
                "token_bearer",
                &witness.token_bearer,
                &token.recv,
                token.record.received.framed(b"\"access_token\":\"", quote),
            ),
            (
                "identity_bearer",
                &witness.identity_bearer,
                &identity.sent,
                identity.record.sent.framed_bearer(),
            ),
            ("id", &witness.id, &identity.recv, id),
            ("handle", &witness.handle, &identity.recv, handle),
        ] {
            assert_eq!(opened.commitment, hex0x(&framed.commitment), "{name}");
            let value = covered(bytes, framed);
            assert_eq!(opened.value.as_bytes(), value, "{name}");
            let blinder =
                hex::decode(opened.blinder.strip_prefix("0x").unwrap()).unwrap();
            assert_eq!(blinder.len(), 16, "{name}: the blinder is 16 bytes");
            assert_eq!(sha256(value, &blinder), framed.commitment, "{name}");
        }
    }
}

#[test]
fn the_identity_link_witness_opens_the_records() {
    let x_token = record(
        TOKEN_SENT,
        TOKEN_RECV,
        &Layout::token_request(TOKEN_SENT).unwrap(),
        &Layout::token_response(TOKEN_RECV).unwrap(),
        X_TOKEN_HOST,
    );
    let x_identity = record(
        ID_SENT,
        ID_RECV,
        &Layout::identity_request(ID_SENT).unwrap(),
        &Layout::identity_response(ID_RECV, &profiles::X.identity.unwrap()).unwrap(),
        X_ID_HOST,
    );
    profiles::X.assert_the_witness_opens_the_record(&x_token, &x_identity);

    let github_token = record(
        GITHUB_TOKEN_SENT,
        GITHUB_TOKEN_RECV,
        &Layout::token_request(GITHUB_TOKEN_SENT).unwrap(),
        &Layout::token_response(GITHUB_TOKEN_RECV).unwrap(),
        GITHUB_TOKEN_HOST,
    );
    let github_identity = record(
        GITHUB_ID_SENT,
        GITHUB_ID_RECV,
        &Layout::identity_request(GITHUB_ID_SENT).unwrap(),
        &Layout::identity_response(GITHUB_ID_RECV, &profiles::GITHUB.identity.unwrap())
            .unwrap(),
        GITHUB_ID_HOST,
    );
    profiles::GITHUB.assert_the_witness_opens_the_record(&github_token, &github_identity);

    // GitHub's bare id: the commitment is the digits alone, closed by a
    // revealed ` ,`, and nothing else of the account is revealed.
    let received = &github_identity.record.received;
    received.assert_tiles(
        github_identity.record.recv_transcript_length,
        "github identity response",
    );
    let body = received.joined();
    for hidden in [&b"583231"[..], b"OctoCat", b"MDQ6", b"pro"] {
        assert_eq!(count(&body, hidden), 0, "{hidden:?} is committed");
    }
    let id = received.framed(b"\"id\":", terminator);
    assert_eq!(received.revealed_at(id.end), Some(&b" ,"[..]));
}

/// The record has to survive the wire, not merely exist: the encoding is what
/// the notary signs and what the Solidity decoder reads.
#[test]
fn both_sessions_encode_and_carry_their_own_lengths() {
    for (sent, recv, sl, rl, authority) in [
        (
            TOKEN_SENT,
            TOKEN_RECV,
            Layout::token_request(TOKEN_SENT).unwrap(),
            Layout::token_response(TOKEN_RECV).unwrap(),
            X_TOKEN_HOST,
        ),
        (
            ID_SENT,
            ID_RECV,
            Layout::identity_request(ID_SENT).unwrap(),
            Layout::identity_response(ID_RECV, &profiles::X.identity.unwrap()).unwrap(),
            X_ID_HOST,
        ),
    ] {
        let data = record(sent, recv, &sl, &rl, authority).record;
        assert_eq!(data.sent_transcript_length as usize, sent.len());
        assert_eq!(data.recv_transcript_length as usize, recv.len());
        let encoded = data.encode().expect("encodes");
        assert!(encoded.len() > 48, "at least the header");
        assert_ne!(data.digest().unwrap(), [0u8; 32]);
    }
}

/// The GitHub token exchange reveals its request whole, `client_secret`
/// included: it is a public credential the verifier reads.
#[test]
fn the_github_exchange_is_revealed_whole() {
    const RECV: &[u8] =
        b"HTTP/1.1 200 OK\r\n\r\n{\"token_type\":\"bearer\",\"access_token\":\"SECRETBEARER\"}";

    let sl = Layout::token_request(GITHUB_TOKEN_SENT).unwrap();
    let rl = Layout::token_response(RECV).unwrap();
    let data = record(GITHUB_TOKEN_SENT, RECV, &sl, &rl, GITHUB_TOKEN_HOST).record;

    data.sent
        .assert_tiles(data.sent_transcript_length, "github exchange");
    assert_eq!(data.sent.revealed.len(), 1);
    assert_eq!(data.sent.revealed[0].start, 0);
    assert_eq!(data.sent.revealed[0].bytes.len(), GITHUB_TOKEN_SENT.len());
    assert!(data.sent.commitments.is_empty());
    assert_eq!(count(&data.sent.joined(), b"deadbeef"), 1);
}
