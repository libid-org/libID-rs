//! Choosing what a notarized session reveals.
//!
//! Each layout names what it reveals and commits the complement, so it tiles
//! the transcript as the Platform Verifier requires. [`token_bearer`],
//! [`identity_bearer`] and [`IdentityMembers`] locate the committed values the
//! identity-link circuit opens.

use std::ops::Range;

use crate::{
    ranges::{
        extract_response_body,
        find_first,
        Anchor,
        JsonMember,
        NotBareInteger,
    },
    Error,
};

/// What one direction of one session discloses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Ascending, non-overlapping.
    pub reveal: Vec<Range<usize>>,
    /// The complement of `reveal` over the whole direction.
    pub commit: Vec<Range<usize>>,
}

/// Why a session's bytes admit no layout.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LayoutError {
    /// The named request header is absent.
    #[error("the request has no `{0}` header, so the layout has nothing to anchor on")]
    MissingHeader(&'static str),
    /// The response does not start with `HTTP/1.1 200 `; its first line, cut
    /// at [`SHOWN_STATUS`] bytes.
    #[error(
        "the response's status line is `{0}`, where the verifier takes `HTTP/1.1 200`"
    )]
    NotOk(String),
    /// The response body cannot be read: no head, a transfer coding other
    /// than `chunked` alone, or chunked framing that does not decode.
    #[error("the response body cannot be decoded: {0}")]
    UndecodableBody(String),
    /// The response body holds the named member's anchor this many times.
    #[error("the response's body holds the `{0}` anchor {1} times, where the verifier takes one")]
    RepeatedField(String, usize),
    /// The named response member is absent, or split by the raw transcript's chunk framing.
    #[error("the response carries no `{0}` field where the profile expects one")]
    MissingField(String),
    /// The named response member is present, but not digits closed by `,` or `}`.
    #[error("the response's `{0}` field is not a bare integer closed by `,` or `}}`")]
    NotBareInteger(String),
    /// The named response member has an empty value.
    #[error("the response's `{0}` field is empty, so there is no value to commit")]
    EmptyField(String),
    /// The request holds this many head boundaries, not one.
    #[error("the request holds {0} head boundaries (`\\r\\n\\r\\n`) where one HTTP request holds exactly one")]
    NoHeadBoundary(usize),
    /// The named request header has an empty value.
    #[error("the request's `{0}` header has an empty value, so there is no credential to commit")]
    EmptyHeader(&'static str),
    /// This many bytes follow the head of a bodiless request.
    #[error("{0} bytes follow the head of a request that has no body")]
    BytesAfterRequest(usize),
    /// Two ranges a layout would reveal overlap.
    #[error("the reveal ranges {0:?} and {1:?} overlap")]
    OverlappingReveals(Range<usize>, Range<usize>),
}

/// Why a token body could not be serialized from a profile's field list.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenBodyError {
    #[error("the profile's body names `{0}`, which the caller has no value for")]
    MissingField(String),
    #[error("the caller names `{0}`, which the profile's body does not take")]
    UnknownField(String),
    #[error("the value of `{0}` is empty, and the verifier refuses an empty field")]
    EmptyField(String),
}

/// The value of `grant_type` on every token request: RFC 6749 section 4.1.3
/// fixes it, so no profile and no caller chooses it.
#[cfg(any(test, feature = "test-helpers"))]
const AUTHORIZATION_CODE_GRANT: &str = "authorization_code";

/// One value as the `application/x-www-form-urlencoded` serializer spells it
/// (WHATWG URL, section 5.2): `[A-Za-z0-9*._-]` as they are, a space as `+`,
/// every other byte as `%XX` with uppercase digits.
///
/// This is the alphabet the on-chain verifiers hold every token body value to,
/// and the one `URLSearchParams` emits in the browser -- so a body built here
/// and one built there are the same bytes. It is NOT RFC 3986's unreserved
/// set: `~` is escaped and `*` is not, and a body spelled the other way is a
/// body the verifier refuses.
#[cfg(any(test, feature = "test-helpers"))]
pub fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Writes the token request a profile's session sends.
#[cfg(any(test, feature = "test-helpers"))]
pub trait TokenBody {
    /// The token request body a profile's verifier holds the request to:
    /// `token_fields` in order, each as `name=value` with the value
    /// form-encoded, `&` between pairs and nothing after the last.
    ///
    /// `values` holds each field's value by name, decoded, and `grant_type` is
    /// always `authorization_code`. The two lists must agree: a name the
    /// profile lists and `values` lacks is an error rather than a field left out,
    /// because the verifier compares the field list whole and a body missing one
    /// verifies nowhere; a name `values` carries and the profile does not list --
    /// or `grant_type`, which no caller chooses -- is an error rather than a
    /// value dropped, because a caller that named it meant it to be sent. An
    /// empty value is refused for the first reason.
    fn token_body(&self, values: &[(&str, &str)]) -> Result<String, TokenBodyError>;
}

#[cfg(any(test, feature = "test-helpers"))]
impl TokenBody for TokenSession {
    fn token_body(&self, values: &[(&str, &str)]) -> Result<String, TokenBodyError> {
        if let Some((name, _)) = values
            .iter()
            .find(|(name, _)| *name == "grant_type" || !self.token_fields.contains(name))
        {
            return Err(TokenBodyError::UnknownField(name.to_string()));
        }
        let mut body = String::new();
        for (index, name) in self.token_fields.iter().enumerate() {
            let value = match *name {
                "grant_type" => AUTHORIZATION_CODE_GRANT,
                _ => values
                    .iter()
                    .find(|(field, _)| field == name)
                    .map(|(_, value)| *value)
                    .ok_or_else(|| TokenBodyError::MissingField(name.to_string()))?,
            };
            if value.is_empty() {
                return Err(TokenBodyError::EmptyField(name.to_string()));
            }
            if index > 0 {
                body.push('&');
            }
            body.push_str(name);
            body.push('=');
            body.push_str(&form_encode(value));
        }
        Ok(body)
    }
}

/// The bytes of `[0, len)` that `reveal` does not cover.
///
/// Deriving the commitments this way is what makes every layout tile. The
/// alternative -- listing both and hoping they agree -- is the mistake the
/// verifier exists to catch.
fn complement(reveal: &[Range<usize>], len: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    for r in reveal {
        if r.start > at {
            out.push(at..r.start);
        }
        at = r.end;
    }
    if at < len {
        out.push(at..len);
    }
    out
}

/// The ceremony profiles, and the types a layout is built from.
///
/// Re-exported rather than restated. `libid-profiles` is generated in
/// libid-contracts from `solidity/contracts/ceremony/profiles.json` -- the same
/// file `CeremonyProfile.sol` is generated from -- so what a prover reveals and
/// what a Platform Verifier compares it against come from one place. A table
/// written again here would be a second copy of values whose whole problem is
/// that copies drift in silence.
pub use libid_profiles::{
    self as profiles,
    IdShape,
    IdentitySession,
    Profile,
    TokenSession,
};

impl Layout {
    /// A layout that reveals these ranges of a direction `len` bytes long and
    /// commits the rest. Sorts the reveals, and refuses two that overlap; the
    /// only constructor, so every layout built here tiles.
    fn revealing(
        reveal: impl IntoIterator<Item = Range<usize>>,
        len: usize,
    ) -> Result<Self, LayoutError> {
        let mut reveal: Vec<Range<usize>> = reveal.into_iter().collect();
        reveal.sort_by_key(|r| r.start);
        if let Some(pair) = reveal.windows(2).find(|pair| pair[0].end > pair[1].start) {
            return Err(LayoutError::OverlappingReveals(
                pair[0].clone(),
                pair[1].clone(),
            ));
        }
        let commit = complement(&reveal, len);
        Ok(Layout { reveal, commit })
    }

    /// The token request, revealed whole. Refused unless it holds exactly one
    /// head boundary, as the verifier requires.
    pub fn token_request(sent: &[u8]) -> Result<Self, LayoutError> {
        head_end(sent)?;
        Self::revealing(core::iter::once(0..sent.len()), sent.len())
    }

    /// The token response: its status line, its head boundary and the
    /// bearer's anchors revealed, everything else committed.
    pub fn token_response(recv: &[u8]) -> Result<Self, LayoutError> {
        let response = Response::read(recv)?;
        let bearer = response.bearer()?;
        Self::revealing(
            response.frame().into_iter().chain(bearer.anchors()),
            recv.len(),
        )
    }

    /// The identity request: everything revealed but the committed bearer.
    /// Refused unless `sent` is exactly one bodiless request, as the verifier
    /// requires.
    pub fn identity_request(sent: &[u8]) -> Result<Self, LayoutError> {
        let end = head_end(sent)?;
        if end != sent.len() {
            return Err(LayoutError::BytesAfterRequest(sent.len() - end));
        }
        let bearer = identity_bearer(sent)?;
        Self::revealing([0..bearer.start, bearer.end..sent.len()], sent.len())
    }

    /// The identity response: its status line, its head boundary and the
    /// anchors of the id and handle revealed, each value and everything else
    /// committed, keeping the account's other fields off chain.
    pub fn identity_response(
        recv: &[u8],
        session: &IdentitySession,
    ) -> Result<Self, LayoutError> {
        let response = Response::read(recv)?;
        let IdentityMembers { id, handle } = response.identity(session)?;

        // JSON member order is not fixed; `Self::revealing` sorts, so this does
        // not assume one.
        let anchors = id.anchors().into_iter().chain(handle.anchors());
        Self::revealing(response.frame().into_iter().chain(anchors), recv.len())
    }
}

/// The offset just past the one head boundary (`\r\n\r\n`) of a request,
/// counting overlapping boundaries as the verifier does.
fn head_end(sent: &[u8]) -> Result<usize, LayoutError> {
    const HEAD_END: &[u8] = b"\r\n\r\n";
    let first = find_first(sent, HEAD_END);
    let heads = core::iter::successors(first, |&at| {
        find_first(&sent[at + 1..], HEAD_END).map(|next| at + 1 + next)
    })
    .count();
    match first {
        Some(at) if heads == 1 => Ok(at + HEAD_END.len()),
        _ => Err(LayoutError::NoHeadBoundary(heads)),
    }
}

/// The bearer's member in every token response (RFC 6749 section 5.1).
const ACCESS_TOKEN: &str = "access_token";

/// The contract's `BEARER_PREFIX`: the bytes before the identity request's bearer.
const BEARER_PREFIX: &[u8] = b"\r\nauthorization: Bearer ";

/// The status line a verifier accepts, revealed at offset 0 of every
/// response: version and code, without the reason phrase RFC 9112 leaves
/// optional.
const STATUS_LINE: &[u8] = b"HTTP/1.1 200 ";

/// The bytes closing a message head.
const HEAD_BOUNDARY: &[u8] = b"\r\n\r\n";

/// The most of a refused status line an error repeats: a response without a
/// line end would otherwise echo all of it.
pub const SHOWN_STATUS: usize = 64;

/// A received direction as the Platform Verifier reads it: a `200` response,
/// its head boundary, and its body decoded.
struct Response<'a> {
    recv: &'a [u8],
    /// The first `\r\n\r\n`, which closes the head.
    boundary: Range<usize>,
    body: Vec<u8>,
}

impl<'a> Response<'a> {
    /// `recv`, refused unless it starts with [`STATUS_LINE`] -- so an interim
    /// `1xx` before the `200` is refused too -- and its body decodes.
    fn read(recv: &'a [u8]) -> Result<Self, LayoutError> {
        if !recv.starts_with(STATUS_LINE) {
            let end = find_first(recv, b"\r\n").unwrap_or(recv.len());
            let line = &recv[..end.min(SHOWN_STATUS)];
            return Err(LayoutError::NotOk(String::from_utf8_lossy(line).into()));
        }
        let start = find_first(recv, HEAD_BOUNDARY)
            .ok_or_else(|| LayoutError::UndecodableBody("no response head".into()))?;
        let body = extract_response_body(recv)?;
        Ok(Self {
            recv,
            boundary: start..start + HEAD_BOUNDARY.len(),
            body,
        })
    }

    /// The status line and the head boundary, which every response layout
    /// reveals besides its anchors.
    fn frame(&self) -> [Range<usize>; 2] {
        [0..STATUS_LINE.len(), self.boundary.clone()]
    }

    /// Refused when the body holds `anchor` more than once; an absent one is
    /// the locator's to report.
    fn at_most_once(&self, anchor: &Anchor, field: &str) -> Result<(), LayoutError> {
        match anchor.count_in(&self.body) {
            0 | 1 => Ok(()),
            count => Err(LayoutError::RepeatedField(field.into(), count)),
        }
    }

    /// The bearer member, refused when repeated or empty.
    fn bearer(&self) -> Result<JsonMember, LayoutError> {
        self.at_most_once(&Anchor::string(ACCESS_TOKEN), ACCESS_TOKEN)?;
        nonempty(
            JsonMember::in_response(self.recv, ACCESS_TOKEN),
            ACCESS_TOKEN,
        )
    }

    /// Both members of `session`'s profile, each refused when repeated or
    /// empty, and a bare id when malformed.
    fn identity(
        &self,
        session: &IdentitySession,
    ) -> Result<IdentityMembers, LayoutError> {
        let (id_field, handle_field) = (session.id_field, session.handle_field);
        let id = match session.id_shape {
            IdShape::JsonString => {
                self.at_most_once(&Anchor::string(id_field), id_field)?;
                JsonMember::in_response(self.recv, id_field)
            }
            IdShape::JsonInteger => {
                self.at_most_once(&Anchor::integer(id_field), id_field)?;
                JsonMember::bare_in_response(self.recv, id_field).map_err(
                    |NotBareInteger| LayoutError::NotBareInteger(id_field.into()),
                )?
            }
        };
        let id = nonempty(id, id_field)?;
        self.at_most_once(&Anchor::string(handle_field), handle_field)?;
        let handle = nonempty(
            JsonMember::in_response(self.recv, handle_field),
            handle_field,
        )?;
        Ok(IdentityMembers { id, handle })
    }
}

/// The bearer member in a token response's body, offsets into `recv`.
/// Refused when the response is not one a verifier reads, or the member is
/// repeated or empty.
pub fn token_bearer(recv: &[u8]) -> Result<JsonMember, LayoutError> {
    Response::read(recv)?.bearer()
}

/// The bearer in an identity request, offsets into `sent`. Refused when empty.
pub fn identity_bearer(sent: &[u8]) -> Result<Range<usize>, LayoutError> {
    const HEADER: &str = "authorization";
    let start = find_first(sent, BEARER_PREFIX)
        .ok_or(LayoutError::MissingHeader(HEADER))?
        + BEARER_PREFIX.len();
    let end = start
        + find_first(&sent[start..], b"\r\n")
            .ok_or(LayoutError::MissingHeader(HEADER))?;
    if start == end {
        return Err(LayoutError::EmptyHeader(HEADER));
    }
    Ok(start..end)
}

/// Where the two identity members sit in an identity response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityMembers {
    /// The profile's id member.
    pub id: JsonMember,
    /// The profile's handle member.
    pub handle: JsonMember,
}

impl IdentityMembers {
    /// Both members of `session`'s profile in `recv`, offsets into `recv`.
    /// Refused when the response is not one a verifier reads, either member
    /// is repeated or empty, or a bare id is malformed.
    pub fn in_response(
        recv: &[u8],
        session: &IdentitySession,
    ) -> Result<Self, LayoutError> {
        Response::read(recv)?.identity(session)
    }
}

/// A body that does not decode, named so rather than as a missing member.
impl From<Error> for LayoutError {
    fn from(error: Error) -> Self {
        Self::UndecodableBody(match error {
            Error::Transcript { detail } => detail,
            other => other.to_string(),
        })
    }
}

/// `found`, unless it is absent or its value is empty.
fn nonempty(found: Option<JsonMember>, field: &str) -> Result<JsonMember, LayoutError> {
    match found {
        None => Err(LayoutError::MissingField(field.into())),
        Some(member) if member.value.is_empty() => {
            Err(LayoutError::EmptyField(field.into()))
        }
        Some(member) => Ok(member),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The launch profiles these layouts are built for. Taking the arguments
    /// from the table rather than restating them is what makes these tests
    /// exercise the values a Platform Verifier actually compares against.
    fn x_token() -> TokenSession {
        libid_profiles::X
            .token
            .expect("x notarizes a token session")
    }

    fn x_identity() -> IdentitySession {
        libid_profiles::X
            .identity
            .expect("x notarizes an identity session")
    }

    fn github_token() -> TokenSession {
        libid_profiles::GITHUB
            .token
            .expect("github notarizes a token session")
    }

    fn github_identity() -> IdentitySession {
        libid_profiles::GITHUB
            .identity
            .expect("github notarizes an identity session")
    }

    const X_TOKEN_REQ: &[u8] =
        b"POST /2/oauth2/token HTTP/1.1\r\nhost: api.x.com\r\n\r\ngrant_type=authorization_code&client_id=abc&code_verifier=xyz";

    #[test]
    fn a_spaced_access_token_delimiter_is_revealed_and_the_bearer_alone_committed() {
        // A token service that pretty-prints puts whitespace inside the
        // delimiter: the delimiter is revealed as served, and the bearer between
        // the two reveals is what is committed -- never the whitespace with it.
        for ws in [" ", "\t", "\r", "\n", " \t\r\n"] {
            let prefix = format!("\"access_token\"{ws}:{ws}\"");
            let recv = format!("HTTP/1.1 200 OK\r\n\r\n{{{prefix}SECRET\"}}");
            let recv = recv.as_bytes();
            let layout = Layout::token_response(recv).unwrap();
            assert!(layout.tiles(recv.len()));
            let anchors = layout.anchors(recv);
            assert_eq!(&recv[anchors[0].clone()], prefix.as_bytes());
            assert_eq!(&recv[anchors[0].end..anchors[1].start], b"SECRET");
            assert_eq!(&recv[anchors[1].clone()], b"\"");
        }
    }

    #[test]
    fn a_bearer_split_by_chunk_framing_is_refused() {
        // The session Rust actually runs. Framing inside the committed range
        // means the circuit opens bytes the token service never returned, and
        // the on-chain framing check passes anyway because it reads the
        // delimiters either side of the commitment, not its contents.
        let mut recv = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for part in [
            r#"{"access_token":"ghu_AA"#,
            r#"BB","token_type":"bearer"}"#,
        ] {
            recv.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            recv.extend_from_slice(part.as_bytes());
            recv.extend_from_slice(b"\r\n");
        }
        recv.extend_from_slice(b"0\r\n\r\n");
        assert!(Layout::token_response(&recv).is_err());
    }

    #[test]
    fn an_empty_bearer_is_refused() {
        // The two reveals would be adjacent, the complement would commit
        // nothing, and `requireFramedCommitment` would find no bearer in a
        // direction that carries no commitment at all.
        let recv: &[u8] = br#"HTTP/1.1 200 OK"#;
        let recv = [recv, b"\r\n\r\n", br#"{"access_token":""}"#].concat();
        assert_eq!(
            Layout::token_response(&recv),
            Err(LayoutError::EmptyField("access_token".into()))
        );
        let absent = b"HTTP/1.1 200 OK\r\n\r\n{\"token_type\":\"bearer\"}";
        assert_eq!(
            token_bearer(absent),
            Err(LayoutError::MissingField("access_token".into()))
        );
    }

    #[test]
    fn a_bearer_carrying_structural_bytes_is_committed_whole() {
        // Only `"` closes the value. A scan stopping at `:` or `,` would
        // commit a prefix and REVEAL the rest of the bearer.
        let recv = [
            b"HTTP/1.1 200 OK\r\n\r\n".as_slice(),
            br#"{"access_token":"gh:u,A}BC","token_type":"bearer"}"#,
        ]
        .concat();
        let l = Layout::token_response(&recv).unwrap();
        assert!(l.tiles(recv.len()));
        assert!(l.commit.iter().any(|c| recv[c.clone()] == *b"gh:u,A}BC"));
        // And no revealed run holds any part of it.
        for r in &l.reveal {
            assert!(
                !recv[r.clone()].windows(3).any(|w| w == b"gh:"),
                "the bearer must not appear in a revealed range"
            );
        }
    }

    #[test]
    fn a_header_cannot_answer_for_the_body() {
        // The old scan started at byte zero, so a response header carrying the
        // delimiter was matched before the body's own member.
        let recv: &[u8] = concat!(
            "HTTP/1.1 200 OK\r\n",
            r#"x-echo: "access_token":"decoy""#,
            "\r\n\r\n",
            r#"{"access_token":"real"}"#,
        )
        .as_bytes();
        let l = Layout::token_response(recv).unwrap();
        assert_eq!(l.revealed(recv).concat(), br#""access_token":"""#.to_vec());
        // The committed run is the bearer in the BODY, not the decoy.
        let committed = l.commit.iter().find(|r| r.len() == 4).unwrap();
        assert_eq!(&recv[committed.clone()], b"real");
    }

    #[test]
    fn the_x_token_request_is_revealed_whole() {
        let l = Layout::token_request(X_TOKEN_REQ).unwrap();
        assert_eq!(l.reveal, vec![0..X_TOKEN_REQ.len()]);
        assert!(l.commit.is_empty(), "X hides nothing in its token request");
        assert!(l.tiles(X_TOKEN_REQ.len()));
        // The verifier locates the body after exactly one head boundary.
        let headless = &X_TOKEN_REQ[..20];
        assert_eq!(
            Layout::token_request(headless),
            Err(LayoutError::NoHeadBoundary(0))
        );
    }

    #[test]
    fn the_github_exchange_is_revealed_whole() {
        let req: &[u8] = b"POST /login/oauth/access_token HTTP/1.1\r\nhost: github.com\r\n\r\nclient_id=Iv1.x&code=abc&code_verifier=xyz&client_secret=deadbeef";
        let l = Layout::token_request(req).unwrap();
        assert_eq!(l.reveal, vec![0..req.len()]);
        assert!(l.commit.is_empty(), "the credential is public and revealed");
        assert!(l.tiles(req.len()));
        let revealed = &req[l.reveal[0].clone()];
        assert!(revealed.windows(8).any(|w| w == b"deadbeef"));
    }

    #[test]
    fn form_encode_spells_the_whatwg_alphabet() {
        assert_eq!(form_encode("aZ09*-._"), "aZ09*-._");
        assert_eq!(form_encode("a b"), "a+b");
        assert_eq!(form_encode("~/?&=%"), "%7E%2F%3F%26%3D%25");
        assert_eq!(
            form_encode("https://app.example/cb"),
            "https%3A%2F%2Fapp.example%2Fcb"
        );
    }

    #[test]
    fn the_x_token_body_is_the_profile_fields_in_order() {
        let body = x_token()
            .token_body(&[
                ("client_id", "myClient-1"),
                ("code", "abc123"),
                ("redirect_uri", "https://app.example/cb"),
                ("code_verifier", "xyz~"),
            ])
            .unwrap();
        assert_eq!(
            body,
            "grant_type=authorization_code&client_id=myClient-1&code=abc123&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=xyz%7E"
        );
    }

    #[test]
    fn the_github_token_body_is_the_profile_fields_in_order() {
        let body = github_token()
            .token_body(&[
                ("client_id", "Iv1.x"),
                ("code", "abc"),
                ("redirect_uri", "https://app.example/cb"),
                ("code_verifier", "xyz"),
                ("client_secret", "dead beef"),
            ])
            .unwrap();
        assert_eq!(
            body,
            "client_id=Iv1.x&code=abc&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=xyz&client_secret=dead+beef"
        );
    }

    #[test]
    fn a_field_the_caller_cannot_answer_is_an_error() {
        assert_eq!(
            github_token().token_body(&[("client_id", "Iv1.x")]),
            Err(TokenBodyError::MissingField("code".into()))
        );
        assert_eq!(
            x_token().token_body(&[("client_id", "")]),
            Err(TokenBodyError::EmptyField("client_id".into()))
        );
    }

    #[test]
    fn a_field_the_profile_does_not_take_is_an_error() {
        let x = [
            ("client_id", "myClient-1"),
            ("code", "abc123"),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", "xyz"),
        ];
        let with = |extra| {
            let mut values = x.to_vec();
            values.push(extra);
            x_token().token_body(&values)
        };
        assert_eq!(
            with(("client_secret", "never sent")),
            Err(TokenBodyError::UnknownField("client_secret".into()))
        );
        assert_eq!(
            with(("grant_type", "client_credentials")),
            Err(TokenBodyError::UnknownField("grant_type".into()))
        );
        assert_eq!(
            with(("code_verifer", "typo")),
            Err(TokenBodyError::UnknownField("code_verifer".into()))
        );
    }

    #[test]
    fn the_token_response_reveals_only_the_two_anchors() {
        let recv: &[u8] =
            b"HTTP/1.1 200 OK\r\n\r\n{\"token_type\":\"bearer\",\"access_token\":\"SECRETBEARER\"}";
        let l = Layout::token_response(recv).unwrap();
        assert!(l.tiles(recv.len()));
        assert_eq!(l.revealed(recv), [&b"\"access_token\":\""[..], b"\""]);
        // The bearer is committed, between the two anchors.
        assert!(l.commit.iter().any(|c| recv[c.clone()] == *b"SECRETBEARER"));
    }

    #[test]
    fn the_identity_request_commits_only_the_bearer() {
        let sent: &[u8] = b"GET /2/users/me HTTP/1.1\r\nhost: api.x.com\r\nauthorization: Bearer TOKENVALUE\r\nconnection: close\r\n\r\n";
        let l = Layout::identity_request(sent).unwrap();
        assert!(l.tiles(sent.len()));
        assert_eq!(l.commit.len(), 1, "exactly one credential is hidden");
        assert_eq!(sent[l.commit[0].clone()].to_vec(), b"TOKENVALUE".to_vec());
        // And the framing bytes the verifier compares are revealed.
        let before = &sent[..l.commit[0].start];
        assert!(before.ends_with(b"\r\nauthorization: Bearer "));
        assert!(sent[l.commit[0].end..].starts_with(b"\r\n"));
    }

    #[test]
    fn the_identity_request_is_one_request_ending_the_direction() {
        const ONE: &[u8] =
            b"GET /2/users/me HTTP/1.1\r\nauthorization: Bearer T\r\nconnection: close\r\n\r\n";
        assert_eq!(
            identity_bearer(ONE).map(|bearer| ONE[bearer].to_vec()),
            Ok(b"T".to_vec())
        );
        let trailing = [ONE, b"x"].concat();
        assert_eq!(
            Layout::identity_request(&trailing),
            Err(LayoutError::BytesAfterRequest(1))
        );
        // A second request after the first: the platform would answer both,
        // and the verifier reads one.
        let two = [ONE, ONE].concat();
        assert_eq!(
            Layout::identity_request(&two),
            Err(LayoutError::NoHeadBoundary(2))
        );
        let unterminated = &ONE[..ONE.len() - 2];
        assert_eq!(
            Layout::identity_request(unterminated),
            Err(LayoutError::NoHeadBoundary(0))
        );
    }

    #[test]
    fn an_empty_bearer_header_is_refused() {
        assert_eq!(
            Layout::identity_request(
                b"GET /2/users/me HTTP/1.1\r\nauthorization: Bearer \r\nhost: api.x.com\r\n\r\n"
            ),
            Err(LayoutError::EmptyHeader("authorization"))
        );
    }

    #[test]
    fn a_request_without_the_credential_header_is_an_error() {
        assert_eq!(
            Layout::identity_request(
                b"GET /2/users/me HTTP/1.1\r\nhost: api.x.com\r\n\r\n"
            ),
            Err(LayoutError::MissingHeader("authorization"))
        );
    }

    impl Layout {
        /// The property every layout must have, checked directly rather than
        /// inferred from the ranges looking plausible.
        fn tiles(&self, len: usize) -> bool {
            let mut spans: Vec<Range<usize>> = self
                .reveal
                .iter()
                .chain(self.commit.iter())
                .cloned()
                .collect();
            spans.sort_by_key(|r| r.start);
            let mut at = 0usize;
            for s in spans {
                if s.start != at || s.end <= s.start {
                    return false;
                }
                at = s.end;
            }
            at == len
        }

        /// The committed bytes, in offset order.
        fn committed<'a>(&self, recv: &'a [u8]) -> Vec<&'a [u8]> {
            self.commit.iter().map(|r| &recv[r.clone()]).collect()
        }

        /// A response layout's reveals after its frame, the status line and
        /// the head boundary, which every response layout reveals first.
        pub(crate) fn anchors(&self, recv: &[u8]) -> &[Range<usize>] {
            let (frame, anchors) = self.reveal.split_at(2);
            assert_eq!(&recv[frame[0].clone()], STATUS_LINE);
            assert_eq!(&recv[frame[1].clone()], HEAD_BOUNDARY);
            anchors
        }

        /// A response layout's revealed bytes after its frame, in offset
        /// order.
        pub(crate) fn revealed<'a>(&self, recv: &'a [u8]) -> Vec<&'a [u8]> {
            self.anchors(recv)
                .iter()
                .map(|r| &recv[r.clone()])
                .collect()
        }
    }

    #[test]
    fn the_identity_response_reveals_only_the_anchors() {
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{\"data\":{\"id\":\"2244994945\",\"name\":\"Al\",\"username\":\"Alice_1\"}}";
        let l = Layout::identity_response(recv, &x_identity()).unwrap();
        assert!(l.tiles(recv.len()));
        assert_eq!(
            l.revealed(recv),
            [&b"\"id\":\""[..], b"\"", b"\"username\":\"", b"\""]
        );
        // Each value is its own commitment, exactly as the wire carries it.
        let hidden = l.committed(recv);
        assert!(hidden.contains(&&b"2244994945"[..]), "{hidden:?}");
        assert!(hidden.contains(&&b"Alice_1"[..]), "{hidden:?}");
    }

    #[test]
    fn an_empty_value_is_refused() {
        // Adjacent anchors commit nothing, and the verifier would find no
        // framed commitment to open.
        let recv: &[u8] =
            b"HTTP/1.1 200 OK\r\n\r\n{\"data\":{\"id\":\"7\",\"username\":\"\"}}";
        assert_eq!(
            Layout::identity_response(recv, &x_identity()),
            Err(LayoutError::EmptyField("username".into()))
        );
    }

    #[test]
    fn an_empty_bare_id_is_refused_as_empty() {
        let recv: &[u8] =
            b"HTTP/1.1 200 OK\r\n\r\n{\"login\":\"octocat\",\"id\": ,\"x\":1}";
        assert_eq!(
            Layout::identity_response(recv, &github_identity()),
            Err(LayoutError::EmptyField("id".into()))
        );
    }

    #[test]
    fn the_github_identity_response_reveals_the_id_terminator_and_commits_the_digits() {
        // The bare id closes on a revealed `,` or `}`, which proves the
        // committed digits are the whole number.
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{\"login\":\"octocat\",\"id\":583231,\"node_id\":\"MDQ=\"}";
        let l = Layout::identity_response(recv, &github_identity()).unwrap();
        assert!(l.tiles(recv.len()));
        assert_eq!(
            l.revealed(recv),
            [&b"\"login\":\""[..], b"\"", b"\"id\":", b","]
        );
        let hidden = l.committed(recv);
        assert!(hidden.contains(&&b"octocat"[..]), "{hidden:?}");
        assert!(hidden.contains(&&b"583231"[..]), "{hidden:?}");
    }

    #[test]
    fn a_github_id_closed_by_a_brace_is_revealed_the_same_way() {
        // JSON member order is not the platform's promise, so the id can be
        // last -- and then `}` closes it instead of `,`. The profile fixes both
        // as acceptable; a layout that only ever produced one would refuse
        // half of GitHub's honest responses.
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"login\":\"octocat\",\"id\":583231}";
        let l = Layout::identity_response(recv, &github_identity()).unwrap();
        assert!(l.tiles(recv.len()));
        assert_eq!(l.revealed(recv)[2..], [&b"\"id\":"[..], b"}"]);
    }

    #[test]
    fn the_two_profiles_do_not_read_each_other_s_responses() {
        // The point of taking the three arguments as one profile: crossed, they
        // describe a session nobody ran, and that used to be four arguments
        // away. Each direction is refused by the id, where the shapes differ.
        let github: &[u8] =
            b"HTTP/1.1 200 OK\r\n\r\n{\"login\":\"octocat\",\"id\":583231}";
        let x: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"id\":\"7\",\"username\":\"alice\"}";

        // X's shape wants `"id":"`, and GitHub's id is bare: it fails on the id.
        assert_eq!(
            Layout::identity_response(github, &x_identity()),
            Err(LayoutError::MissingField("id".into()))
        );

        // And GitHub's shape wants digits where X puts a quoted string, so it
        // fails on the id as well rather than reaching the handle.
        assert_eq!(
            Layout::identity_response(x, &github_identity()),
            Err(LayoutError::NotBareInteger("id".into()))
        );
    }

    #[test]
    fn a_bare_id_that_is_not_digits_closed_by_a_comma_or_brace_is_malformed() {
        for body in [
            &br#"{"login":"octocat","id":"583231"}"#[..],
            br#"{"login":"octocat","id":1e3}"#,
            br#"{"login":"octocat","id":583231]"#,
        ] {
            let recv = [&b"HTTP/1.1 200 OK\r\n\r\n"[..], body].concat();
            assert_eq!(
                IdentityMembers::in_response(&recv, &github_identity()),
                Err(LayoutError::NotBareInteger("id".into())),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn overlapping_reveals_are_refused() {
        assert_eq!(
            Layout::revealing([6..9, 0..4, 3..5], 10),
            Err(LayoutError::OverlappingReveals(0..4, 3..5))
        );
        // Touching is not overlapping.
        assert!(Layout::revealing([0..4, 4..5], 10).is_ok());
    }

    #[test]
    fn a_response_that_names_the_handle_first_still_reveals_in_offset_order() {
        // The one fixture with the handle first: it exercises the sort in
        // `Layout::revealing`.
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"username\":\"alice\",\"id\":\"7\"}";
        let l = Layout::identity_response(recv, &x_identity()).unwrap();
        assert!(l.tiles(recv.len()));
        assert_eq!(
            l.revealed(recv),
            [&b"\"username\":\""[..], b"\"", b"\"id\":\"", b"\""]
        );
    }

    #[test]
    fn the_display_name_beside_a_member_stays_committed() {
        // The point of committing the rest: nothing but the anchors around the
        // two values reaches the chain.
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"id\":\"7\",\"name\":\"Al\",\"username\":\"alice\"}";
        let l = Layout::identity_response(recv, &x_identity()).unwrap();
        assert!(l.tiles(recv.len()));
        assert!(!l.commit.is_empty(), "the rest of the response is hidden");
        for r in &l.reveal {
            assert!(
                !recv[r.clone()].windows(2).any(|w| w == b"Al"),
                "the display name is inside a revealed range"
            );
        }
    }

    /// A second member the verifier would read as the first is refused, not
    /// committed beside it.
    #[test]
    fn a_response_naming_a_member_twice_is_refused() {
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"id\":\"7\",\"username\":\"first\",\"username\":\"second\"}";
        let twice = Some(LayoutError::RepeatedField("username".into(), 2));
        assert_eq!(Layout::identity_response(recv, &x_identity()).err(), twice);
        assert_eq!(
            IdentityMembers::in_response(recv, &x_identity()).err(),
            twice
        );
    }

    /// X's id is counted by `"id":"`, as the verifier counts it: a nested
    /// string id is a repeat, and a nested bare one is not.
    #[test]
    fn x_s_string_id_is_counted_by_its_own_anchor() {
        let with = |nested: &str| {
            format!(
                "HTTP/1.1 200 OK\r\n\r\n{{\"data\":{{\"id\":\"7\",\"username\":\"alice\",\"pinned\":{nested}}}}}"
            )
            .into_bytes()
        };
        assert_eq!(
            IdentityMembers::in_response(&with(r#"{"id":"2"}"#), &x_identity()).err(),
            Some(LayoutError::RepeatedField("id".into(), 2))
        );
        let bare = with(r#"{"id":5}"#);
        let members = IdentityMembers::in_response(&bare, &x_identity()).unwrap();
        assert_eq!(&bare[members.id.value], b"7");
    }

    /// The X responses of libID-contracts' `response-framing.json` (PR 164),
    /// read over the whole body: a second string id anywhere is refused, and
    /// an escaped, spaced or bare one is not a second. Its first two cases
    /// differ only in what they reveal, so their body is one.
    #[test]
    fn x_framing_cases_read_as_the_contracts_fixture_says() {
        let nested: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"data\":{\"id\":\"2244994945\",\"pinned\":{\"id\":\"999\"},\"username\":\"Alice_1\"}}";
        assert_eq!(
            IdentityMembers::in_response(nested, &x_identity()).err(),
            Some(LayoutError::RepeatedField("id".into(), 2))
        );
        let accepted = [
            r#"{"data":{"description":"say \"id\":\"999\"","id":"2244994945","username":"Alice_1"}}"#,
            r#"{"data":{"id" : "2244994945", "username" : "Alice_1"}}"#,
            r#"{"data":{"pinned":{"id":5},"id":"2244994945","username":"Alice_1"}}"#,
        ];
        for body in accepted {
            let recv = format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes();
            let members = IdentityMembers::in_response(&recv, &x_identity()).expect(body);
            assert_eq!(&recv[members.id.value], b"2244994945", "{body}");
            assert_eq!(&recv[members.handle.value], b"Alice_1", "{body}");
        }
    }

    #[test]
    fn a_github_id_s_value_is_the_digits_without_the_whitespace_before_the_comma() {
        // The whitespace before `,` is revealed with the terminator.
        let recv: &[u8] =
            b"HTTP/1.1 200 OK\r\n\r\n{\n  \"login\": \"octocat\",\n  \"id\": 583231 ,\n  \"x\": 1\n}";
        let members = IdentityMembers::in_response(recv, &github_identity()).unwrap();
        assert_eq!(&recv[members.id.value.clone()], b"583231");
        let l = Layout::identity_response(recv, &github_identity()).unwrap();
        assert!(l.tiles(recv.len()));
        assert!(l.commit.contains(&members.id.value));
        assert!(l
            .reveal
            .contains(&(members.id.value.end..members.id.member.end)));
        assert_eq!(&recv[members.id.value.end..members.id.member.end], b" ,");
    }

    /// A response with no head boundary is refused as having no head.
    #[test]
    fn a_response_without_a_head_is_refused() {
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n{}";
        assert_eq!(
            Layout::identity_response(recv, &x_identity()).err(),
            Some(LayoutError::UndecodableBody("no response head".into()))
        );
    }

    #[test]
    fn a_missing_member_is_an_error() {
        let recv: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{\"data\":{\"id\":\"7\"}}";
        assert!(matches!(
            Layout::identity_response(recv, &x_identity()),
            Err(LayoutError::MissingField(_))
        ));
    }
}

#[cfg(test)]
mod tables {
    use super::{
        profiles,
        token_bearer,
        IdentityMembers,
        Layout,
        LayoutError,
        SHOWN_STATUS,
    };

    /// The ceremony profiles and the identity platform table name the same
    /// platforms.
    ///
    /// A platform named differently in the two is two keyspaces for one
    /// platform. Both crates come from libid-contracts, but under separate
    /// version requirements a lockfile can pin a pair that never shipped
    /// together.
    #[test]
    fn the_two_tables_name_the_same_platforms() {
        use libid_identity::platforms::PLATFORMS;

        let mut launch: Vec<&str> = profiles::LAUNCH.iter().map(|p| p.platform).collect();
        let mut identity: Vec<&str> = PLATFORMS.iter().map(|p| p.key).collect();
        launch.sort_unstable();
        identity.sort_unstable();
        assert_eq!(launch, identity);
    }

    #[test]
    fn github_pretty_prints_and_the_layout_carries_the_whitespace() {
        // The response GitHub serves for the profile's media type, and the
        // two members the profile reads out of it, revealed as the wire
        // carries them -- whitespace inside, at its offsets.
        let body =
            "{\n  \"login\": \"octocat\",\n  \"id\": 583231,\n  \"node_id\": \"x\"\n}";
        let recv = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let layout = Layout::identity_response(
            recv.as_bytes(),
            &profiles::GITHUB.identity.unwrap(),
        )
        .unwrap();
        assert_eq!(
            layout.revealed(recv.as_bytes()),
            [&b"\"login\": \""[..], b"\"", b"\"id\": ", b","],
            "the anchors carry the whitespace at its offsets"
        );
    }

    fn github_response(head: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n{body}").into_bytes()
    }

    /// `Transfer-Encoding:chunked`, with no space, is still chunked: a member
    /// split across chunks is refused, not committed with the framing in it.
    #[test]
    fn a_chunked_header_without_a_space_is_still_chunked() {
        let recv = github_response(
            "Transfer-Encoding:chunked",
            "d\r\n{\"login\":\"oct\r\nd\r\nocat\",\"id\":1}\r\n0\r\n\r\n",
        );
        assert_eq!(
            IdentityMembers::in_response(&recv, &profiles::GITHUB.identity.unwrap())
                .err(),
            Some(LayoutError::MissingField("login".into()))
        );
    }

    /// A nested `id` anywhere in the body, string or bare, is a second
    /// `"id":` the verifier counts, so the response is refused.
    #[test]
    fn a_nested_id_beside_the_top_level_one_is_refused() {
        for body in [
            r#"{"plan":{"id":"p"},"login":"octocat","id":583231}"#,
            r#"{"plan":{"id":7},"login":"octocat","id":583231}"#,
            r#"{"login":"octocat","id":583231,"plan":{"id" : 7}}"#,
        ] {
            let recv = github_response(&format!("content-length: {}", body.len()), body);
            assert_eq!(
                IdentityMembers::in_response(&recv, &profiles::GITHUB.identity.unwrap()),
                Err(LayoutError::RepeatedField("id".into(), 2)),
                "{body}"
            );
        }
    }

    /// A chunked body that does not decode says so, not that a field is missing.
    #[test]
    fn an_undecodable_chunked_body_is_named() {
        let recv = github_response("Transfer-Encoding: chunked", "zz\r\n{}\r\n0\r\n\r\n");
        let err =
            IdentityMembers::in_response(&recv, &profiles::GITHUB.identity.unwrap())
                .unwrap_err();
        assert!(matches!(err, LayoutError::UndecodableBody(_)));
        assert!(
            err.to_string()
                .starts_with("the response body cannot be decoded: chunked body: "),
            "{err}"
        );
        assert!(matches!(
            token_bearer(&recv),
            Err(LayoutError::UndecodableBody(_))
        ));
    }

    /// Only a `200` read as HTTP/1.1 is a response the verifier reads; an
    /// interim `100` before it, an error and an HTTP/1.0 answer are refused
    /// with their status line.
    #[test]
    fn a_response_other_than_http_1_1_200_is_refused() {
        let unended = [b'x'; 2 * SHOWN_STATUS];
        assert_eq!(
            token_bearer(&unended).err(),
            Some(LayoutError::NotOk("x".repeat(SHOWN_STATUS)))
        );

        let body = r#"{"login":"octocat","id":583231}"#;
        for (status, refused) in [
            ("HTTP/1.1 404 Not Found", "HTTP/1.1 404 Not Found"),
            (
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK",
                "HTTP/1.1 100 Continue",
            ),
            ("HTTP/1.0 200 OK", "HTTP/1.0 200 OK"),
        ] {
            let recv =
                format!("{status}\r\ncontent-length: {}\r\n\r\n{body}", body.len());
            let not_ok = Some(LayoutError::NotOk(refused.into()));
            assert_eq!(
                IdentityMembers::in_response(
                    recv.as_bytes(),
                    &profiles::GITHUB.identity.unwrap()
                )
                .err(),
                not_ok,
                "{status}"
            );
            assert_eq!(token_bearer(recv.as_bytes()).err(), not_ok, "{status}");
        }
    }

    /// A transfer coding other than `chunked` alone is refused, whether it
    /// stacks codings in one header or across two.
    #[test]
    fn a_transfer_coding_other_than_chunked_alone_is_refused() {
        for head in [
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: identity",
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked",
        ] {
            let recv = github_response(
                head,
                "1f\r\n{\"login\":\"octocat\",\"id\":583231}\r\n0\r\n\r\n",
            );
            assert!(
                matches!(
                    IdentityMembers::in_response(
                        &recv,
                        &profiles::GITHUB.identity.unwrap()
                    ),
                    Err(LayoutError::UndecodableBody(_))
                ),
                "{head}"
            );
        }
    }

    /// A header name followed by whitespace, and chunked beside
    /// `Content-Length`, are framing RFC 9112 calls invalid or ambiguous.
    #[test]
    fn an_invalid_or_ambiguous_framing_is_refused() {
        for head in [
            "Transfer-Encoding : chunked",
            "Transfer-Encoding: chunked\r\nContent-Length: 31",
            "Transfer-Encoding: chunked\r\n gzip",
        ] {
            let recv = github_response(
                head,
                "1f\r\n{\"login\":\"octocat\",\"id\":583231}\r\n0\r\n\r\n",
            );
            assert!(
                matches!(
                    IdentityMembers::in_response(
                        &recv,
                        &profiles::GITHUB.identity.unwrap()
                    ),
                    Err(LayoutError::UndecodableBody(_))
                ),
                "{head}"
            );
        }
    }

    /// An anchor escaped inside another string is not the anchor: a bio that
    /// quotes `"id":` leaves the response read.
    #[test]
    fn an_escaped_anchor_inside_a_string_is_not_a_second_member() {
        let body =
            r#"{"login":"octocat","id":583231,"bio":"my \"id\": 1, \"login\":\"x\""}"#;
        let recv = github_response(&format!("content-length: {}", body.len()), body);
        let members =
            IdentityMembers::in_response(&recv, &profiles::GITHUB.identity.unwrap())
                .unwrap();
        assert_eq!(&recv[members.id.value], b"583231");
        assert_eq!(&recv[members.handle.value], b"octocat");
    }

    /// A second bearer, however spaced, is refused rather than one committed.
    #[test]
    fn a_token_response_naming_the_bearer_twice_is_refused() {
        for body in [
            r#"{"access_token":"a","access_token":"b"}"#,
            r#"{"access_token":"a","x":{"access_token" : "b"}}"#,
        ] {
            let recv = github_response(&format!("content-length: {}", body.len()), body);
            assert_eq!(
                token_bearer(&recv),
                Err(LayoutError::RepeatedField("access_token".into(), 2)),
                "{body}"
            );
        }
    }

    /// The status line without its reason phrase and the head boundary are
    /// revealed; the reason phrase and the headers stay committed.
    #[test]
    fn the_status_line_and_the_head_boundary_are_revealed() {
        let recv =
            github_response("content-length: 31", r#"{"login":"octocat","id":583231}"#);
        let layout =
            Layout::identity_response(&recv, &profiles::GITHUB.identity.unwrap())
                .unwrap();
        assert_eq!(&recv[layout.reveal[0].clone()], b"HTTP/1.1 200 ");
        assert_eq!(layout.reveal[1].clone(), 35..39);
        assert_eq!(&recv[layout.reveal[1].clone()], b"\r\n\r\n");
        assert_eq!(layout.commit[0], 13..35);
        assert_eq!(layout.revealed(&recv).len(), 4);
    }
}
