//! TLS transcript parsing and byte-range helpers for selective disclosure.
//!
//! The range helpers return offsets into the raw transcript and fail closed:
//! a range not contiguous in the raw bytes, such as a member split across a
//! chunk boundary, is not found.

use std::ops::Range;

use crate::{
    Error,
    Result,
};

/// The header lines of the head in raw TLS data, after its start line and
/// without their `\r\n`, in order.
fn head_lines(data: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    let head_end = find_first(data, b"\r\n\r\n").unwrap_or(data.len());
    let first = find_first(data, b"\r\n").and_then(|at| at.checked_add(2));
    core::iter::successors(
        first
            .filter(|&start| start < head_end)
            .map(|start| start..line_end(data, start, head_end)),
        move |line| {
            let start = line.end.checked_add(2).filter(|&start| start < head_end)?;
            Some(start..line_end(data, start, head_end))
        },
    )
}

/// The byte ranges of every value of an HTTP header in raw TLS data: each
/// head line whose name matches, case-insensitively, its value without the
/// spaces and tabs HTTP allows around it (RFC 9112 section 5), in order.
fn header_ranges<'a>(
    data: &'a [u8],
    name: &'a str,
) -> impl Iterator<Item = Range<usize>> + 'a {
    head_lines(data).filter_map(move |Range { start, end }| {
        let line = &data[start..end];
        let colon = line.iter().position(|&b| b == b':')?;
        if !line[..colon].eq_ignore_ascii_case(name.as_bytes()) {
            return None;
        }
        let ows = |b: &u8| *b == b' ' || *b == b'\t';
        let value = &line[colon + 1..];
        let lead = value.iter().take_while(|b| ows(b)).count();
        let trail = value[lead..].iter().rev().take_while(|b| ows(b)).count();
        Some(start + colon + 1 + lead..end - trail)
    })
}

/// The end of the head line starting at `start`: its `\r\n`, or `head_end`.
fn line_end(data: &[u8], start: usize, head_end: usize) -> usize {
    find_first(&data[start..head_end], b"\r\n").map_or(head_end, |at| start + at)
}

/// How a response body is framed on the wire (RFC 9112 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    /// No `Transfer-Encoding`: the body is the bytes after the head.
    Plain,
    /// `Transfer-Encoding: chunked`, alone.
    Chunked,
}

impl BodyFraming {
    /// The framing every `Transfer-Encoding` header of `recv` names together.
    ///
    /// Only `chunked` alone is decoded: any other coding, or `chunked` beside
    /// one, leaves a body whose bytes are not the JSON a verifier reads. A
    /// header name followed by whitespace, a line folded onto the one before
    /// it, and `Transfer-Encoding` beside `Content-Length`, are framing RFC
    /// 9112 calls invalid, obsolete or ambiguous, and are refused.
    fn of(recv: &[u8]) -> Result<Self> {
        if head_lines(recv).any(|line| matches!(recv[line].first(), Some(b' ' | b'\t'))) {
            return Err(Error::Transcript {
                detail: "a header line folded onto the one before it".into(),
            });
        }
        let spaced = head_lines(recv).any(|line| {
            let line = &recv[line];
            line.iter().position(|&b| b == b':').is_some_and(|colon| {
                line[..colon].ends_with(b" ") || line[..colon].ends_with(b"\t")
            })
        });
        if spaced {
            return Err(Error::Transcript {
                detail: "a header name followed by whitespace".into(),
            });
        }
        let framing = Self::coded(recv)?;
        if framing == Self::Chunked
            && header_ranges(recv, "Content-Length").next().is_some()
        {
            return Err(Error::Transcript {
                detail: "`Transfer-Encoding` beside `Content-Length`".into(),
            });
        }
        Ok(framing)
    }

    /// The framing the `Transfer-Encoding` headers name alone.
    fn coded(recv: &[u8]) -> Result<Self> {
        let mut codings = header_ranges(recv, "Transfer-Encoding")
            .flat_map(|range| recv[range].split(|&b| b == b','))
            .map(|coding| coding.trim_ascii());
        match (codings.next(), codings.next()) {
            (None, _) => Ok(Self::Plain),
            (Some(coding), None) if coding.eq_ignore_ascii_case(b"chunked") => {
                Ok(Self::Chunked)
            }
            _ => Err(Error::Transcript {
                detail: "a transfer coding other than `chunked` alone".into(),
            }),
        }
    }
}

/// Find the byte range of the HTTP response body in received data.
fn find_response_body_range(recv: &[u8]) -> Option<Range<usize>> {
    let marker = b"\r\n\r\n";
    recv.windows(marker.len())
        .position(|w| w == marker)
        .and_then(|pos| pos.checked_add(marker.len()))
        .map(|body_start| body_start..recv.len())
}

/// Extract and decode the HTTP response body from received TLS data: the
/// bytes after the head, or their chunks joined under `chunked`.
pub(crate) fn extract_response_body(recv: &[u8]) -> Result<Vec<u8>> {
    let range = find_response_body_range(recv).ok_or_else(|| Error::Transcript {
        detail: "no response body found".into(),
    })?;
    let raw_body = &recv[range];
    match BodyFraming::of(recv)? {
        BodyFraming::Plain => Ok(raw_body.to_vec()),
        BodyFraming::Chunked => decode_chunked_body(raw_body),
    }
}

/// Join a chunked body's chunks.
///
/// Every malformed input is an error rather than a shorter body. The reveal
/// ranges are computed over what this returns, so a silent truncation would
/// have the prover select ranges over bytes the server never sent -- and the
/// notary would sign that selection without anyone noticing.
fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let bad = |detail: &str| Error::Transcript {
        detail: format!("chunked body: {detail}"),
    };

    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let (header_len, size) = match httparse::parse_chunk_size(rest) {
            Ok(httparse::Status::Complete(v)) => v,
            Ok(httparse::Status::Partial) => {
                return Err(bad("ends inside a chunk header"))
            }
            Err(_) => return Err(bad("chunk size is not hexadecimal")),
        };
        if size == 0 {
            return Ok(out);
        }
        let size =
            usize::try_from(size).map_err(|_| bad("chunk larger than this machine"))?;
        let body_end = header_len
            .checked_add(size)
            .ok_or_else(|| bad("chunk length overflows"))?;
        let chunk = rest
            .get(header_len..body_end)
            .ok_or_else(|| bad("chunk is shorter than its declared size"))?;
        out.extend_from_slice(chunk);

        // The CRLF that closes a chunk. Its absence means the framing is not
        // what it claims, and the next size would be read from the wrong place.
        let after = rest
            .get(body_end..body_end + 2)
            .ok_or_else(|| bad("ends before a chunk terminator"))?;
        if after != b"\r\n" {
            return Err(bad("chunk is not terminated by CRLF"));
        }
        rest = &rest[body_end + 2..];
    }
}

/// A `"field":"value"` or `"field":123` member, and the value inside it.
///
/// Two ranges rather than one because a caller that reveals the delimiters and
/// commits the value needs both boundaries, and deriving the inner one from the
/// outer one means restating the template -- which is a second place to change
/// the field name and one place to forget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonMember {
    /// From the key's opening quote through the value's closing quote, or for
    /// a bare integer through the whitespace and the `,` or `}` after it.
    pub member: Range<usize>,
    /// The value without quotes: the bytes between them, empty for `""`, or
    /// the digits, empty when none precede the terminator.
    pub value: Range<usize>,
}

/// A member whose key is present but whose value is not a bare integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NotBareInteger;

impl JsonMember {
    /// The first member named `field` in `body`, offsets into `body`.
    ///
    /// Accepts whitespace only beside the colon, as the on-chain reader
    /// (`CeremonyAttestation.requireFramedCommitment`) does. It finds the
    /// first of several: a caller that needs one checks the count first, as
    /// the ceremony's `Response` does.
    fn in_body(body: &[u8], field: &str) -> Option<Self> {
        // The key, then `:`, then the value's opening quote, with the
        // whitespace JSON allows on either side of the colon kept inside the
        // member -- [`key_and_value`] says why.
        let (start, quote) = key_and_value(body, field, true)?;
        let value = quote.checked_add(1)?;
        let close = string_end(body, value)?;
        Some(Self {
            // From the opening `"` of the key through the closing `"` of the value.
            member: start..close.checked_add(1)?,
            value: value..close,
        })
    }

    /// The member named `field_name` in an HTTP response's body, offsets into
    /// the raw `recv` transcript.
    pub(crate) fn in_response(recv: &[u8], field_name: &str) -> Option<Self> {
        Self::locate(recv, field_name, Self::in_body)
    }

    /// The two runs a layout reveals around the committed value.
    pub(crate) fn anchors(&self) -> [Range<usize>; 2] {
        [
            self.member.start..self.value.start,
            self.value.end..self.member.end,
        ]
    }

    /// The bare integer member named `field` in `body`: `member` runs through
    /// the `,` or `}` closing the number, `value` is the digits alone.
    /// Reads digits, then the terminator, as `requireFramedInteger` does.
    /// A key of another shape is passed over, as the quoted scan does. This
    /// returns the first bare-shaped member in document order; the ceremony's
    /// `Response` refuses a body holding the anchor more than once.
    fn bare_in_body(body: &[u8], field: &str) -> Option<Self> {
        let mut from = 0;
        loop {
            let (key, value) = key_and_value(body.get(from..)?, field, false)?;
            let (start, digits) = (from.checked_add(key)?, from.checked_add(value)?);
            // Every digit, a leading zero included: the id rule is not the layout's.
            let width = body
                .get(digits..)?
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let end = digits.checked_add(width)?;
            // The terminator proves the digits are the whole number (REQ-PLAT-51).
            let term = skip_json_whitespace(body, end);
            if matches!(body.get(term), Some(b',' | b'}')) {
                return Some(Self {
                    member: start..term.checked_add(1)?,
                    value: digits..end,
                });
            }
            from = start.checked_add(1)?;
        }
    }

    /// The bare integer member named `field_name` in an HTTP response's body,
    /// offsets into the raw `recv` transcript. `Err` when the decoded body has
    /// the key but its value is not digits closed by `,` or `}`.
    pub(crate) fn bare_in_response(
        recv: &[u8],
        field_name: &str,
    ) -> Result<Option<Self>, NotBareInteger> {
        if let Some(found) = Self::locate(recv, field_name, Self::bare_in_body) {
            return Ok(Some(found));
        }
        let malformed = extract_response_body(recv).is_ok_and(|body| {
            key_and_value(&body, field_name, false).is_some()
                && Self::bare_in_body(&body, field_name).is_none()
        });
        if malformed {
            Err(NotBareInteger)
        } else {
            Ok(None)
        }
    }

    /// `scan` over the response body of `recv`, offsets into `recv`. The raw
    /// and decoded bodies must hold the member's same bytes.
    fn locate(
        recv: &[u8],
        field_name: &str,
        scan: fn(&[u8], &str) -> Option<Self>,
    ) -> Option<Self> {
        let body_range = find_response_body_range(recv)?;
        let raw_body = &recv[body_range.clone()];
        let decoded_body = extract_response_body(recv).ok()?;

        let decoded = scan(&decoded_body, field_name)?;
        let raw = scan(raw_body, field_name)?;
        require_contiguous(
            raw_body.get(raw.member.clone())?,
            decoded_body.get(decoded.member)?,
        )?;

        let at = |offset: usize| body_range.start.checked_add(offset);
        Some(Self {
            member: at(raw.member.start)?..at(raw.member.end)?,
            value: at(raw.value.start)?..at(raw.value.end)?,
        })
    }
}

/// The bytes a verifier frames a member's value with: `"field":"` before a
/// string, `"field":` before a bare integer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Anchor(Vec<u8>);

impl Anchor {
    /// The anchor of the string member `field`.
    pub(crate) fn string(field: &str) -> Self {
        Self(format!("\"{field}\":\"").into_bytes())
    }

    /// The anchor of the bare integer member `field`.
    pub(crate) fn integer(field: &str) -> Self {
        Self(format!("\"{field}\":").into_bytes())
    }

    /// How often the anchor occurs in `body` once JSON whitespace beside a
    /// structural byte is removed, overlaps included: the count the on-chain
    /// reader (`CeremonyFields.occurrences` over `normalizeJsonBytes`) makes.
    pub(crate) fn count_in(&self, body: &[u8]) -> usize {
        normalized(body)
            .windows(self.0.len())
            .filter(|window| *window == self.0.as_slice())
            .count()
    }
}

/// `data` without each run of JSON whitespace that follows a kept structural
/// byte or precedes one, as `CeremonyFields.normalizeJsonBytes` removes it.
fn normalized(data: &[u8]) -> Vec<u8> {
    let structural = |b: &u8| matches!(b, b':' | b',' | b'{' | b'}' | b'[' | b']');
    let mut out = Vec::with_capacity(data.len());
    let mut at = 0;
    while let Some(&byte) = data.get(at) {
        let run_end = skip_json_whitespace(data, at);
        if run_end == at {
            out.push(byte);
            at += 1;
            continue;
        }
        if !(out.last().is_some_and(structural)
            || data.get(run_end).is_some_and(structural))
        {
            out.extend_from_slice(&data[at..run_end]);
        }
        at = run_end;
    }
    out
}

/// The first occurrence of `needle`, or nothing.
pub(crate) fn find_first(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The offset past the run of JSON whitespace starting at `at`, or `at`.
fn skip_json_whitespace(body: &[u8], mut at: usize) -> usize {
    while let Some(b' ' | b'\t' | b'\n' | b'\r') = body.get(at) {
        at += 1;
    }
    at
}

/// The first `"field"` in `body` that a colon follows, as the offset of the
/// key's opening quote and the offset of the value's first byte -- past the
/// whitespace JSON allows on either side of the colon (RFC 8259 section 2),
/// and, when `quoted`, only where that byte is the value's opening quote.
///
/// A `"login"` that is another member's value, or a key of another shape, is
/// passed over. GitHub pretty-prints its identity response, so a template
/// without the whitespace allowance matches nothing it serves. The whitespace
/// stays inside the member a caller cuts from these offsets: the verifier
/// reads the range as the wire carried it and removes that whitespace itself
/// before it compares, so the range has to carry it.
fn key_and_value(body: &[u8], field: &str, quoted: bool) -> Option<(usize, usize)> {
    let key = format!("\"{field}\"");
    let mut from = 0;
    loop {
        let start = find_first(body.get(from..)?, key.as_bytes())?.checked_add(from)?;
        let colon = skip_json_whitespace(body, start.checked_add(key.len())?);
        if body.get(colon) == Some(&b':') {
            let value = skip_json_whitespace(body, colon.checked_add(1)?);
            if !quoted || body.get(value) == Some(&b'"') {
                return Some((start, value));
            }
        }
        from = start.checked_add(1)?;
    }
}

/// The offset of the `"` closing the JSON string whose contents start at
/// `from`: a backslash escapes the byte after it, so `\"` stays inside.
fn string_end(body: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        match body.get(at)? {
            b'"' => return Some(at),
            b'\\' => at = at.checked_add(2)?,
            _ => at = at.checked_add(1)?,
        }
    }
}

/// The raw bytes are the member, and not the member with framing through it.
///
/// A chunked body carries `\r\n<size>\r\n` between chunks, and that framing
/// holds no quote, comma or brace -- so a member split across a boundary is
/// found in the decoded body AND in the raw one, and the raw range silently
/// spans the framing. What that range selects is not the member: revealed, it
/// puts framing inside the handle a verifier reads; committed, it puts framing
/// inside the bearer a circuit opens against the clean value the caller was
/// handed. Re-framing cannot repair it, because a commitment covers one
/// contiguous run and this member is two.
///
/// So the session is refused here, where the reason is a decodable body rather
/// than an unopenable commitment three components later.
fn require_contiguous(raw: &[u8], decoded: &[u8]) -> Option<()> {
    (raw == decoded).then_some(())
}

#[cfg(test)]
mod tests {
    /// A chunk header that is not a hex size used to end the body silently:
    /// the size parsed as `unwrap_or(0)`, the loop hit `break`, and the caller
    /// got a short body with no error. The reveal ranges are computed from
    /// that body, so the prover would select them over bytes the server never
    /// sent -- and never learn.
    fn head(lines: &str) -> Vec<u8> {
        format!("GET /user HTTP/1.1\r\n{lines}\r\n\r\nAuthorization: body").into_bytes()
    }

    fn header<'a>(data: &'a [u8], name: &str) -> Option<&'a [u8]> {
        super::header_ranges(data, name).next().map(|r| &data[r])
    }

    #[test]
    fn a_header_name_matches_in_any_case() {
        let data = head("authorization: Bearer t");
        assert_eq!(header(&data, "Authorization"), Some(&b"Bearer t"[..]));
    }

    #[test]
    fn a_header_value_drops_the_spaces_and_tabs_around_it() {
        let data = head("Authorization:\t  Bearer t \t");
        assert_eq!(header(&data, "authorization"), Some(&b"Bearer t"[..]));
    }

    #[test]
    fn a_header_without_a_space_after_its_colon_is_found() {
        let data = head("Host: x\r\nAuthorization:Bearer t");
        assert_eq!(header(&data, "Authorization"), Some(&b"Bearer t"[..]));
    }

    #[test]
    fn the_first_header_of_a_name_wins() {
        let data = head("Authorization: first\r\nAuthorization: second");
        assert_eq!(header(&data, "Authorization"), Some(&b"first"[..]));
    }

    #[test]
    fn a_name_that_only_starts_with_the_header_s_does_not_match() {
        let data = head("Authorization-Extra: x");
        assert_eq!(header(&data, "Authorization"), None);
    }

    #[test]
    fn neither_the_request_line_nor_the_body_is_a_header() {
        let data = b"Authorization: line\r\nHost: x\r\n\r\nAuthorization: body";
        assert_eq!(header(data, "Authorization"), None);
    }

    #[test]
    fn an_empty_header_value_is_an_empty_range() {
        let data = head("Authorization: \t");
        assert_eq!(header(&data, "Authorization"), Some(&b""[..]));
    }

    #[test]
    fn a_malformed_chunk_size_is_an_error_not_a_short_body() {
        let recv = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
5\r\nhello\r\nzz\r\nworld\r\n0\r\n\r\n";
        assert!(super::extract_response_body(recv).is_err());
    }

    #[test]
    fn a_truncated_chunk_is_an_error_too() {
        // The size says 20 bytes and 5 follow.
        let recv = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
14\r\nhello";
        assert!(super::extract_response_body(recv).is_err());
    }

    use super::*;

    /// The member range [`JsonMember`] finds in a bare body.
    fn member(body: &[u8], field: &str) -> Option<Range<usize>> {
        JsonMember::in_body(body, field).map(|m| m.member)
    }

    /// The bare-integer member range [`JsonMember`] finds in a bare body.
    fn bare_member(body: &[u8], field: &str) -> Option<Range<usize>> {
        JsonMember::bare_in_body(body, field).map(|m| m.member)
    }

    #[test]
    fn extract_response_body_decodes_chunked() {
        let recv = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1,\r\n8\r\n\"b\":\"x\"}\r\n0\r\n\r\n";
        let body = extract_response_body(recv).unwrap();
        assert_eq!(body, br#"{"a":1,"b":"x"}"#);
    }

    #[test]
    fn the_locator_returns_the_first_of_two_members() {
        // The locator only finds a member; the ceremony's `Response` counts
        // the anchor over the whole body and refuses this body.
        let body = br#"{"login":"octocat","user":{"login":"second"}}"#;
        let range = member(body, "login").unwrap();
        assert_eq!(&body[range], br#""login":"octocat""#);

        let bare = br#"{"id":1,"user":{"id":2}}"#;
        let range = bare_member(bare, "id").unwrap();
        assert_eq!(&bare[range], br#""id":1,"#);
    }

    #[test]
    fn a_spaced_member_is_found_with_its_whitespace_inside() {
        // GitHub pretty-prints: a space after the colon, a newline and an
        // indent before every key. The reader on chain removes the JSON
        // whitespace beside a structural byte before it looks, so the member
        // is found here and revealed with that whitespace at its offsets.
        let body = b"{\n  \"login\" : \"octocat\",\n  \"id\": 583231\n}";
        let member = member(body, "login").unwrap();
        assert_eq!(&body[member], b"\"login\" : \"octocat\"");
        let id = bare_member(body, "id").unwrap();
        assert_eq!(&body[id], b"\"id\": 583231\n}");
    }

    #[test]
    fn a_key_that_is_only_a_value_is_passed_over() {
        // `"login"` appears first as another member's value; the member is the
        // one a colon and a quote follow.
        let body = br#"{"name":"login","login":"octocat"}"#;
        let member = member(body, "login").unwrap();
        assert_eq!(&body[member], br#""login":"octocat""#);
    }

    #[test]
    fn whitespace_inside_a_number_is_not_a_number() {
        // `123 4` is two tokens where one is expected; the reader on chain
        // keeps that space and refuses it as the terminator, and so nothing is
        // revealed for it here.
        assert_eq!(bare_member(b"{\"id\":123 4}", "id"), None);
    }

    #[test]
    fn every_json_whitespace_byte_is_kept_inside_the_member() {
        // Each byte RFC 8259 section 2 calls whitespace, alone and as a run,
        // on both sides of the colon and before the integer's terminator: the
        // ranges are the members as the wire carries them.
        for ws in [" ", "\t", "\n", "\r", " \t\r\n"] {
            let member = format!("\"login\"{ws}:{ws}\"octocat\"");
            let id = format!("\"id\"{ws}:{ws}123{ws},");
            let recv = format!("HTTP/1.1 200 OK\r\n\r\n{{{id}{member}}}");
            let recv = recv.as_bytes();
            assert_eq!(
                &recv[JsonMember::in_response(recv, "login").unwrap().member],
                member.as_bytes()
            );
            assert_eq!(
                &recv[JsonMember::bare_in_response(recv, "id")
                    .unwrap()
                    .unwrap()
                    .member],
                id.as_bytes()
            );
        }
    }

    #[test]
    fn a_byte_json_does_not_call_whitespace_is_not_skipped() {
        // Vertical tab and form feed are whitespace to a text editor and not
        // to RFC 8259; the reader on chain keeps them, so nothing is found
        // over them here.
        for ws in ["\u{000b}", "\u{000c}"] {
            let body = format!("{{\"login\":{ws}\"octocat\",\"id\":{ws}123}}");
            assert_eq!(member(body.as_bytes(), "login"), None);
            assert_eq!(bare_member(body.as_bytes(), "id"), None);
        }
    }

    #[test]
    fn a_number_of_another_shape_is_not_a_number() {
        // Digits and nothing else: an exponent or a fraction puts a byte where
        // the terminator must be.
        for value in ["1e3", "1.5"] {
            let body = format!("{{\"id\": {value}}}");
            assert_eq!(bare_member(body.as_bytes(), "id"), None);
        }
    }

    #[test]
    fn whitespace_split_by_chunk_framing_is_not_a_contiguous_member() {
        // The framing lands in the whitespace rather than in the value, and
        // the member still spans two chunks: refused all the same.
        let recv = straddling(r#"{"login" "#, r#": "alice"}"#);
        assert!(JsonMember::in_response(&recv, "login").is_none());
        let recv = straddling(r#"{"id": "#, r#"123}"#);
        assert_eq!(JsonMember::bare_in_response(&recv, "id"), Ok(None));
    }

    #[test]
    fn a_quoted_value_is_not_a_bare_number() {
        // Digits, then the terminator: a scan to the first `,` would return
        // `"id":"7",`.
        let body = br#"{"login":"octocat","id":"7","x":1}"#;
        assert!(bare_member(body, "id").is_none());
    }

    #[test]
    fn a_bare_member_with_no_digits_has_an_empty_value() {
        // Found, so the layout reports the field empty rather than missing.
        for body in [&br#"{"id": ,"x":1}"#[..], br#"{"id":}"#] {
            let found = JsonMember::bare_in_body(body, "id").unwrap();
            assert!(found.value.is_empty(), "{found:?}");
        }
    }

    #[test]
    fn a_leading_zero_and_zero_itself_are_located() {
        // Located with every digit rather than reported missing.
        for (body, value) in [
            (&br#"{"id":0123,"x":1}"#[..], &b"0123"[..]),
            (br#"{"id":0,"x":1}"#, b"0"),
        ] {
            let found = JsonMember::bare_in_body(body, "id").unwrap();
            assert_eq!(&body[found.value], value);
        }
    }

    #[test]
    fn a_terminator_the_profile_does_not_fix_is_refused() {
        // Only `,` and `}` close the digits. A `]` means the id sat in an array
        // the profile never described.
        assert!(bare_member(br#"{"a":[1,"id":7]}"#, "id").is_none());
        // And digits running to the end of the range have no terminator at all,
        // which is `Found.None` on chain rather than a value.
        assert!(bare_member(br#"{"id":7"#, "id").is_none());
    }

    #[test]
    fn a_lookalike_key_does_not_match() {
        // `"node_id":` contains `id":` but not `"id":` -- the full delimiter is
        // what keeps a neighbouring member out, on both sides.
        let body = br#"{"node_id":"MDQ=","id":123}"#;
        let range = bare_member(body, "id").unwrap();
        assert_eq!(&body[range], br#""id":123}"#);
    }

    #[test]
    fn a_member_is_found_past_the_headers() {
        let recv = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"body\":\"hello world\",\"user\":{\"login\":\"alice\"}}";

        let range = JsonMember::in_response(recv, "login").unwrap().member;
        assert_eq!(&recv[range], br#""login":"alice""#);

        let range = JsonMember::in_response(recv, "body").unwrap().member;
        assert_eq!(&recv[range], br#""body":"hello world""#);
    }

    /// A chunked response whose `field` value is cut in half by a chunk
    /// boundary. The framing carries no quote, comma or brace, so every scan
    /// here runs straight through it.
    fn straddling(head: &str, tail: &str) -> Vec<u8> {
        let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for part in [head, tail] {
            out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            out.extend_from_slice(part.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
        out
    }

    /// The property every caller of `JsonMember::in_response` depends on: the
    /// value sits inside the member, and what the member holds either side of
    /// it is exactly the two delimiters. A boundary that drifts breaks this
    /// before it reaches a layout, where the symptom is a committed bearer with
    /// a quote in it.
    fn assert_brackets(recv: &[u8], found: &JsonMember, field: &str, value: &[u8]) {
        assert!(
            found.member.start <= found.value.start
                && found.value.end <= found.member.end,
            "the value must sit inside the member"
        );
        assert_eq!(&recv[found.value.clone()], value, "value bytes");
        assert_eq!(
            &recv[found.member.start..found.value.start],
            format!("\"{field}\":\"").as_bytes(),
            "opening delimiter"
        );
        assert_eq!(
            &recv[found.value.end..found.member.end],
            b"\"",
            "closing quote"
        );
    }

    #[test]
    fn the_member_brackets_its_value_with_the_two_delimiters() {
        let recv = b"HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"ghu_ABC\",\"x\":1}";
        let found = JsonMember::in_response(recv, "access_token").unwrap();
        assert_brackets(recv, &found, "access_token", b"ghu_ABC");
    }

    #[test]
    fn a_value_carrying_structural_bytes_still_ends_at_its_quote() {
        // Only `"` closes a JSON string, so a value holding `:`, `,` or `}`
        // must not shorten the member -- a scan that stopped at one would
        // commit a prefix of the bearer and reveal the rest of it.
        let recv = b"HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"a:b,c}d\",\"x\":1}";
        let found = JsonMember::in_response(recv, "access_token").unwrap();
        assert_brackets(recv, &found, "access_token", b"a:b,c}d");
    }

    #[test]
    fn an_empty_value_is_found_with_an_empty_range() {
        // Found, not refused: whether an empty value is usable is the caller's
        // rule, and `token_response` has its own reason to refuse one.
        let recv = b"HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"\"}";
        let found = JsonMember::in_response(recv, "access_token").unwrap();
        assert!(found.value.is_empty());
        assert_eq!(&recv[found.member.clone()], b"\"access_token\":\"\"");
    }

    #[test]
    fn a_bare_integer_s_value_is_the_digits_alone() {
        // The committed range the circuit opens: digits only, never the
        // whitespace before the terminator nor the terminator itself.
        for (body, tail) in [
            (
                "{\n  \"login\": \"octocat\",\n  \"id\": 583231 \t,\n  \"x\": 1\n}",
                &b" \t,"[..],
            ),
            ("{\"login\":\"octocat\",\"id\":583231\n}", b"\n}"),
        ] {
            let recv = format!("HTTP/1.1 200 OK\r\n\r\n{body}");
            let recv = recv.as_bytes();
            let found = JsonMember::bare_in_response(recv, "id").unwrap().unwrap();
            assert_eq!(&recv[found.value.clone()], b"583231");
            assert_eq!(&recv[found.value.end..found.member.end], tail);
            assert!(recv[found.member.start..found.value.start].starts_with(b"\"id\":"));
        }
    }

    #[test]
    fn a_member_split_by_chunk_framing_is_refused() {
        // Found in both bodies, and the raw range spans `\r\n<size>\r\n` in the
        // middle of the value. Revealed it would put framing inside the handle
        // a verifier reads; committed, inside the bearer a circuit opens.
        let recv = straddling(r#"{"login":"oct"#, r#"ocat","id":1}"#);
        assert!(JsonMember::in_response(&recv, "login").is_none());
    }

    #[test]
    fn a_bare_id_split_by_chunk_framing_is_refused() {
        let recv = straddling(r#"{"login":"octocat","id":12"#, r#"34,"x":1}"#);
        assert_eq!(JsonMember::bare_in_response(&recv, "id"), Ok(None));
    }

    #[test]
    fn a_chunked_member_inside_one_chunk_still_resolves() {
        // The point is contiguity, not chunking: a body that happens to be
        // chunked is fine as long as the member sits in one piece.
        let recv = straddling(r#"{"login":"octocat","#, r#""id":1}"#);
        let range = JsonMember::in_response(&recv, "login").unwrap().member;
        assert_eq!(&recv[range], br#""login":"octocat""#);
    }

    #[test]
    fn a_missing_member_is_not_found() {
        let recv =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"foo\":\"bar\"}";
        assert!(JsonMember::in_response(recv, "missing").is_none());
    }

    #[test]
    fn an_escaped_quote_stays_inside_the_value() {
        // The value `a"b\` as JSON writes it: an escaped quote, then an
        // escaped backslash before the closing quote.
        let recv = [
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            br#"{"login":"a\"b\\","id":1}"#,
        ]
        .concat();
        let member = JsonMember::in_response(&recv, "login").unwrap();
        assert_eq!(&recv[member.value], br#"a\"b\\"#);
    }
}
