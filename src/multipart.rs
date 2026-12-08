//! `multipart/form-data` request bodies (RFC 7578 on top of RFC 2046).
//!
//! One parser serves the upload bridges (`_req_file_count`, `_req_file_field`,
//! `_req_file_name`, `_req_file_type`, `_req_file_content`) and the CSRF
//! check's `_csrf` form field. It works on bytes: part contents are kept
//! byte-for-byte (0x00, 0xFF, CRLF inside the content, invalid UTF-8), and
//! only the part headers are read as text.
//!
//! The body it sees is already capped by the server's request body limit; the
//! parser adds a cap on the number of parts ([`MAX_PARTS`]).

/// Most parts one body may have. A body with more is treated as malformed.
pub const MAX_PARTS: usize = 1000;

/// Longest boundary RFC 2046 allows.
const MAX_BOUNDARY_LEN: usize = 70;

/// One part of a multipart/form-data body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Part {
    /// The `name` parameter of the part's Content-Disposition ("" when absent).
    pub name: String,
    /// The client's file name when the Content-Disposition has a `filename`
    /// (or `filename*`) parameter, with any directory part removed. `None`
    /// for a plain form field.
    pub filename: Option<String>,
    /// The part's declared Content-Type ("" when absent).
    pub content_type: String,
    /// The exact part content, without the CRLF that precedes the delimiter.
    pub content: Vec<u8>,
}

impl Part {
    /// Whether the part is a file (its Content-Disposition names a file).
    pub fn is_file(&self) -> bool {
        self.filename.is_some()
    }
}

/// The uploaded files of a request, as the `_req_file_*` bridges see them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Uploads {
    /// The request is not `multipart/form-data` (or has no Content-Type).
    NotMultipart,
    /// The body parsed; the file parts in body order.
    Files(Vec<Part>),
    /// The Content-Type says `multipart/form-data` but the body cannot be
    /// parsed (missing boundary, no closing delimiter, malformed headers,
    /// more than [`MAX_PARTS`] parts).
    Malformed,
}

impl Uploads {
    /// Read the uploads of a request from its Content-Type header and body.
    pub fn from_request(content_type: Option<&str>, body: &[u8]) -> Self {
        let Some(content_type) = content_type else {
            return Uploads::NotMultipart;
        };
        if !is_multipart_form_data(content_type) {
            return Uploads::NotMultipart;
        }
        let Some(boundary) = boundary(content_type) else {
            return Uploads::Malformed;
        };
        match parse(body, &boundary) {
            Some(parts) => Uploads::Files(parts.into_iter().filter(Part::is_file).collect()),
            None => Uploads::Malformed,
        }
    }

    /// `_req_file_count`: the number of file parts, `0` when the request is
    /// not multipart/form-data, `-1` when the multipart body is malformed.
    pub fn count(&self) -> i64 {
        match self {
            Uploads::NotMultipart => 0,
            Uploads::Files(files) => files.len() as i64,
            Uploads::Malformed => -1,
        }
    }

    /// The file part at `index`, `None` when out of range or there are no files.
    pub fn file(&self, index: i64) -> Option<&Part> {
        match self {
            Uploads::Files(files) => usize::try_from(index).ok().and_then(|i| files.get(i)),
            _ => None,
        }
    }
}

/// Whether a Content-Type value is `multipart/form-data`.
pub fn is_multipart_form_data(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("multipart/form-data")
}

/// The `boundary` parameter of a multipart Content-Type, `None` when absent,
/// empty or longer than 70 characters.
pub fn boundary(content_type: &str) -> Option<String> {
    let params = header_params(content_type.split_once(';').map(|(_, p)| p).unwrap_or(""));
    let value = params
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("boundary"))
        .map(|(_, v)| v)?;
    (!value.is_empty() && value.len() <= MAX_BOUNDARY_LEN).then_some(value)
}

/// Parse a multipart body with the given boundary. `None` when the body is
/// malformed: no opening delimiter, no closing delimiter, a part without a
/// header/body separator, a header line without a colon, or more than
/// [`MAX_PARTS`] parts.
pub fn parse(body: &[u8], boundary: &str) -> Option<Vec<Part>> {
    let delimiter = format!("--{}", boundary).into_bytes();
    // Every delimiter after the first one is preceded by CRLF, which belongs
    // to the delimiter, not to the content before it.
    let mut inner_delimiter = b"\r\n".to_vec();
    inner_delimiter.extend_from_slice(&delimiter);

    // The first delimiter starts the body or follows the preamble's CRLF.
    let mut pos = if body.starts_with(&delimiter) {
        delimiter.len()
    } else {
        find(body, &inner_delimiter, 0)? + inner_delimiter.len()
    };

    let mut parts = Vec::new();
    loop {
        // After a delimiter: "--" closes the body; otherwise optional
        // transport padding (spaces / tabs) and a CRLF start the next part.
        if body[pos..].starts_with(b"--") {
            return Some(parts);
        }
        while matches!(body.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        if !body[pos..].starts_with(b"\r\n") {
            return None;
        }
        pos += 2;

        let end = find(body, &inner_delimiter, pos)?;
        if parts.len() == MAX_PARTS {
            return None;
        }
        parts.push(parse_part(&body[pos..end])?);
        pos = end + inner_delimiter.len();
    }
}

/// Parse one part (headers, blank line, content).
fn parse_part(raw: &[u8]) -> Option<Part> {
    // A part with no headers starts with the blank line itself.
    let (head, content) = if let Some(rest) = raw.strip_prefix(b"\r\n") {
        (&[][..], rest)
    } else {
        let split = find(raw, b"\r\n\r\n", 0)?;
        (&raw[..split], &raw[split + 4..])
    };

    let mut part = Part {
        content: content.to_vec(),
        ..Part::default()
    };
    let head = String::from_utf8_lossy(head);
    for line in head.split("\r\n") {
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-disposition") {
            apply_content_disposition(&mut part, value);
        } else if name.eq_ignore_ascii_case("content-type") {
            part.content_type = value.to_string();
        }
    }
    Some(part)
}

/// Fill `name` and `filename` from a Content-Disposition value such as
/// `form-data; name="doc"; filename="a.pdf"; filename*=UTF-8''%C3%A9.pdf`.
fn apply_content_disposition(part: &mut Part, value: &str) {
    let params = header_params(value.split_once(';').map(|(_, p)| p).unwrap_or(""));
    let mut filename = None;
    let mut filename_ext = None;
    for (key, val) in params {
        if key.eq_ignore_ascii_case("name") {
            part.name = val;
        } else if key.eq_ignore_ascii_case("filename") {
            filename = Some(val);
        } else if key.eq_ignore_ascii_case("filename*") {
            filename_ext = Some(decode_ext_value(&val));
        }
    }
    // `filename*` wins when it decodes; an undecodable one falls back to
    // `filename`, and is used as written when there is no `filename`.
    part.filename = match (filename_ext, filename) {
        (Some(Some(decoded)), _) => Some(decoded),
        (Some(None), Some(plain)) => Some(plain),
        (Some(None), None) => Some(String::new()),
        (None, plain) => plain,
    }
    .map(|name| base_name(&name).to_string());
}

/// The file name without any directory part: everything after the last `/`
/// or `\`.
pub fn base_name(name: &str) -> &str {
    match name.rfind(['/', '\\']) {
        Some(i) => &name[i + 1..],
        None => name,
    }
}

/// Decode an RFC 5987 `ext-value` (`charset'language'percent-encoded`).
/// UTF-8 and ISO-8859-1 are supported; `None` for anything else or a bad
/// encoding.
fn decode_ext_value(value: &str) -> Option<String> {
    let mut pieces = value.splitn(3, '\'');
    let charset = pieces.next()?;
    let _language = pieces.next()?;
    let encoded = pieces.next()?;
    let bytes = percent_decode(encoded)?;
    if charset.eq_ignore_ascii_case("utf-8") {
        String::from_utf8(bytes).ok()
    } else if charset.eq_ignore_ascii_case("iso-8859-1") {
        Some(bytes.into_iter().map(char::from).collect())
    } else {
        None
    }
}

/// Percent-decode text; `None` for a `%` not followed by two hex digits.
fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Split `; key=value; key="quoted; value"` header parameters. Quoted values
/// may contain `;`; `\"` inside quotes is a literal quote. Other backslashes
/// are kept, so Windows paths such as `C:\docs\a.txt` survive.
fn header_params(text: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        // Skip separators and whitespace before a key.
        while matches!(chars.peek(), Some(';' | ' ' | '\t')) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c == ';' {
                break;
            }
            key.push(c);
            chars.next();
        }
        let key = key.trim().to_string();
        let mut value = String::new();
        if chars.peek() == Some(&'=') {
            chars.next();
            while matches!(chars.peek(), Some(' ' | '\t')) {
                chars.next();
            }
            if chars.peek() == Some(&'"') {
                chars.next();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' if chars.peek() == Some(&'"') => {
                            value.push('"');
                            chars.next();
                        }
                        other => value.push(other),
                    }
                }
                // Anything between the closing quote and the next `;` is ignored.
                while let Some(&c) = chars.peek() {
                    if c == ';' {
                        break;
                    }
                    chars.next();
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c == ';' {
                        break;
                    }
                    value.push(c);
                    chars.next();
                }
                value = value.trim().to_string();
            }
        }
        if !key.is_empty() {
            params.push((key, value));
        }
    }
    params
}

/// The first index at or after `from` where `needle` occurs in `haystack`.
fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CT: &str = "multipart/form-data; boundary=XyZ";

    fn body(parts: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(b"--XyZ\r\n");
            out.extend_from_slice(part);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"--XyZ--\r\n");
        out
    }

    #[test]
    fn binary_content_survives_byte_for_byte() {
        let content: Vec<u8> = vec![0x00, 0xFF, 0xFE, b'\r', b'\n', 0x00, b'-', b'-', 0xC3];
        let mut part =
            b"Content-Disposition: form-data; name=\"doc\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                .to_vec();
        part.extend_from_slice(&content);
        let uploads = Uploads::from_request(Some(CT), &body(&[&part]));
        assert_eq!(uploads.count(), 1);
        let file = uploads.file(0).unwrap();
        assert_eq!(file.name, "doc");
        assert_eq!(file.filename.as_deref(), Some("a.bin"));
        assert_eq!(file.content_type, "application/octet-stream");
        assert_eq!(file.content, content);
    }

    #[test]
    fn crlf_inside_content_is_kept_and_only_the_delimiter_crlf_is_dropped() {
        let part = b"Content-Disposition: form-data; name=\"t\"; filename=\"t.txt\"\r\n\r\nline1\r\nline2\r\n\r\n--XyYnot-the-boundary x--XyZ";
        let uploads = Uploads::from_request(Some(CT), &body(&[part]));
        assert_eq!(
            uploads.file(0).unwrap().content,
            b"line1\r\nline2\r\n\r\n--XyYnot-the-boundary x--XyZ".to_vec()
        );
    }

    #[test]
    fn fields_without_filename_are_not_files() {
        let uploads = Uploads::from_request(
            Some(CT),
            &body(&[
                b"Content-Disposition: form-data; name=\"title\"\r\n\r\nhello",
                b"Content-Disposition: form-data; name=\"a\"; filename=\"one.txt\"\r\nContent-Type: text/plain\r\n\r\n1",
                b"Content-Disposition: form-data; name=\"b\"; filename=\"two.txt\"\r\n\r\n2",
            ]),
        );
        assert_eq!(uploads.count(), 2);
        assert_eq!(uploads.file(0).unwrap().name, "a");
        assert_eq!(uploads.file(1).unwrap().name, "b");
        assert_eq!(uploads.file(1).unwrap().content_type, "");
        assert!(uploads.file(2).is_none());
        assert!(uploads.file(-1).is_none());
    }

    #[test]
    fn empty_filename_still_marks_a_file() {
        let uploads = Uploads::from_request(
            Some(CT),
            &body(&[b"Content-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n"]),
        );
        assert_eq!(uploads.count(), 1);
        assert_eq!(uploads.file(0).unwrap().filename.as_deref(), Some(""));
        assert!(uploads.file(0).unwrap().content.is_empty());
    }

    #[test]
    fn filename_star_wins_and_is_decoded() {
        let uploads = Uploads::from_request(
            Some(CT),
            &body(&[
                b"Content-Disposition: form-data; name=\"f\"; filename=\"fallback.txt\"; filename*=UTF-8''r%C3%A9sum%C3%A9%20v2.pdf\r\n\r\nx",
                b"Content-Disposition: form-data; name=\"g\"; filename*=iso-8859-1'en'caf%E9.txt\r\n\r\ny",
                b"Content-Disposition: form-data; name=\"h\"; filename=\"plain.txt\"; filename*=UTF-8''%ZZ\r\n\r\nz",
            ]),
        );
        assert_eq!(
            uploads.file(0).unwrap().filename.as_deref(),
            Some("résumé v2.pdf")
        );
        assert_eq!(
            uploads.file(1).unwrap().filename.as_deref(),
            Some("café.txt")
        );
        assert_eq!(
            uploads.file(2).unwrap().filename.as_deref(),
            Some("plain.txt")
        );
    }

    #[test]
    fn directory_parts_are_removed_from_the_filename() {
        let uploads = Uploads::from_request(
            Some(CT),
            &body(&[
                b"Content-Disposition: form-data; name=\"a\"; filename=\"C:\\Users\\me\\report.pdf\"\r\n\r\n1",
                b"Content-Disposition: form-data; name=\"b\"; filename=\"../../etc/passwd\"\r\n\r\n2",
                b"Content-Disposition: form-data; name=\"c\"; filename=\"say \\\"hi\\\".txt\"\r\n\r\n3",
                b"Content-Disposition: form-data; name=\"d\"; filename*=UTF-8''dir%2Fsub%5Cx.txt\r\n\r\n4",
            ]),
        );
        let names: Vec<_> = (0..4)
            .map(|i| uploads.file(i).unwrap().filename.clone().unwrap())
            .collect();
        assert_eq!(names, ["report.pdf", "passwd", "say \"hi\".txt", "x.txt"]);
    }

    #[test]
    fn preamble_quoted_boundary_and_padding_are_accepted() {
        let raw = b"preamble text\r\n--a b\t \r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\ndata\r\n--a b--";
        let uploads = Uploads::from_request(
            Some("Multipart/Form-Data; boundary=\"a b\"; charset=utf-8"),
            raw,
        );
        assert_eq!(uploads.count(), 1);
        assert_eq!(uploads.file(0).unwrap().content, b"data".to_vec());
    }

    #[test]
    fn non_multipart_requests_have_no_files() {
        assert_eq!(Uploads::from_request(None, b"x").count(), 0);
        assert_eq!(
            Uploads::from_request(Some("application/json"), b"{}").count(),
            0
        );
        assert_eq!(Uploads::from_request(Some(CT), &body(&[])).count(), 0);
    }

    #[test]
    fn malformed_bodies_count_minus_one() {
        // No boundary parameter.
        assert_eq!(
            Uploads::from_request(Some("multipart/form-data"), b"--x\r\n\r\n--x--").count(),
            -1
        );
        // Boundary longer than 70 characters.
        let long = format!("multipart/form-data; boundary={}", "b".repeat(71));
        assert_eq!(Uploads::from_request(Some(&long), b"").count(), -1);
        // No closing delimiter.
        assert_eq!(
            Uploads::from_request(
                Some(CT),
                b"--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\ndata"
            )
            .count(),
            -1
        );
        // No delimiter at all.
        assert_eq!(Uploads::from_request(Some(CT), b"just text").count(), -1);
        // A header line without a colon.
        assert_eq!(
            Uploads::from_request(Some(CT), &body(&[b"not a header\r\n\r\ndata"])).count(),
            -1
        );
        // Headers never end.
        assert_eq!(
            Uploads::from_request(
                Some(CT),
                &body(&[b"Content-Disposition: form-data; name=\"f\""])
            )
            .count(),
            -1
        );
        // Garbage after a delimiter.
        assert_eq!(
            Uploads::from_request(Some(CT), b"--XyZjunk\r\n\r\nx\r\n--XyZ--").count(),
            -1
        );
    }

    #[test]
    fn more_than_max_parts_is_malformed() {
        let part: &[u8] = b"Content-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n1";
        let at_cap = body(&vec![part; MAX_PARTS]);
        assert_eq!(
            Uploads::from_request(Some(CT), &at_cap).count(),
            MAX_PARTS as i64
        );
        let over = body(&vec![part; MAX_PARTS + 1]);
        assert_eq!(Uploads::from_request(Some(CT), &over).count(), -1);
    }

    #[test]
    fn form_fields_are_found_by_name() {
        let parts = parse(
            &body(&[
                b"Content-Disposition: form-data; name=\"title\"\r\n\r\nhello",
                b"Content-Disposition: form-data; name=\"_csrf\"\r\n\r\ntok-1",
            ]),
            "XyZ",
        )
        .unwrap();
        let csrf = parts.iter().find(|p| p.name == "_csrf").unwrap();
        assert_eq!(csrf.content, b"tok-1".to_vec());
        assert!(!csrf.is_file());
    }
}
