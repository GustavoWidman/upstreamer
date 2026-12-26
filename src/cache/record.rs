//! The stored form of a response's head: what a lookup compares, then what an answer starts from.
//!
//! ```text
//! status: u16 | vary: u32 | fields: u32 | vary bytes | (name: u32, value: u32) x fields | lines
//! ```
//!
//! Numbers are lengths or counts, little-endian. The vary bytes are [`Vary::write`]'s. The
//! lines are those of [`Fields`], `name: value\r\n` each, so decoding is one copy and a table.

use super::policy::{Vary, is_stored};
use crate::msg::{Fields, Known, ResponseHead, Status};

const HEADER: usize = 10;
/// Read by `storable` when a 304 comes, and not for clients: the origin says with it how long
/// this cache may keep the response.
const EXPIRES: &[u8] = b"x-accel-expires";

/// Appends the record of `head`, the response to a request with the fields `request`. Left out
/// are the fields that are not stored, and Age and Content-Length, which each answer gets anew.
pub(crate) fn encode(head: &ResponseHead, vary: &Vary, request: &Fields, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&head.status.code().to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    vary.write(request, out);
    let vary_len = (out.len() - start - HEADER) as u32;
    let fields = &head.fields;
    let stored = || {
        fields.lines().filter_map(|(line, tag)| {
            let line = &fields.buf[line];
            let name = line.iter().position(|&b| b == b':')?;
            let left_out = matches!(tag, Known::ContentLength | Known::Trailer)
                || line[..name] == *b"age"
                || !is_stored(fields, &line[..name], tag);
            (!left_out).then_some((name, line))
        })
    };
    let mut count = 0u32;
    for (name, line) in stored() {
        out.extend_from_slice(&(name as u32).to_le_bytes());
        out.extend_from_slice(&((line.len() - name - 4) as u32).to_le_bytes());
        count += 1;
    }
    for (_, line) in stored() {
        out.extend_from_slice(line);
    }
    out[start + 2..start + 6].copy_from_slice(&vary_len.to_le_bytes());
    out[start + 6..start + HEADER].copy_from_slice(&count.to_le_bytes());
}

/// Whether the response answers a request with these fields, as far as its Vary tells.
pub(crate) fn answers(record: &[u8], request: &Fields) -> bool {
    parts(record).is_some_and(|parts| Vary::matches(parts.vary, request))
}

pub(crate) fn status(record: &[u8]) -> Option<Status> {
    Status::new(u16::from_le_bytes(*record.first_chunk()?))
}

/// Writes the stored head into `head`, an empty one.
pub(crate) fn decode(record: &[u8], head: &mut ResponseHead) {
    let Some((parts, status)) = parts(record).zip(status(record)) else {
        debug_assert!(false, "a record is what `encode` wrote");
        return;
    };
    head.status = status;
    let (table, _) = parts.table.as_chunks::<8>();
    let lengths = table.iter().map(|&[a, b, c, d, e, f, g, h]| {
        let name = u32::from_le_bytes([a, b, c, d]);
        (name, u32::from_le_bytes([e, f, g, h]))
    });
    head.fields.append_lines(parts.lines, lengths);
}

/// Removes what only this cache reads from a response on its way to a client.
pub(crate) fn strip(fields: &mut Fields) {
    let Fields { buf, table, .. } = fields;
    for field in table.iter_mut().filter(|f| f.tag == Known::Other) {
        field.live &= field.name.get(buf) != EXPIRES;
    }
}

struct Parts<'a> {
    vary: &'a [u8],
    table: &'a [u8],
    lines: &'a [u8],
}

fn parts(record: &[u8]) -> Option<Parts<'_>> {
    let number = |at: usize| {
        let bytes = record.get(at..)?.first_chunk()?;
        Some(u32::from_le_bytes(*bytes) as usize)
    };
    let rest = record.get(HEADER..)?;
    let (vary, rest) = rest.split_at_checked(number(2)?)?;
    let (table, lines) = rest.split_at_checked(number(6)?.checked_mul(8)?)?;
    Some(Parts { vary, table, lines })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(lines: &[(&str, &str)]) -> Fields {
        let mut fields = Fields::default();
        for (name, value) in lines {
            fields.push(name.as_bytes(), value.as_bytes());
        }
        fields
    }

    fn text(fields: &Fields) -> Vec<(String, String)> {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        fields.live().map(|(n, v, _)| (text(n), text(v))).collect()
    }

    #[test]
    fn a_head_comes_back_without_the_fields_that_are_not_stored() {
        let mut head = ResponseHead::new(Status::NOT_FOUND);
        head.fields = fields(&[
            ("ETag", "\"a\""),
            ("Content-Length", "5"),
            ("Connection", "x-hop, close"),
            ("X-Hop", "1"),
            ("Transfer-Encoding", "chunked"),
            ("Age", "7"),
            ("X-Accel-Expires", "60"),
            ("X-Empty", ""),
            ("X-Bad", "a\nb"),
            ("Link", "</a>; rel=x: y"),
            ("Link", "</b>"),
            ("X-Gone", "1"),
        ]);
        head.fields
            .remove(&crate::msg::HeaderName::new("x-gone").unwrap());
        let vary = Vary::of(&fields(&[("Vary", "accept, x-a")])).unwrap();
        let request = fields(&[("Accept", "text/html"), ("X-B", "1")]);
        let mut record = Vec::new();
        encode(&head, &vary, &request, &mut record);

        assert!(answers(&record, &request));
        assert!(!answers(&record, &fields(&[("Accept", "a/b")])));
        let mut back = ResponseHead::new(Status::OK);
        decode(&record, &mut back);
        assert_eq!(back.status, Status::NOT_FOUND);
        assert_eq!(back.fields.get(Known::ETag), Some(&b"\"a\""[..]));
        let expected = [
            ("etag", "\"a\""),
            ("x-accel-expires", "60"),
            ("x-empty", ""),
            ("link", "</a>; rel=x: y"),
            ("link", "</b>"),
        ];
        let owned = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
            let pair = |&(n, v): &(&str, &str)| (n.to_owned(), v.to_owned());
            lines.iter().map(pair).collect()
        };
        assert_eq!(text(&back.fields), owned(&expected));
        strip(&mut back.fields);
        assert_eq!(back.fields.live().count(), 4);

        let mut again = Vec::new();
        decode(&record, &mut back);
        back.fields.clear();
        decode(&record, &mut back);
        encode(&back, &vary, &request, &mut again);
        assert_eq!(record, again, "a decoded head is stored as it was");
        for cut in 0..record.len().min(40) {
            answers(&record[..cut], &request);
        }
    }
}
