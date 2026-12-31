//! WebSocket (RFC 6455) at `/echo`: every message comes back as it is, in a frame of its own.
//! A message counts as a request, its bytes as a body in and a body out.

use base64::Engine;
use tokio::io::AsyncWriteExt;

use crate::{Conn, count};

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;
const LAST: u8 = 0x80;
const MASKED: u8 = 0x80;
const MAX_MESSAGE: u64 = 16 << 20;

/// The answer to a client's `Sec-WebSocket-Key`.
pub fn accept(key: &[u8]) -> String {
    let mut digest = sha1_smol::Sha1::new();
    digest.update(key);
    digest.update(GUID);
    base64::engine::general_purpose::STANDARD.encode(digest.digest().bytes())
}

struct Frame {
    opcode: u8,
    mask: [u8; 4],
    /// Where the payload begins, and where it ends.
    start: usize,
    end: usize,
}

/// The frame that `bytes` begin with, or None until all of it is there. A client masks every one.
fn first_frame(bytes: &[u8]) -> std::io::Result<Option<Frame>> {
    let refuse = |why| Err(std::io::Error::new(std::io::ErrorKind::InvalidData, why));
    let &[kind, len, ref rest @ ..] = bytes else { return Ok(None) };
    if kind & 0xf0 != LAST {
        return refuse("a part of a message, or an extension's bits");
    }
    if len & MASKED == 0 {
        return refuse("a client's frame without a mask");
    }
    let (extra, len) = match (len & !MASKED, rest) {
        (126, &[a, b, ..]) => (2, u16::from_be_bytes([a, b]).into()),
        (127, &[a, b, c, d, e, f, g, h, ..]) => (8, u64::from_be_bytes([a, b, c, d, e, f, g, h])),
        (126 | 127, _) => return Ok(None),
        (len, _) => (0, len.into()),
    };
    if len > MAX_MESSAGE {
        return refuse("a message too long");
    }
    let start = 2 + extra + 4;
    let end = start + len as usize;
    if bytes.len() < end {
        return Ok(None);
    }
    let mask = bytes[start - 4..start].try_into().unwrap();
    Ok(Some(Frame { opcode: kind & 0x0f, mask, start, end }))
}

/// Appends a server's frame with the client's masked `payload` as it was before.
fn answer(out: &mut Vec<u8>, opcode: u8, payload: &[u8], mask: [u8; 4]) {
    out.push(LAST | opcode);
    match payload.len() {
        n @ 0..126 => out.push(n as u8),
        n @ 126..=0xffff => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
}

/// Serves a connection that has been upgraded, until its client leaves.
pub async fn echo(mut conn: Conn, listener: usize) -> std::io::Result<()> {
    let mut out = Vec::new();
    loop {
        let mut closed = false;
        while !closed && let Some(frame) = first_frame(conn.pending())? {
            let payload = &conn.pending()[frame.start..frame.end];
            match frame.opcode {
                PONG => {}
                PING => answer(&mut out, PONG, payload, frame.mask),
                opcode => {
                    answer(&mut out, opcode, payload, frame.mask);
                    closed = opcode == CLOSE;
                    if !closed {
                        count(listener, payload.len(), payload.len(), conn.over());
                    }
                }
            }
            conn.start += frame.end;
        }
        if !out.is_empty() {
            conn.stream.write_all(&out).await?;
            conn.stream.flush().await?;
            out.clear();
        }
        if closed {
            return conn.stream.shutdown().await;
        }
        if !conn.fill().await? {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: [u8; 11] = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];

    #[test]
    fn the_rfcs_examples() {
        assert_eq!(accept(b"dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        for cut in 0..HELLO.len() {
            assert!(first_frame(&HELLO[..cut]).unwrap().is_none(), "{cut}");
        }
        let frame = first_frame(&HELLO).unwrap().unwrap();
        let mut out = Vec::new();
        answer(&mut out, frame.opcode, &HELLO[frame.start..frame.end], frame.mask);
        assert_eq!(out, b"\x81\x05Hello");
        assert!(first_frame(b"\x81\x05Hello").is_err());
    }

    #[test]
    fn a_long_message_keeps_its_length() {
        for (len, head) in [(125, 2), (126, 4), (65_535, 4), (65_536, 10)] {
            let mut out = Vec::new();
            answer(&mut out, 2, &vec![b'x'; len], [0; 4]);
            assert_eq!(out.len(), head + len);
            // With a mask it is what a client sends.
            out[1] |= MASKED;
            out.splice(head..head, [0; 4]);
            let frame = first_frame(&out).unwrap().unwrap();
            assert_eq!((frame.start, frame.end), (head + 4, out.len()));
        }
    }
}
