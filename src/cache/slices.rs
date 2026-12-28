//! Files that are stored in slices, for steps with `proxy.cache.slice`.
//!
//! The origin is asked for one range of a file at a time, and each is stored as an object of its
//! own. Under the key of the request is a [`File`]: which version of the file the slices are of,
//! its length, and the head and the freshness of the whole. All that holds for a stored response
//! holds for that object, so a file is found, varied, revalidated, invalidated and purged as a
//! response is. A slice is found only through the name that the file gives it: those of a file that
//! was replaced or removed are never looked up again, and are the next to make way.
//!
//! What makes two ranges parts of one file is a strong ETag that both have (RFC 9110 §15.3.7.3).

use super::answer::{Asker, FOLLOW, Object, abandon, any, part};
use super::copy::{Copy, Filling};
use super::policy::Freshness;
use super::store::{Ended, FillGuard, Role, Stored};
use super::{CoreCache, record};
use crate::body::Body;
use crate::files::negotiate;
use crate::msg::{Known, ResponseHead, Status};
use crate::net::buf::Lender;
use crate::proxy::UpstreamBody;
use crate::runtime::Core;
use bytes::{Buf, Bytes};
use std::io;
use std::ops::Range;
use std::rc::Rc;
use tokio::time::Instant;

/// One version of a file, as it is stored in place of a body. The status in its record is 206, which
/// no other stored response has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct File {
    /// Names its slices.
    id: [u8; 16],
    pub len: u64,
    /// The length of each slice but the last.
    slice: u64,
}

impl File {
    pub const STATUS: Status = Status::PARTIAL_CONTENT;
    pub const LEN: usize = 32;

    pub fn new(len: u64, slice: u64) -> File {
        let mut id = [0; 16];
        aws_lc_rs::rand::fill(&mut id).expect("the system gives random bytes");
        File { id, len, slice }
    }

    pub fn write(&self) -> [u8; File::LEN] {
        let mut out = [0; File::LEN];
        out[..16].copy_from_slice(&self.id);
        out[16..24].copy_from_slice(&self.len.to_le_bytes());
        out[24..].copy_from_slice(&self.slice.to_le_bytes());
        out
    }

    fn read(bytes: &[u8]) -> Option<File> {
        let (id, rest) = bytes.split_first_chunk()?;
        let (len, rest) = rest.split_first_chunk()?;
        let slice = u64::from_le_bytes(rest.try_into().ok()?);
        (slice > 0).then_some(File {
            id: *id,
            len: u64::from_le_bytes(*len),
            slice,
        })
    }

    /// The file that `object` stands for, unless it is a response.
    pub fn of(object: &Object) -> Option<File> {
        if record::status(object.head()) != Some(File::STATUS) {
            return None;
        }
        // Read by the lookup, as every small body is.
        match object.body() {
            Stored::Bytes(bytes) => File::read(&bytes),
            Stored::File(..) => None,
        }
    }

    /// The slice that has the byte at `at`: its key, and which bytes it is.
    fn slice(&self, at: u64) -> ([u8; 24], Range<u64>) {
        let index = at / self.slice;
        let mut key = [0; 24];
        key[..16].copy_from_slice(&self.id);
        key[16..].copy_from_slice(&index.to_le_bytes());
        let start = index * self.slice;
        (key, start..start.saturating_add(self.slice).min(self.len))
    }
}

/// What the origin sent of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Part {
    pub range: Range<u64>,
    /// The length of the file.
    pub len: u64,
}

impl Part {
    /// `None` for a response that is none, or that does not tell which part of which file it is. One
    /// with all of the file needs no ETag for that.
    pub fn of(head: &ResponseHead, body: &Body) -> Option<Part> {
        let fields = &head.fields;
        let mut ranges = fields.live().filter(|(name, ..)| *name == b"content-range");
        let (Some((_, range, _)), None) = (ranges.next(), ranges.next()) else {
            return None;
        };
        let part = Part::read(range)?;
        let etag = fields.get(Known::ETag).and_then(negotiate::entity_tag);
        let strong = etag.is_some_and(|(weak, _)| !weak);
        let complete = body.len() == Some(part.range.end - part.range.start);
        let sound = head.status == Status::PARTIAL_CONTENT && complete;
        (sound && (strong || part.is_whole())).then_some(part)
    }

    /// Reads a Content-Range: `bytes 0-1048575/9437184`.
    fn read(value: &[u8]) -> Option<Part> {
        let value = std::str::from_utf8(value).ok()?;
        let (unit, value) = value.split_once(' ')?;
        let (range, len) = value.split_once('/')?;
        let (first, last) = range.split_once('-')?;
        let number = |text: &str| {
            let digits = text.bytes().all(|b| b.is_ascii_digit());
            text.parse::<u64>().ok().filter(|_| digits)
        };
        let (first, last, len) = (number(first)?, number(last)?, number(len)?);
        let sound = unit.eq_ignore_ascii_case("bytes") && first <= last && last < len;
        sound.then(|| Part {
            range: first..last + 1,
            len,
        })
    }

    pub fn is_whole(&self) -> bool {
        self.range == (0..self.len)
    }

    /// Whether it is all there is of the file in `slice`.
    pub fn fills(&self, slice: &Range<u64>) -> bool {
        self.range == (slice.start..slice.end.min(self.len))
    }
}

/// The bytes of a file that one response is of, slice after slice: from the store, or from the
/// origin where a slice is missing. Each is asked for when the client has what comes before it, by
/// one of the requests that need it.
pub(crate) struct Slices {
    /// What is still to be sent.
    left: Range<u64>,
    current: Option<Current>,
    /// `None` for a body that is all there is.
    more: Option<More>,
}

/// The body that `left` starts in.
struct Current {
    body: Body,
    /// Bytes that come before `left`.
    before: u64,
    /// Where it ends in the file.
    end: u64,
}

/// Where the rest of a file comes from.
pub(super) struct More {
    /// `None` for a file that may not be stored: what the client needs of it is asked for at once.
    pub kept: Option<Kept>,
    /// The length of the file.
    pub len: u64,
    pub etag: Box<[u8]>,
    pub origin: Asker,
}

/// A file whose slices are stored.
pub(super) struct Kept {
    pub file: File,
    /// Of the object that has the file, or of the fill that will store it.
    pub version: u64,
    pub freshness: Freshness,
    pub cache: Rc<CoreCache>,
}

impl Kept {
    /// `body`, the slice that has the byte at `at`, with a copy for the store.
    pub fn keep(&self, at: u64, body: UpstreamBody) -> Body {
        let (key, range) = self.file.slice(at);
        let store = &self.cache.shared.store;
        match store.fill(store.hash(&key), &key, 0, None, any, any) {
            Role::Lead(guard) => kept(guard, body, self.freshness, range.end - range.start),
            _ => Body::Upstream(body),
        }
    }
}

impl Slices {
    pub(super) fn new(left: Range<u64>, more: More) -> Slices {
        Slices {
            left,
            current: None,
            more: Some(more),
        }
    }

    /// `range` of a body that has all of `whole`.
    pub fn within(body: Body, whole: Range<u64>, range: Range<u64>) -> Slices {
        Slices {
            current: Some(Current {
                body,
                before: range.start - whole.start,
                end: whole.end,
            }),
            left: range,
            more: None,
        }
    }

    /// Goes on with `more` where the body it has ends.
    pub(super) fn and(self, more: More) -> Slices {
        Slices {
            more: Some(more),
            ..self
        }
    }

    pub fn len(&self) -> u64 {
        self.left.end - self.left.start
    }

    /// The part of the file that is read now, for whoever ends the response before its body.
    pub fn into_current(self) -> Body {
        self.current.map_or(Body::Empty, |current| current.body)
    }

    /// [`Body::next_chunk`], or with `own` [`Body::next_kept_chunk`].
    pub async fn next(
        &mut self,
        core: &Core,
        mut own: Option<&mut Option<Box<Lender>>>,
    ) -> io::Result<Option<Bytes>> {
        while !self.left.is_empty() {
            let Some(current) = &mut self.current else {
                // Boxed by itself, so that a piece does not take the memory of a request.
                Box::pin(self.open()).await?;
                continue;
            };
            let Some(mut piece) = read(&mut current.body, core, &mut own).await? else {
                let whole = self.left.start == current.end;
                self.current = None;
                if whole {
                    continue;
                }
                return Err(io::ErrorKind::UnexpectedEof.into());
            };
            let before = current.before.min(piece.len() as u64);
            current.before -= before;
            piece.advance(before as usize);
            let left = self.left.end - self.left.start;
            piece.truncate(left.min(piece.len() as u64) as usize);
            if piece.is_empty() {
                continue;
            }
            self.left.start += piece.len() as u64;
            if self.left.is_empty()
                && let Some(mut current) = self.current.take()
            {
                match self.left.start == current.end {
                    // Has it end, which needs no more bytes.
                    true => drop(read(&mut current.body, core, &mut own).await),
                    false => abandon(core, current.body, own.and_then(Option::take)),
                }
            }
            return Ok(Some(piece));
        }
        Ok(None)
    }

    /// Has the next bytes ready to be read, from the store: false if they are not there.
    pub fn open_stored(&mut self) -> bool {
        if self.current.is_some() || self.left.is_empty() {
            return true;
        }
        let Some(kept) = self.more.as_ref().and_then(|more| more.kept.as_ref()) else {
            return false;
        };
        let (key, range) = kept.file.slice(self.left.start);
        let end = range.end.min(self.left.end);
        let local = &kept.cache.local;
        let name = kept.cache.shared.store.hash(&key);
        while let Some(slice) = local.lookup(name, &key, any) {
            if slice.body_len() as u64 != range.end - range.start {
                // Of no slice of this file, whatever it is.
                kept.cache.shared.store.remove(&slice);
            } else if local.read(&slice) {
                let body = part(&slice, self.left.start - range.start..end - range.start);
                self.current = Some(Current {
                    body,
                    before: 0,
                    end,
                });
                return true;
            }
        }
        false
    }

    /// The same, from the origin where the store does not have them. It fails when the origin does
    /// and when the file is not the same any more, which is then forgotten.
    pub async fn open(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + FOLLOW;
        let guard = loop {
            if self.open_stored() {
                return Ok(());
            }
            let Some(more) = &self.more else {
                return Err(io::ErrorKind::UnexpectedEof.into());
            };
            let Some(Kept { file, cache, .. }) = &more.kept else {
                break None;
            };
            let (key, _) = file.slice(self.left.start);
            let store = &cache.shared.store;
            match store.fill(store.hash(&key), &key, 0, None, any, any) {
                Role::Lead(guard) => break Some(guard),
                Role::Follow(fill) => match fill.wait(deadline, any).await {
                    Ended::Again | Ended::Declined => {}
                    Ended::Failed | Ended::Alone => break None,
                },
                Role::Alone => break None,
                Role::Again => {}
            }
        };
        let Some(more) = &self.more else {
            return Err(io::ErrorKind::UnexpectedEof.into());
        };
        let slice = |kept: &Kept| kept.file.slice(self.left.start).1;
        let range = match (&more.kept, &guard) {
            (Some(kept), Some(_)) => slice(kept),
            // One that is not stored is asked for no more than the client needs.
            (Some(kept), None) => self.left.start..slice(kept).end.min(self.left.end),
            (None, _) => self.left.clone(),
        };
        let origin = &more.origin;
        let (mut resp, arrival) = match origin.ask(&range).await {
            Ok(answer) => answer,
            Err(why) => {
                if let Some(guard) = guard {
                    guard.fail();
                }
                return Err(why);
            }
        };
        let part = Part::of(&resp.head, &resp.body);
        let same = part.is_some_and(|part| part.range == range && part.len == more.len)
            && resp.head.fields.get(Known::ETag) == Some(&*more.etag);
        let body = match std::mem::replace(&mut resp.body, Body::Empty) {
            Body::Upstream(body) if same => body,
            body => {
                abandon(&origin.core, body, None);
                // Any other status is about the request.
                if matches!(resp.head.status.code(), 200 | 206 | 404 | 410 | 416) {
                    origin.changed(more.kept.as_ref());
                }
                return Err(io::Error::other("the origin has another file"));
            }
        };
        self.current = Some(Current {
            body: match (guard, &more.kept) {
                (Some(guard), Some(Kept { freshness, .. })) => {
                    match origin.storable(&mut resp.head, arrival) {
                        true => kept(guard, body, *freshness, range.end - range.start),
                        false => {
                            guard.refuse();
                            Body::Upstream(body)
                        }
                    }
                }
                _ => Body::Upstream(body),
            },
            before: self.left.start - range.start,
            end: range.end,
        });
        Ok(())
    }
}

async fn read(
    body: &mut Body,
    core: &Core,
    own: &mut Option<&mut Option<Box<Lender>>>,
) -> io::Result<Option<Bytes>> {
    match own {
        Some(own) => body.next_kept_chunk(core, own).await,
        None => body.next_chunk(core).await,
    }
}

/// The body of a slice on its way to the client, with a copy for the store.
fn kept(
    mut guard: FillGuard<Freshness>,
    body: UpstreamBody,
    freshness: Freshness,
    len: u64,
) -> Body {
    let len = len as usize;
    if !guard.head(&[], freshness, Some(len)) {
        return Body::Upstream(body);
    }
    let copy = Copy {
        guard,
        left: len,
        request: None,
    };
    Body::Filling(Box::new(Filling::new(body, copy)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_content_range_is_read_or_refused() {
        let part = |range, len| Some(Part { range, len });
        for (value, expected) in [
            ("bytes 0-9/10", part(0..10, 10)),
            ("BYTES 5-5/10", part(5..6, 10)),
            ("bytes 0-10/10", None),
            ("bytes 6-5/10", None),
            ("bytes 0-9/*", None),
            ("bytes */10", None),
            ("bytes=0-9/10", None),
            ("bytes +0-9/10", None),
            ("bytes 0-9/10, 11-12/20", None),
            ("bytes 0-18446744073709551615/18446744073709551616", None),
            ("lines 0-9/10", None),
            ("", None),
        ] {
            assert_eq!(Part::read(value.as_bytes()), expected, "{value}");
        }
        assert!(part(0..10, 10).unwrap().is_whole());
        assert!(!part(0..10, 11).unwrap().is_whole());
        assert!(part(8..10, 10).unwrap().fills(&(8..16)));
        assert!(!part(8..10, 20).unwrap().fills(&(8..16)));
    }

    #[test]
    fn a_file_is_all_of_its_slices() {
        let file = File::new(25, 10);
        assert_eq!(File::read(&file.write()), Some(file));
        assert_ne!(File::new(25, 10), file);
        let slices = [0, 9, 10, 20, 24].map(|at| file.slice(at).1);
        assert_eq!(slices, [0..10, 0..10, 10..20, 20..25, 20..25]);
        let [first, next] = [0, 10].map(|at| file.slice(at).0);
        assert!(first != next && first[..16] == next[..16]);
        assert_eq!(File::read(&[0; File::LEN]), None, "no slice has no bytes");
        assert_eq!(File::read(&file.write()[1..]), None);
    }
}
