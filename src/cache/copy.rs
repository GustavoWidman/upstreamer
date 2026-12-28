//! An origin's body on its way to the client, with a copy for the store.

use super::policy::Freshness;
use super::record;
use super::store::FillGuard;
use crate::msg::Fields;
use crate::net::buf::Lender;
use crate::proxy::UpstreamBody;
use crate::runtime::Core;
use bytes::Bytes;
use std::io;

/// The body of a response that is being stored. What the client is sent does not depend on the
/// copy: one that ends early, for want of room or because the body is too large, is dropped, and
/// the body goes on. Dropping this, when the client leaves or the origin fails, stores nothing.
pub(crate) struct Filling {
    pub body: UpstreamBody,
    copy: Option<Copy>,
}

pub(super) struct Copy {
    pub guard: FillGuard<Freshness>,
    /// Bytes it may still take.
    pub left: usize,
    /// The fields of the request the response answers, which say what it replaces. `None`: there is
    /// one for a key, whoever asks.
    pub request: Option<Fields>,
}

impl Copy {
    /// Stores the response.
    pub fn publish(self) {
        let Copy { guard, request, .. } = self;
        guard.publish(move |head, _| match &request {
            Some(request) => record::answers(head, request),
            None => true,
        });
    }
}

impl Filling {
    pub(super) fn new(body: UpstreamBody, copy: Copy) -> Filling {
        let copy = Some(copy);
        Filling { body, copy }
    }

    /// Whether a copy is still being made.
    pub(super) fn stores(&self) -> bool {
        self.copy.is_some()
    }

    /// The next piece, and whether it is the last thing the origin sends. The copy is complete
    /// by the time the last piece is returned, as a writer that knows the length does not ask for
    /// more: it is stored then, or on its way to the disk, and whoever asks before it is there
    /// waits for it.
    pub async fn next_chunk(&mut self) -> (io::Result<Option<Bytes>>, bool) {
        let next = self.body.next_chunk().await;
        self.pass(&next);
        let ended = !matches!(next, Ok(Some(_))) || self.body.track.ended();
        if ended {
            self.end(next.is_ok());
        }
        (next, ended)
    }

    /// [`Filling::next_chunk`] through [`UpstreamBody::next_kept`], which has more pieces to
    /// give until it says that there are none.
    pub async fn next_kept(
        &mut self,
        core: &Core,
        own: &mut Option<Box<Lender>>,
    ) -> (io::Result<Option<Bytes>>, bool) {
        let next = self.body.next_kept(core, own).await;
        self.pass(&next);
        let ended = !matches!(next, Ok(Some(_)));
        if ended {
            self.end(next.is_ok());
        }
        (next, ended)
    }

    fn pass(&mut self, next: &io::Result<Option<Bytes>>) {
        let (Ok(Some(piece)), Some(copy)) = (next, &mut self.copy) else {
            return;
        };
        match copy.left.checked_sub(piece.len()) {
            Some(left) => {
                copy.left = left;
                if !copy.guard.push(piece) {
                    self.copy = None;
                }
            }
            None => {
                if let Some(copy) = self.copy.take() {
                    copy.guard.refuse();
                }
            }
        }
    }

    fn end(&mut self, whole: bool) {
        if let Some(copy) = self.copy.take().filter(|_| whole) {
            copy.publish();
        }
    }
}
