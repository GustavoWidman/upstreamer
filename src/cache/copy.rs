use super::policy::Freshness;
use super::record;
use super::store::FillGuard;
use crate::msg::Fields;
use crate::net::buf::Lender;
use crate::proxy::UpstreamBody;
use crate::runtime::Core;
use bytes::Bytes;
use std::io;

pub(crate) struct Filling {
    pub body: UpstreamBody,
    copy: Option<Copy>,
}

pub(super) struct Copy {
    pub guard: FillGuard<Freshness>,
    pub left: usize,
    pub request: Option<Fields>,
}

impl Copy {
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

    pub(super) fn stores(&self) -> bool {
        self.copy.is_some()
    }

    pub async fn next_chunk(&mut self) -> (io::Result<Option<Bytes>>, bool) {
        let next = self.body.next_chunk().await;
        self.pass(&next);
        let ended = !matches!(next, Ok(Some(_))) || self.body.track.ended();
        if ended {
            self.end(next.is_ok());
        }
        (next, ended)
    }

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
