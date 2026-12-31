use super::engine::SHARE_MIN;
use crate::net::buf::LARGE;
use bytes::Bytes;
use std::collections::VecDeque;

#[derive(Default)]
pub(super) struct Inbox {
    pieces: VecDeque<Bytes>,
    small: Vec<u8>,
}

impl Inbox {
    pub fn push(&mut self, piece: Bytes) {
        if !self.small.is_empty() {
            self.pieces
                .push_back(std::mem::take(&mut self.small).into());
        }
        self.pieces.push_back(piece);
    }

    pub fn copy(&mut self, piece: &[u8]) {
        if self.small.is_empty() && piece.len() >= SHARE_MIN {
            self.small.reserve(LARGE);
        }
        self.small.extend_from_slice(piece);
    }

    pub fn pop(&mut self) -> Option<Bytes> {
        self.pieces
            .pop_front()
            .or_else(|| (!self.small.is_empty()).then(|| std::mem::take(&mut self.small).into()))
    }

    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty() && self.small.is_empty()
    }

    pub fn len(&self) -> usize {
        self.small.len() + self.pieces.iter().map(Bytes::len).sum::<usize>()
    }

    pub fn clear(&mut self) -> usize {
        let held = self.len();
        self.pieces.clear();
        self.small = Vec::new();
        held
    }
}
