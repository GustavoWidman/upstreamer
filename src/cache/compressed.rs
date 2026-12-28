//! Compressed copies of stored responses, for `encode` steps before a cached one.
//!
//! What is stored is the response as the origin sent it. The first hit that is compressed leaves
//! the result in the store as an object of its own, and later hits send that. Its key names the
//! bytes that it was made from ([`Object::body_name`]) and the coding, nothing else: a copy of a
//! body that was replaced, removed or evicted is never looked up again, so it needs no
//! invalidation and is the next to make way, while a body whose head a 304 made fresh keeps its
//! copy.
//!
//! A body that is sent in one piece is compressed for the client that asks, as without a cache,
//! and kept. A longer one is compressed beside the requests of the core, a piece at a time, by a
//! task that no client waits for. A core has one such task at a time; until there is a copy each
//! response is compressed on its way out.
//!
//! [`Object::body_name`]: super::store::Object::body_name

use super::CoreCache;
use super::answer::{Background, Object, any, pieces, whole};
use super::policy::Freshness;
use super::store::{FillGuard, Role};
use crate::body::Body;
use crate::encode::{self, Encoding};
use crate::runtime::Core;
use bytes::Bytes;
use std::rc::Rc;

/// The length of a key: where the body is, and the coding. No other key has it.
const KEY: usize = 17;

/// Whether a key is that of a copy, which names a place in the memory or the files of a store.
pub(super) fn is_key(key: &[u8]) -> bool {
    key.len() == KEY
}

/// The stored response that a body is all of.
pub(crate) struct Original {
    pub(super) object: Rc<Object>,
    pub(super) cache: Rc<CoreCache>,
    pub(super) core: Rc<Core>,
}

impl Original {
    /// Its `body` in `coding`, if there is a copy or one is made here. `None`: the caller has the
    /// body compressed as it is sent.
    pub fn compressed(&self, coding: Encoding, body: &Body) -> Option<Body> {
        let store = &self.cache.shared.store;
        let mut key = [0; KEY];
        key[..16].copy_from_slice(&self.object.body_name());
        key[16] = coding as u8;
        let name = store.hash(&key);
        let local = &self.cache.local;
        while let Some(copy) = local.lookup(name, &key, any) {
            if local.read(&copy) {
                return Some(whole(&copy));
            }
        }
        // Such a copy was too large to be stored, a moment ago.
        if store.marked(name, &key) {
            return None;
        }
        let Role::Lead(guard) = store.fill(name, &key, 0, None, any, any) else {
            return None;
        };
        match body {
            Body::Bytes(body) => {
                let copy = encode::whole(coding, body)?;
                self.keep(guard, &copy);
                Some(pieces(copy))
            }
            _ => {
                self.compress_beside(coding, guard);
                None
            }
        }
    }

    fn keep(&self, mut guard: FillGuard<Freshness>, copy: &Bytes) {
        if guard.head(&[], *self.object.meta(), Some(copy.len())) && guard.push(copy) {
            guard.publish(any);
        }
    }

    /// Makes a copy of a long body in a task of this core.
    fn compress_beside(&self, coding: Encoding, mut guard: FillGuard<Freshness>) {
        let Some(place) = Background::copy() else {
            return;
        };
        let Some(mut body) = encode::stream(coding, whole(&self.object)) else {
            return;
        };
        if !guard.head(&[], *self.object.meta(), None) {
            return;
        }
        let core = self.core.clone();
        place.run(async move {
            loop {
                match body.next_chunk(&core).await {
                    // For want of room just now, or marked as too large by the store.
                    Ok(Some(piece)) if !guard.push(&piece) => return,
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => return,
                }
                tokio::task::yield_now().await;
            }
            guard.publish(any);
        });
    }
}
