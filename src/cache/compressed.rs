use super::CoreCache;
use super::answer::{Background, Object, any, pieces, whole};
use super::policy::Freshness;
use super::store::{FillGuard, Role};
use crate::body::Body;
use crate::encode::{self, Encoding};
use crate::runtime::Core;
use bytes::Bytes;
use std::rc::Rc;

const KEY: usize = 17;

pub(super) fn is_key(key: &[u8]) -> bool {
    key.len() == KEY
}

pub(crate) struct Original {
    pub(super) object: Rc<Object>,
    pub(super) cache: Rc<CoreCache>,
    pub(super) core: Rc<Core>,
}

impl Original {
    pub fn compressed(&self, coding: Encoding, gzip_level: u8, body: &Body) -> Option<Body> {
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
        if store.marked(name, &key) {
            return None;
        }
        let Role::Lead(guard) = store.fill(name, &key, 0, None, any, any) else {
            return None;
        };
        match body {
            Body::Bytes(body) => {
                let copy = encode::whole(coding, gzip_level, body)?;
                self.keep(guard, &copy);
                Some(pieces(copy))
            }
            _ => {
                self.compress_beside(coding, gzip_level, guard);
                None
            }
        }
    }

    fn keep(&self, mut guard: FillGuard<Freshness>, copy: &Bytes) {
        if guard.head(&[], *self.object.meta(), Some(copy.len())) && guard.push(copy) {
            guard.publish(any);
        }
    }

    fn compress_beside(&self, coding: Encoding, gzip_level: u8, mut guard: FillGuard<Freshness>) {
        let Some(place) = Background::copy() else {
            return;
        };
        let Some(mut body) = encode::stream(coding, gzip_level, whole(&self.object)) else {
            return;
        };
        if !guard.head(&[], *self.object.meta(), None) {
            return;
        }
        let core = self.core.clone();
        place.run(async move {
            loop {
                match body.next_chunk(&core).await {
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
