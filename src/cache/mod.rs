mod answer;
mod compressed;
mod copy;
pub(crate) mod policy;
mod purge;
mod record;
mod slices;
pub(crate) mod store;

pub(crate) use answer::{change, fetch, lookup, may_change};
pub(crate) use compressed::Original;
pub(crate) use copy::Filling;
pub(crate) use purge::Purge;
pub(crate) use slices::Slices;

#[cfg(feature = "internals")]
pub use store::disk::saved::harness as index_harness;
#[cfg(feature = "internals")]
pub use store::handover::harness as handover_harness;

use crate::plan::{Plan, StoreSpec};
use policy::Freshness;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use store::{Ear, Inbound, Local, OnDisk, Store};
pub(crate) use store::{Heir, Token};

pub(crate) struct Cache {
    pub store: Arc<Store<Freshness>>,
    spec: StoreSpec,
}

#[derive(Default)]
pub(crate) struct Left {
    pub token: Option<Token>,
    pub stream: Option<UnixStream>,
    pub ear: Option<Arc<Ear<Freshness>>>,
}

impl Left {
    pub fn listen(&mut self) -> std::io::Result<()> {
        match (&self.ear, self.stream.take()) {
            (Some(ear), Some(stream)) => ear.listen(stream),
            _ => Ok(()),
        }
    }

    pub fn takes(&self) -> Option<u32> {
        self.ear.as_ref().map(|ear| ear.format())
    }
}

const FILES: usize = 512;

impl Cache {
    pub fn carry(
        plan: &Plan,
        previous: Option<&Arc<Cache>>,
        left: &mut Left,
    ) -> Option<Arc<Cache>> {
        let token = left.token.take();
        let first = left.stream.is_some();
        left.ear = match first {
            true => Some(Ear::new()),
            false => left.ear.take().filter(|ear| !ear.has_ended()),
        };
        let spec = plan.cache.as_ref()?;
        if let Some(same) = previous.filter(|previous| previous.goes_on(spec)) {
            same.store.resize(spec.size);
            return Some(same.clone());
        }
        let takes = first && spec.disk.is_none();
        let inbound = left.ear.as_ref().map(|ear| Inbound::new(ear, takes));
        let store = match &spec.disk {
            None => Store::new(spec.size, inbound),
            Some(disk) => {
                let at = OnDisk {
                    dir: disk.path.clone(),
                    size: spec.size,
                    files: crate::descriptors::limit().map_or(FILES, |limit| limit as usize / 2),
                    memory: disk.memory,
                    token,
                };
                Store::on_disk(at, inbound)
            }
        };
        match store {
            Ok(store) => Some(Arc::new(Cache {
                store,
                spec: spec.clone(),
            })),
            Err(e) => {
                crate::log::error!(
                    "no response is cached: cannot make a store of {} bytes: {e}",
                    spec.size
                );
                None
            }
        }
    }

    pub fn is_on_disk(&self) -> bool {
        self.spec.disk.is_some()
    }

    fn goes_on(&self, spec: &StoreSpec) -> bool {
        match (&self.spec.disk, &spec.disk) {
            (Some(old), Some(new)) => old.path == new.path,
            _ => self.spec == *spec,
        }
    }
}

pub(crate) struct CoreCache {
    pub shared: Arc<Cache>,
    pub local: Local<Freshness>,
}

impl CoreCache {
    pub fn new(shared: Arc<Cache>) -> CoreCache {
        CoreCache {
            local: Local::new(shared.store.clone()),
            shared,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(top: &str, proxy: &str) -> Plan {
        let text = format!(
            r#"{{"version":1,{top}"sites":[{{"name":"a","hosts":["*"],"routes":[
                {{"proxy":{{"to":"http://127.0.0.1:1"{proxy}}}}}]}}]}}"#
        );
        let config = crate::config::parse_config(crate::config::Format::Json, text.as_bytes());
        let config = config.expect("schema").value;
        let plan = crate::plan::compile::compile(&config, &crate::plan::compile::FileSystem, 1);
        plan.expect("compiles").0
    }

    #[test]
    fn every_cache_hears_the_process_before_until_that_ends() {
        let (mut socket, theirs) = UnixStream::pair().unwrap();
        let mut left = Left {
            stream: Some(theirs),
            ..Left::default()
        };
        let cached = plan("", r#","cache":true"#);
        let first = Cache::carry(&cached, None, &mut left).expect("a cache");
        assert!(left.takes().is_some_and(|format| format > 0));
        left.listen().unwrap();
        assert!(Cache::carry(&plan("", ""), Some(&first), &mut left).is_none());
        let smaller = plan(r#""cache":{"size":"8MiB"},"#, r#","cache":true"#);
        let last = Cache::carry(&smaller, None, &mut left).expect("a cache");
        assert!(first.store.is_arriving() && !last.store.is_arriving());
        first.store.shutdown();
        assert_eq!(left.takes(), Some(0));
        let ear = left.ear.clone().unwrap();
        assert!(!ear.has_ended());
        std::io::Write::write_all(&mut socket, b"none").unwrap();
        drop(socket);
        let start = std::time::Instant::now();
        while !ear.has_ended() {
            assert!(start.elapsed().as_secs() < 20);
            std::thread::yield_now();
        }
        Cache::carry(&cached, None, &mut left).expect("a cache");
        assert!(left.ear.is_none());
    }

    #[test]
    fn a_reload_keeps_the_cache_while_its_size_is_the_same() {
        let cached = plan("", r#","cache":true"#);
        let first = Cache::carry(&cached, None, &mut Left::default()).expect("a cache");
        let others = plan("", r#","cache":{"ttl":"1m"},"headers":{"x-a":"b"}"#);
        let same = Cache::carry(&others, Some(&first), &mut Left::default()).expect("a cache");
        assert!(Arc::ptr_eq(&first, &same));
        let smaller = plan(r#""cache":{"size":"8MiB"},"#, r#","cache":true"#);
        let other = Cache::carry(&smaller, Some(&first), &mut Left::default()).expect("a cache");
        assert!(!Arc::ptr_eq(&first, &other));
        assert!(Cache::carry(&plan("", ""), Some(&first), &mut Left::default()).is_none());
    }

    #[test]
    fn a_reload_keeps_the_cache_on_disk_while_its_path_is_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let of = |path: &str, rest: &str| {
            let path = dir.path().join(path);
            let top = format!(r#""cache":{{"path":"{}"{rest}}},"#, path.display());
            plan(&top, r#","cache":true"#)
        };
        let first = Cache::carry(&of("a", ""), None, &mut Left::default()).expect("a cache");
        assert_eq!(first.store.largest(), 32 << 20);
        let other = of("a", r#","size":"64MiB","memory":"9MiB""#);
        let same = Cache::carry(&other, Some(&first), &mut Left::default()).expect("a cache");
        assert!(Arc::ptr_eq(&first, &same));
        assert_eq!(first.store.largest(), 8 << 20, "at once");
        for next in [of("b", ""), plan("", r#","cache":true"#)] {
            let next = Cache::carry(&next, Some(&first), &mut Left::default()).expect("a cache");
            assert!(!Arc::ptr_eq(&first, &next));
        }
    }
}
