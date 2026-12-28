//! The response cache: `policy` has the rules, `store` the memory, `record` the form a head has
//! there, `answer` the way of a request through them, `compressed` what an `encode` step makes of a
//! stored body, `slices` how a file is stored in parts, and `purge` what is removed on demand. A
//! plan with a cached step has one [`Cache`], shared by every core, and each core has a
//! [`CoreCache`] over it.

mod answer;
mod compressed;
mod copy;
pub(crate) mod policy;
mod purge;
mod record;
mod slices;
pub(crate) mod store;

pub(crate) use answer::{fetch, lookup};
pub(crate) use compressed::Original;
pub(crate) use copy::Filling;
pub(crate) use purge::Purge;
pub(crate) use slices::Slices;

/// For the fuzz target.
#[cfg(feature = "internals")]
pub use store::disk::saved::harness as index_harness;

use crate::plan::{Plan, StoreSpec};
use policy::Freshness;
use std::sync::Arc;
pub(crate) use store::Token;
use store::{Local, OnDisk, Store};

/// The process's stored responses.
pub(crate) struct Cache {
    pub store: Arc<Store<Freshness>>,
    spec: StoreSpec,
}

/// The files that a cache may have open where the system does not say how many the process may.
const FILES: usize = 512;

impl Cache {
    /// The cache of `plan`: the one before it when that has the same spec, or is on disk in the
    /// same place, else a new one. `None` without a cached step, and when the memory cannot be
    /// had: the steps then proxy without storing.
    ///
    /// `token` is that of the handover that started this process, for its first plan: what the
    /// process before it left is up to date for no other.
    pub fn carry(
        plan: &Plan,
        previous: Option<&Arc<Cache>>,
        token: Option<Token>,
    ) -> Option<Arc<Cache>> {
        let spec = plan.cache.as_ref()?;
        if let Some(same) = previous.filter(|previous| previous.goes_on(spec)) {
            same.store.resize(spec.size);
            return Some(same.clone());
        }
        let store = match &spec.disk {
            None => Store::new(spec.size),
            Some(disk) => Store::on_disk(OnDisk {
                dir: disk.path.clone(),
                size: spec.size,
                // The other half is for connections.
                files: crate::descriptors::limit().map_or(FILES, |limit| limit as usize / 2),
                memory: disk.memory,
                token,
            }),
        };
        match store {
            Ok(store) => Some(Arc::new(Cache {
                store,
                spec: spec.clone(),
            })),
            Err(e) => {
                crate::log::error!("no response is cached: a store of {} bytes: {e}", spec.size);
                None
            }
        }
    }

    /// Whether this can be the cache of a plan with `spec` too. Memory cannot be resized; files
    /// come and go.
    fn goes_on(&self, spec: &StoreSpec) -> bool {
        match (&self.spec.disk, &spec.disk) {
            (Some(old), Some(new)) => old.path == new.path,
            _ => self.spec == *spec,
        }
    }
}

/// One core's view of the cache.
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
    fn a_reload_keeps_the_cache_while_its_size_is_the_same() {
        let cached = plan("", r#","cache":true"#);
        let first = Cache::carry(&cached, None, None).expect("a cache");
        let others = plan("", r#","cache":{"ttl":"1m"},"headers":{"x-a":"b"}"#);
        let same = Cache::carry(&others, Some(&first), None).expect("a cache");
        assert!(Arc::ptr_eq(&first, &same));
        let smaller = plan(r#""cache":{"size":"8MiB"},"#, r#","cache":true"#);
        let other = Cache::carry(&smaller, Some(&first), None).expect("a cache");
        assert!(!Arc::ptr_eq(&first, &other));
        assert!(Cache::carry(&plan("", ""), Some(&first), None).is_none());
    }

    #[test]
    fn a_reload_keeps_the_cache_on_disk_while_its_path_is_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let of = |path: &str, rest: &str| {
            let path = dir.path().join(path);
            let top = format!(r#""cache":{{"path":"{}"{rest}}},"#, path.display());
            plan(&top, r#","cache":true"#)
        };
        let first = Cache::carry(&of("a", ""), None, None).expect("a cache");
        assert_eq!(first.store.largest(), 32 << 20);
        let other = of("a", r#","size":"64MiB","memory":"9MiB""#);
        let same = Cache::carry(&other, Some(&first), None).expect("a cache");
        assert!(Arc::ptr_eq(&first, &same));
        assert_eq!(first.store.largest(), 8 << 20, "at once");
        for next in [of("b", ""), plan("", r#","cache":true"#)] {
            let next = Cache::carry(&next, Some(&first), None).expect("a cache");
            assert!(!Arc::ptr_eq(&first, &next));
        }
    }
}
