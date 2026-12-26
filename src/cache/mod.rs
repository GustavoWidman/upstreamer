//! The response cache: `policy` has the rules, `store` the memory, `record` the form a head has
//! there and `answer` the way of a request through them. A plan with a cached step has
//! one [`Cache`], shared by every core, and each core has a [`CoreCache`] over it.

mod answer;
mod copy;
pub(crate) mod policy;
mod record;
pub(crate) mod store;

pub(crate) use answer::{fetch, lookup};
pub(crate) use copy::Filling;

use crate::plan::{Plan, StoreSpec};
use policy::Freshness;
use std::collections::hash_map::RandomState;
use std::sync::Arc;
use store::{Local, Store};

/// The process's stored responses.
pub(crate) struct Cache {
    pub store: Arc<Store<Freshness>>,
    /// Hashes URIs with a key that no client knows: two URIs with one hash would push out each
    /// other's variants.
    seed: RandomState,
    spec: StoreSpec,
}

impl Cache {
    /// The cache of `plan`: the one before it when that has the same spec, else an empty one.
    /// `None` without a cached step, and when the memory cannot be had: the steps then proxy
    /// without storing.
    pub fn carry(plan: &Plan, previous: Option<&Arc<Cache>>) -> Option<Arc<Cache>> {
        let spec = plan.cache?;
        if let Some(same) = previous.filter(|previous| previous.spec == spec) {
            return Some(same.clone());
        }
        match Store::new(spec.size) {
            Ok(store) => Some(Arc::new(Cache {
                store,
                seed: RandomState::new(),
                spec,
            })),
            Err(e) => {
                crate::log::error!("no response is cached: a store of {} bytes: {e}", spec.size);
                None
            }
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
        let first = Cache::carry(&cached, None).expect("a cache");
        let others = plan("", r#","cache":{"ttl":"1m"},"headers":{"x-a":"b"}"#);
        let same = Cache::carry(&others, Some(&first)).expect("a cache");
        assert!(Arc::ptr_eq(&first, &same));
        let smaller = plan(r#""cache":{"size":"8MiB"},"#, r#","cache":true"#);
        let other = Cache::carry(&smaller, Some(&first)).expect("a cache");
        assert!(!Arc::ptr_eq(&first, &other));
        assert!(Cache::carry(&plan("", ""), Some(&first)).is_none());
    }
}
