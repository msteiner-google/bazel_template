//! Generic async TTL cache built on `moka::future::Cache`.

use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::time::Duration;

use moka::future::Cache;

/// Bounded async TTL cache that can be disabled by setting `ttl_seconds == 0`.
pub struct TtlCache<K, V> {
    cache: Option<Cache<K, V>>,
}

impl<K, V> Clone for TtlCache<K, V> {
    fn clone(&self) -> Self {
        Self {
            cache: self.cache.clone(),
        }
    }
}

impl<K, V> fmt::Debug for TtlCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TtlCache")
            .field("enabled", &self.cache.is_some())
            .finish()
    }
}

impl<K, V> TtlCache<K, V>
where
    K: Hash + Eq + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// Creates a new TTL cache. Setting `ttl_seconds == 0` (or `max_capacity == 0`) disables caching.
    pub fn new(ttl_seconds: u64, max_capacity: u64) -> Self {
        if ttl_seconds == 0 || max_capacity == 0 {
            return Self { cache: None };
        }
        let cache = Cache::builder()
            .max_capacity(max_capacity)
            .time_to_live(Duration::from_secs(ttl_seconds))
            .build();
        Self { cache: Some(cache) }
    }

    /// Returns `true` if caching is enabled (`ttl_seconds > 0` and `max_capacity > 0`).
    pub fn is_enabled(&self) -> bool {
        self.cache.is_some()
    }

    /// Returns a cached value if present and caching is enabled.
    pub async fn get(&self, key: &K) -> Option<V> {
        match &self.cache {
            Some(cache) => cache.get(key).await,
            None => None,
        }
    }

    /// Inserts a value into the cache if caching is enabled.
    pub async fn insert(&self, key: K, value: V) {
        if let Some(cache) = &self.cache {
            cache.insert(key, value).await;
        }
    }

    /// Invalidates a single key if caching is enabled.
    pub async fn invalidate(&self, key: &K) {
        if let Some(cache) = &self.cache {
            cache.invalidate(key).await;
        }
    }

    /// Invalidates all entries if caching is enabled.
    pub fn invalidate_all(&self) {
        if let Some(cache) = &self.cache {
            cache.invalidate_all();
        }
    }

    /// Returns the cached value for `key`, or invokes `loader` to compute and store it.
    ///
    /// When `bypass_cache` is `true`, `loader` is always executed and its successful result
    /// overwrites any cached entry (if caching is enabled). Errors are never cached.
    pub async fn get_or_load<F, Fut, E>(
        &self,
        key: K,
        bypass_cache: bool,
        loader: F,
    ) -> Result<V, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        let Some(cache) = &self.cache else {
            return loader().await;
        };

        if !bypass_cache {
            if let Some(cached) = cache.get(&key).await {
                return Ok(cached);
            }
        }

        let value = loader().await?;
        cache.insert(key, value.clone()).await;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn cache_hit_and_bypass_refresh() {
        let cache: TtlCache<String, String> = TtlCache::new(60, 128);
        assert!(cache.is_enabled());

        let loads = Arc::new(AtomicUsize::new(0));

        // First call populates the cache.
        let loads_ref = Arc::clone(&loads);
        let first: String = cache
            .get_or_load("k1".to_string(), false, move || async move {
                let n = loads_ref.fetch_add(1, Ordering::SeqCst) + 1;
                Ok::<_, String>(format!("v{n}"))
            })
            .await
            .expect("first load");
        assert_eq!(first, "v1");
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // Second call hits the cache without invoking loader.
        let loads_ref = Arc::clone(&loads);
        let second: String = cache
            .get_or_load("k1".to_string(), false, move || async move {
                let n = loads_ref.fetch_add(1, Ordering::SeqCst) + 1;
                Ok::<_, String>(format!("v{n}"))
            })
            .await
            .expect("cached load");
        assert_eq!(second, "v1");
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // bypass_cache = true invokes loader and refreshes the cached entry.
        let loads_ref = Arc::clone(&loads);
        let refreshed: String = cache
            .get_or_load("k1".to_string(), true, move || async move {
                let n = loads_ref.fetch_add(1, Ordering::SeqCst) + 1;
                Ok::<_, String>(format!("v{n}"))
            })
            .await
            .expect("bypass refresh");
        assert_eq!(refreshed, "v2");
        assert_eq!(loads.load(Ordering::SeqCst), 2);

        // Subsequent non-bypass call returns the refreshed value.
        let loads_ref = Arc::clone(&loads);
        let after_refresh: String = cache
            .get_or_load("k1".to_string(), false, move || async move {
                let n = loads_ref.fetch_add(1, Ordering::SeqCst) + 1;
                Ok::<_, String>(format!("v{n}"))
            })
            .await
            .expect("post-refresh cached load");
        assert_eq!(after_refresh, "v2");
        assert_eq!(loads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn zero_ttl_disables_caching() {
        let cache: TtlCache<String, usize> = TtlCache::new(0, 128);
        assert!(!cache.is_enabled());

        let loads = Arc::new(AtomicUsize::new(0));

        for expected in 1..=3 {
            let loads_ref = Arc::clone(&loads);
            let val: usize = cache
                .get_or_load("same-key".to_string(), false, move || async move {
                    Ok::<_, String>(loads_ref.fetch_add(1, Ordering::SeqCst) + 1)
                })
                .await
                .expect("uncached load");
            assert_eq!(val, expected);
        }
        assert_eq!(loads.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn loader_errors_are_not_cached() {
        let cache: TtlCache<String, String> = TtlCache::new(60, 16);

        let err = cache
            .get_or_load("err-key".to_string(), false, || async {
                Err::<String, &str>("boom")
            })
            .await;
        assert_eq!(err, Err("boom"));

        let ok = cache
            .get_or_load("err-key".to_string(), false, || async {
                Ok::<String, &str>("recovered".to_string())
            })
            .await;
        assert_eq!(ok, Ok("recovered".to_string()));
    }
}
