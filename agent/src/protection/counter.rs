use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Copy)]
struct WindowCounter {
    start: SystemTime,
    count: usize,
}

pub struct Counter {
    mu: Mutex<HashMap<String, WindowCounter>>,
    max_keys: usize,
}

impl Counter {
    pub fn new(max_keys: usize) -> Self {
        let max_keys = if max_keys == 0 { 10_000 } else { max_keys };
        Self {
            mu: Mutex::new(HashMap::new()),
            max_keys,
        }
    }

    pub fn add(&self, key: &str, at: SystemTime, window: Duration) -> usize {
        if key.is_empty() || window.is_zero() {
            return 0;
        }
        let mut map = self.mu.lock().unwrap();
        let expired_or_missing = match map.get(key) {
            None => true,
            Some(cur) => {
                at < cur.start
                    || cur
                        .start
                        .checked_add(window)
                        .map(|end| at >= end)
                        .unwrap_or(true)
            }
        };
        if expired_or_missing {
            let exists = map.contains_key(key);
            if !exists && map.len() >= self.max_keys {
                Self::evict_locked(&mut map, at, window);
                if map.len() >= self.max_keys {
                    return 0;
                }
            }
            map.insert(key.to_string(), WindowCounter { start: at, count: 1 });
            return 1;
        }
        if let Some(cur) = map.get_mut(key) {
            cur.count += 1;
            return cur.count;
        }
        0
    }

    pub fn reset(&self, key: &str) {
        let mut map = self.mu.lock().unwrap();
        map.remove(key);
    }

    pub fn reset_prefix(&self, prefix: &str) {
        let mut map = self.mu.lock().unwrap();
        map.retain(|k, _| !k.starts_with(prefix));
    }

    fn evict_locked(map: &mut HashMap<String, WindowCounter>, now: SystemTime, window: Duration) {
        map.retain(|_, cur| {
            cur.start
                .checked_add(window)
                .map(|end| now < end)
                .unwrap_or(false)
        });
    }
}
