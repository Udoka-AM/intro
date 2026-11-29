//! Per-handle token buckets for fetches. SPEC § Denial of service.

use std::collections::HashMap;
use std::sync::Mutex;

/// Token buckets keyed by `handle_id`, refilled continuously.
pub struct Limiter {
    capacity: f64,
    per_sec: f64,
    buckets: Mutex<HashMap<[u8; 32], (f64, u64)>>,
}

impl Limiter {
    /// `capacity` tokens, refilled at `per_hour`. SPEC § Denial of service.
    pub fn new(capacity: u32, per_hour: u32) -> Self {
        Limiter {
            capacity: f64::from(capacity),
            per_sec: f64::from(per_hour) / 3600.0,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token for `handle_id` at `now_secs`; false if none is left.
    /// SPEC § Denial of service.
    pub fn allow(&self, handle_id: &[u8; 32], now_secs: u64) -> bool {
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (tokens, last) = b.entry(*handle_id).or_insert((self.capacity, now_secs));
        let elapsed = now_secs.saturating_sub(*last) as f64;
        *tokens = (*tokens + elapsed * self.per_sec).min(self.capacity);
        *last = now_secs.max(*last);
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full bucket, then refusal, then refill over time; handles are
    /// independent.
    #[test]
    fn bucket() {
        let l = Limiter::new(3, 3600);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!((0..3).all(|_| l.allow(&a, 100)));
        assert!(!l.allow(&a, 100));
        assert!(l.allow(&b, 100));
        assert!(l.allow(&a, 101));
        assert!(!l.allow(&a, 101));
    }
}
