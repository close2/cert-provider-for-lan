use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json,
    body::Body,
    extract::{ConnectInfo, State},
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tokio::sync::Mutex;

const MAX_BUCKETS: usize = 10_000;

#[derive(Clone)]
pub struct RateLimiter {
    per_min: u32,
    buckets: Arc<Mutex<HashMap<IpAddr, BucketState>>>,
}

struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

impl RateLimiter {
    pub fn new(per_min: u32) -> Self {
        Self {
            per_min,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn allow(&self, key: IpAddr) -> bool {
        if self.per_min == 0 {
            return true;
        }
        let capacity = self.per_min as f64;
        let rate_per_sec = capacity / 60.0;
        let now = Instant::now();

        let mut map = self.buckets.lock().await;
        if map.len() >= MAX_BUCKETS && !map.contains_key(&key) {
            let cutoff = Duration::from_secs(120);
            map.retain(|_, v| now.duration_since(v.last_refill) < cutoff);
            if map.len() >= MAX_BUCKETS {
                map.clear();
            }
        }

        let entry = map.entry(key).or_insert(BucketState {
            tokens: capacity,
            last_refill: now,
        });
        let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * rate_per_sec).min(capacity);
        entry.last_refill = now;

        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub async fn rate_limit_middleware(
    State(limiter): State<RateLimiter>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.uri().path() == "/healthz" {
        return next.run(req).await;
    }

    let client_ip = extract_client_ip(&req);
    if !limiter.allow(client_ip).await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "rate limit exceeded"})),
        )
            .into_response();
    }
    next.run(req).await
}

fn extract_client_ip(req: &Request<Body>) -> IpAddr {
    if let Some(cf_ip) = req
        .headers()
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return cf_ip;
    }
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>() {
        return addr.ip();
    }
    IpAddr::from([127, 0, 0, 1])
}
