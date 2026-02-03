use crate::cache::Cache;
use anyhow::{anyhow, Context, Result};
use reqwest::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};
use reqwest::StatusCode;
use std::time::Duration;
use tokio::time::sleep;

#[derive(Clone)]
pub struct HttpClient {
    client: reqwest::Client,
    cache: Cache,
    retries: usize,
    jitter_ms: u64,
}

impl HttpClient {
    pub fn new(cache: Cache, timeout: Duration, retries: usize) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0 Safari/537.36")
            .build()
            .context("build http client")?;
        Ok(Self {
            client,
            cache,
            retries,
            jitter_ms: 20,
        })
    }

    pub fn cache(&self) -> &Cache {
        &self.cache
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub async fn fetch_bytes(&self, url: &str) -> Result<Vec<u8>> {
        let cached = self.cache.load(url).ok().flatten();
        let cached_bytes = cached.as_ref().map(|entry| entry.bytes.clone());
        let cached_meta = cached.as_ref().map(|entry| &entry.meta);
        let mut attempt = 0;
        loop {
            if self.jitter_ms > 0 {
                sleep(Duration::from_millis(self.jitter_ms)).await;
            }
            let mut req = self.client.get(url);
            if let Some(meta) = cached_meta {
                if let Some(etag) = &meta.etag {
                    req = req.header(IF_NONE_MATCH, etag);
                }
                if let Some(last) = &meta.last_modified {
                    req = req.header(IF_MODIFIED_SINCE, last);
                }
            }
            let result = req.send().await;
            match result {
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::NOT_MODIFIED {
                        if let Some(bytes) = cached_bytes.clone() {
                            return Ok(bytes);
                        }
                        return Err(anyhow!("cache miss on 304 for {url}"));
                    }
                    if status.is_success() {
                        let headers = resp.headers().clone();
                        let bytes = resp.bytes().await.context("read response bytes")?.to_vec();
                        let etag = headers.get(reqwest::header::ETAG).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
                        let last = headers.get(reqwest::header::LAST_MODIFIED).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
                        let _ = self.cache.store(url, &bytes, etag, last);
                        return Ok(bytes);
                    }
                    if status.is_server_error() && attempt < self.retries {
                        attempt += 1;
                        sleep(backoff(attempt)).await;
                        continue;
                    }
                    if let Some(bytes) = cached_bytes.clone() {
                        return Ok(bytes);
                    }
                    return Err(anyhow!("http status {} for {}", status, url));
                }
                Err(err) => {
                    if attempt < self.retries {
                        attempt += 1;
                        sleep(backoff(attempt)).await;
                        continue;
                    }
                    if let Some(bytes) = cached_bytes.clone() {
                        return Ok(bytes);
                    }
                    return Err(err).context("http request failed");
                }
            }
        }
    }

    pub async fn fetch_text(&self, url: &str) -> Result<String> {
        let bytes = self.fetch_bytes(url).await?;
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }
}

fn backoff(attempt: usize) -> Duration {
    let base = 200u64.saturating_mul(1u64 << (attempt.min(4)));
    Duration::from_millis(base)
}
