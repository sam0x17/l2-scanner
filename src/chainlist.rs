use crate::http::HttpClient;
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const CHAINLIST_URL: &str = "https://chainid.network/chains.json";
pub const DEFILLAMA_CHAINLIST_URL: &str = "https://chainlist.org/rpcs.json";

#[derive(Debug, Clone, Deserialize)]
pub struct ChainEntry {
    #[serde(rename = "chainId")]
    pub chain_id: u64,
    #[serde(default)]
    pub rpc: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ChainRegistry {
    pub by_chain: HashMap<u64, Vec<String>>,
}

impl ChainRegistry {
    pub fn new(entries: Vec<ChainEntry>) -> Self {
        let mut map: HashMap<u64, Vec<String>> = HashMap::new();
        for entry in entries {
            map.entry(entry.chain_id)
                .or_default()
                .extend(entry.rpc.into_iter());
        }
        for urls in map.values_mut() {
            let mut seen = HashSet::new();
            urls.retain(|url| seen.insert(url.clone()));
        }
        Self { by_chain: map }
    }

    pub fn lookup_rpcs(&self, chain_id: u64, max_rpcs: usize) -> Vec<String> {
        let mut rpcs = Vec::new();
        let mut seen = HashSet::new();
        if let Some(urls) = self.by_chain.get(&chain_id) {
            for url in urls {
                if rpcs.len() >= max_rpcs {
                    break;
                }
                let trimmed = url.trim();
                if trimmed.is_empty() || is_placeholder(trimmed) {
                    continue;
                }
                if seen.insert(trimmed.to_string()) {
                    rpcs.push(trimmed.to_string());
                }
            }
        }
        rpcs
    }
}

pub async fn fetch_chainlist(http: &HttpClient) -> Result<Vec<ChainEntry>> {
    let bytes = http.fetch_bytes(CHAINLIST_URL).await?;
    let entries: Vec<ChainEntry> = serde_json::from_slice(&bytes).context("parse chainlist")?;
    Ok(entries)
}

pub async fn fetch_defillama_chainlist(http: &HttpClient) -> Result<Vec<ChainEntry>> {
    let bytes = http.fetch_bytes(DEFILLAMA_CHAINLIST_URL).await?;
    let value: Value = serde_json::from_slice(&bytes).context("parse defillama chainlist")?;
    let mut entries = Vec::new();
    let Some(arr) = value.as_array() else { return Ok(entries) };
    for item in arr {
        let Some(chain_id) = item.get("chainId").and_then(|v| v.as_u64()) else { continue };
        let mut rpcs = Vec::new();
        if let Some(rpc_arr) = item.get("rpc").and_then(|v| v.as_array()) {
            for rpc in rpc_arr {
                if let Some(url) = rpc.as_str() {
                    rpcs.push(url.to_string());
                } else if let Some(url) = rpc.get("url").and_then(|v| v.as_str()) {
                    rpcs.push(url.to_string());
                }
            }
        }
        entries.push(ChainEntry { chain_id, rpc: rpcs });
    }
    Ok(entries)
}

fn is_placeholder(url: &str) -> bool {
    let upper = url.to_ascii_uppercase();
    url.contains("${")
        || url.contains("{")
        || url.contains("}")
        || url.contains('<')
        || url.contains('>')
        || upper.contains("YOUR_API_KEY")
        || upper.contains("API_KEY")
        || upper.contains("INFURA_PROJECT_ID")
        || upper.contains("ALCHEMY_API_KEY")
}
