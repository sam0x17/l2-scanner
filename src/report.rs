use crate::cloud::Provider;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct ProjectReport {
    pub slug: String,
    pub name: Option<String>,
    pub chain_id: Option<u64>,
    pub endpoints: Vec<Endpoint>,
    pub clusters: ClustersReport,
    pub metrics: Metrics,
    pub scores: Scores,
    pub confidence: Confidence,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
    pub host: String,
    pub url: String,
    pub source_kind: String,
    pub source_urls: Vec<String>,
    pub provider: Provider,
    pub region: String,
    pub ptr: Option<String>,
    pub tls_leaf_sha256: Option<String>,
    pub ip_family: String,
    pub derived_prefixes: DerivedPrefixes,
    #[serde(skip_serializing)]
    pub has_https_source: bool,
    #[serde(skip_serializing)]
    pub tls_host: Option<String>,
    #[serde(skip_serializing)]
    pub tls_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DerivedPrefixes {
    pub v4_28: Option<String>,
    pub v4_24: Option<String>,
    pub v6_64: Option<String>,
    pub v6_48: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClustersReport {
    pub k: usize,
    pub clusters: Vec<ClusterReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterReport {
    pub id: usize,
    pub member_ips: Vec<String>,
    pub member_count: usize,
    pub evidence_summary: String,
    pub union_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Metrics {
    pub n: usize,
    pub k: usize,
    pub provider_counts: BTreeMap<String, usize>,
    pub region_counts: BTreeMap<String, usize>,
    pub unique_prefix_counts: UniquePrefixCounts,
    pub ipv4_count: usize,
    pub ipv6_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UniquePrefixCounts {
    pub ipv4_24: usize,
    pub ipv4_28: usize,
    pub ipv6_48: usize,
    pub ipv6_64: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Scores {
    pub c_op: f64,
    pub c_provider: f64,
    pub c_region: f64,
    pub c_prefix: f64,
    pub c_small: f64,
    pub centralization_score: u64,
    pub unscored: bool,
    pub unscored_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Confidence {
    pub value: u64,
    pub cov_provider: f64,
    pub cov_region: f64,
    pub cov_ptr: f64,
    pub cov_tls: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoreIpsReport {
    pub endpoints: Vec<Endpoint>,
    pub clusters: ClustersReport,
    pub metrics: Metrics,
    pub scores: Scores,
    pub confidence: Confidence,
    pub notes: Vec<String>,
}
