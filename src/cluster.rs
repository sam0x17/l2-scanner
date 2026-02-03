use crate::cloud::Provider;
use crate::report::{ClusterReport, ClustersReport, Endpoint};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone)]
struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<usize>,
}

impl UnionFind {
    fn new(size: usize) -> Self {
        Self {
            parent: (0..size).collect(),
            rank: vec![0; size],
        }
    }

    fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            let root = self.find(self.parent[x]);
            self.parent[x] = root;
        }
        self.parent[x]
    }

    fn union(&mut self, a: usize, b: usize) -> bool {
        let mut ra = self.find(a);
        let mut rb = self.find(b);
        if ra == rb {
            return false;
        }
        if self.rank[ra] < self.rank[rb] {
            std::mem::swap(&mut ra, &mut rb);
        }
        self.parent[rb] = ra;
        if self.rank[ra] == self.rank[rb] {
            self.rank[ra] += 1;
        }
        true
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct UnionEdge {
    a: usize,
    b: usize,
    reason: String,
}

pub fn cluster_endpoints(endpoints: &[Endpoint]) -> ClustersReport {
    let n = endpoints.len();
    let mut dsu = UnionFind::new(n);
    let mut edges = Vec::new();

    union_same_ip(endpoints, &mut dsu, &mut edges);
    union_same_tls(endpoints, &mut dsu, &mut edges);
    union_provider_region_prefix(endpoints, &mut dsu, &mut edges);
    union_small_prefix(endpoints, &mut dsu, &mut edges);
    union_ptr_template(endpoints, &mut dsu, &mut edges);

    let mut clusters_map: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..n {
        let root = dsu.find(i);
        clusters_map.entry(root).or_default().push(i);
    }

    let mut clusters: Vec<ClusterReport> = Vec::new();
    let mut cluster_items: Vec<(usize, Vec<usize>)> = clusters_map.into_iter().collect();
    cluster_items.sort_by(|a, b| {
        let a_ip = &endpoints[a.1[0]].ip;
        let b_ip = &endpoints[b.1[0]].ip;
        a_ip.cmp(b_ip)
    });

    let mut cluster_reason_sets: HashMap<usize, HashSet<String>> = HashMap::new();
    let mut cluster_reason_counts: HashMap<usize, BTreeMap<String, usize>> = HashMap::new();

    for edge in &edges {
        let root = dsu.find(edge.a);
        cluster_reason_sets
            .entry(root)
            .or_default()
            .insert(edge.reason.clone());
        let counts = cluster_reason_counts.entry(root).or_default();
        *counts.entry(edge.reason.clone()).or_insert(0) += 1;
    }

    for (idx, (_root, members)) in cluster_items.into_iter().enumerate() {
        let mut member_ips: Vec<String> = members.iter().map(|i| endpoints[*i].ip.clone()).collect();
        member_ips.sort();
        let root = dsu.find(members[0]);
        let reasons = cluster_reason_sets.remove(&root).unwrap_or_default();
        let mut union_reasons: Vec<String> = reasons.into_iter().collect();
        union_reasons.sort();
        let evidence_summary = cluster_reason_counts
            .remove(&root)
            .map(|counts| {
                counts
                    .into_iter()
                    .map(|(reason, count)| format!("{}:{}", reason, count))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        clusters.push(ClusterReport {
            id: idx,
            member_count: member_ips.len(),
            member_ips,
            evidence_summary,
            union_reasons,
        });
    }

    ClustersReport {
        k: clusters.len(),
        clusters,
    }
}

fn union_group(dsu: &mut UnionFind, edges: &mut Vec<UnionEdge>, members: &[usize], reason: &str) {
    if members.len() < 2 {
        return;
    }
    let first = members[0];
    for &member in &members[1..] {
        if dsu.union(first, member) {
            edges.push(UnionEdge {
                a: first,
                b: member,
                reason: reason.to_string(),
            });
        }
    }
}

fn union_same_ip(endpoints: &[Endpoint], dsu: &mut UnionFind, edges: &mut Vec<UnionEdge>) {
    let mut map: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        map.entry(ep.ip.clone()).or_default().push(idx);
    }
    for members in map.values() {
        union_group(dsu, edges, members, "same_ip");
    }
}

fn union_same_tls(endpoints: &[Endpoint], dsu: &mut UnionFind, edges: &mut Vec<UnionEdge>) {
    let mut map: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        if let Some(hash) = &ep.tls_leaf_sha256 {
            if !hash.is_empty() {
                map.entry(hash.clone()).or_default().push(idx);
            }
        }
    }
    for members in map.values() {
        union_group(dsu, edges, members, "same_tls_leaf");
    }
}

fn union_provider_region_prefix(
    endpoints: &[Endpoint],
    dsu: &mut UnionFind,
    edges: &mut Vec<UnionEdge>,
) {
    let mut map: HashMap<(Provider, String, String), Vec<usize>> = HashMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        if ep.provider == Provider::Unknown {
            continue;
        }
        if ep.region == "unknown" {
            continue;
        }
        let prefix = ep
            .derived_prefixes
            .v4_24
            .clone()
            .or_else(|| ep.derived_prefixes.v6_48.clone());
        if let Some(prefix) = prefix {
            map.entry((ep.provider, ep.region.clone(), prefix))
                .or_default()
                .push(idx);
        }
    }
    for members in map.values() {
        union_group(dsu, edges, members, "same_provider_region_prefix");
    }
}

fn union_small_prefix(endpoints: &[Endpoint], dsu: &mut UnionFind, edges: &mut Vec<UnionEdge>) {
    let mut map: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        let prefix = ep
            .derived_prefixes
            .v4_28
            .clone()
            .or_else(|| ep.derived_prefixes.v6_64.clone());
        if let Some(prefix) = prefix {
            map.entry(prefix).or_default().push(idx);
        }
    }
    for members in map.values() {
        union_group(dsu, edges, members, "same_small_prefix");
    }
}

fn union_ptr_template(endpoints: &[Endpoint], dsu: &mut UnionFind, edges: &mut Vec<UnionEdge>) {
    let mut map: HashMap<(Provider, String), Vec<usize>> = HashMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        if ep.provider == Provider::Unknown {
            continue;
        }
        let ptr = match &ep.ptr {
            Some(ptr) => ptr,
            None => continue,
        };
        let template = normalize_ptr_template(ptr);
        if template.is_empty() {
            continue;
        }
        map.entry((ep.provider, template)).or_default().push(idx);
    }
    for members in map.values() {
        union_group(dsu, edges, members, "same_ptr_template");
    }
}

pub fn normalize_ptr_template(ptr: &str) -> String {
    let lower = ptr.to_lowercase();
    let mut out_tokens: Vec<String> = Vec::new();
    let mut last_was_hash = false;
    for token in lower.split(|c| c == '-' || c == '_' || c == '.').filter(|t| !t.is_empty()) {
        if token.chars().all(|c| c.is_ascii_digit()) {
            if !last_was_hash {
                out_tokens.push("#".to_string());
                last_was_hash = true;
            }
        } else {
            out_tokens.push(token.to_string());
            last_was_hash = false;
        }
    }
    out_tokens.join(".")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::Provider;
    use crate::ip_utils::derive_prefixes;
    use crate::report::Endpoint;
    use std::net::IpAddr;
    use std::str::FromStr;

    fn endpoint(ip: &str) -> Endpoint {
        let ip_addr = IpAddr::from_str(ip).unwrap();
        let prefixes = derive_prefixes(&ip_addr);
        Endpoint {
            ip: ip.to_string(),
            port: 443,
            host: "example.com".to_string(),
            url: "https://example.com".to_string(),
            source_kind: "test".to_string(),
            source_urls: vec!["https://example.com".to_string()],
            provider: Provider::Unknown,
            region: "unknown".to_string(),
            ptr: None,
            tls_leaf_sha256: None,
            ip_family: "v4".to_string(),
            derived_prefixes: prefixes,
            has_https_source: true,
            tls_host: Some("example.com".to_string()),
            tls_port: Some(443),
        }
    }

    #[test]
    fn tls_match_unions() {
        let mut a = endpoint("1.2.3.4");
        let mut b = endpoint("1.2.3.5");
        a.tls_leaf_sha256 = Some("abc".to_string());
        b.tls_leaf_sha256 = Some("abc".to_string());
        let clusters = cluster_endpoints(&[a, b]);
        assert_eq!(clusters.k, 1);
    }

    #[test]
    fn provider_region_prefix_unions() {
        let mut a = endpoint("10.0.0.1");
        let mut b = endpoint("10.0.0.200");
        a.provider = Provider::Aws;
        b.provider = Provider::Aws;
        a.region = "us-east-1".to_string();
        b.region = "us-east-1".to_string();
        let clusters = cluster_endpoints(&[a, b]);
        assert_eq!(clusters.k, 1);
    }

    #[test]
    fn small_prefix_unions() {
        let a = endpoint("192.168.1.1");
        let b = endpoint("192.168.1.10");
        let clusters = cluster_endpoints(&[a, b]);
        assert_eq!(clusters.k, 1);
    }

    #[test]
    fn ptr_template_unions() {
        let mut a = endpoint("8.8.8.8");
        let mut b = endpoint("8.8.4.4");
        a.provider = Provider::Gcp;
        b.provider = Provider::Gcp;
        a.ptr = Some("host-123.compute-1.amazonaws.com".to_string());
        b.ptr = Some("host-999.compute-1.amazonaws.com".to_string());
        let clusters = cluster_endpoints(&[a, b]);
        assert_eq!(clusters.k, 1);
        assert_eq!(
            normalize_ptr_template("ec2-3-88-12-45.compute-1.amazonaws.com"),
            "ec2.#.compute.#.amazonaws.com"
        );
    }
}
