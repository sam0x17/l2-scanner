use crate::cloud::Provider;
use crate::report::{Confidence, Endpoint, Metrics, Scores, UniquePrefixCounts};
use std::collections::{BTreeMap, HashSet};

pub fn compute_metrics(endpoints: &[Endpoint], clusters_k: usize) -> Metrics {
    let mut provider_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut region_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut ipv4_24: HashSet<String> = HashSet::new();
    let mut ipv4_28: HashSet<String> = HashSet::new();
    let mut ipv6_48: HashSet<String> = HashSet::new();
    let mut ipv6_64: HashSet<String> = HashSet::new();
    let mut n4 = 0usize;
    let mut n6 = 0usize;

    for ep in endpoints {
        *provider_counts.entry(ep.provider.as_str().to_string()).or_insert(0) += 1;
        *region_counts.entry(ep.region.clone()).or_insert(0) += 1;
        if ep.ip_family == "v4" {
            n4 += 1;
            if let Some(prefix) = &ep.derived_prefixes.v4_24 {
                ipv4_24.insert(prefix.clone());
            }
            if let Some(prefix) = &ep.derived_prefixes.v4_28 {
                ipv4_28.insert(prefix.clone());
            }
        } else {
            n6 += 1;
            if let Some(prefix) = &ep.derived_prefixes.v6_48 {
                ipv6_48.insert(prefix.clone());
            }
            if let Some(prefix) = &ep.derived_prefixes.v6_64 {
                ipv6_64.insert(prefix.clone());
            }
        }
    }

    Metrics {
        n: endpoints.len(),
        k: clusters_k,
        provider_counts,
        region_counts,
        unique_prefix_counts: UniquePrefixCounts {
            ipv4_24: ipv4_24.len(),
            ipv4_28: ipv4_28.len(),
            ipv6_48: ipv6_48.len(),
            ipv6_64: ipv6_64.len(),
        },
        ipv4_count: n4,
        ipv6_count: n6,
    }
}

pub fn compute_scores(endpoints: &[Endpoint], clusters_k: usize, metrics: &Metrics) -> (Scores, Confidence) {
    let n = endpoints.len();
    if n == 0 {
        return (
            Scores {
                c_op: 0.0,
                c_provider: 0.0,
                c_region: 0.0,
                c_prefix: 0.0,
                c_small: 0.0,
                centralization_score: 0,
                unscored: true,
                unscored_reason: Some("no_endpoints".to_string()),
            },
            Confidence {
                value: 15,
                cov_provider: 0.0,
                cov_region: 0.0,
                cov_ptr: 0.0,
                cov_tls: 0.0,
            },
        );
    }
    let k = clusters_k;
    let n_f64 = n as f64;
    let c_op = if n <= 1 {
        1.0
    } else {
        ((n as f64) - (k as f64)) / ((n as f64) - 1.0)
    };

    let c_provider = hhi_normalized(&metrics.provider_counts, n);
    let c_region = hhi_normalized(&metrics.region_counts, n);

    let n4 = metrics.ipv4_count as f64;
    let n6 = metrics.ipv6_count as f64;
    let d4 = if n4 > 0.0 {
        1.0 - (metrics.unique_prefix_counts.ipv4_24 as f64) / n4
    } else {
        0.0
    };
    let d6 = if n6 > 0.0 {
        1.0 - (metrics.unique_prefix_counts.ipv6_48 as f64) / n6
    } else {
        0.0
    };
    let c_prefix = if n > 0 {
        ((n4 * d4) + (n6 * d6)) / (n_f64)
    } else {
        1.0
    };

    let c_small = if n >= 4 { 0.0 } else { (4.0 - n_f64) / 3.0 };

    let c_total = 0.45 * clamp01(c_op)
        + 0.20 * clamp01(c_provider)
        + 0.20 * clamp01(c_region)
        + 0.10 * clamp01(c_prefix)
        + 0.05 * clamp01(c_small);

    let centralization_score = (100.0 * clamp01(c_total)).round() as u64;
    let unscored = false;
    let unscored_reason = None;

    let cov_provider = if n > 0 {
        endpoints.iter().filter(|e| e.provider != Provider::Unknown).count() as f64 / n_f64
    } else {
        0.0
    };
    let cov_region = if n > 0 {
        endpoints.iter().filter(|e| e.region != "unknown").count() as f64 / n_f64
    } else {
        0.0
    };
    let cov_ptr = if n > 0 {
        endpoints.iter().filter(|e| e.ptr.is_some()).count() as f64 / n_f64
    } else {
        0.0
    };
    let https_endpoints = endpoints.iter().filter(|e| e.has_https_source).count();
    let cov_tls = if https_endpoints > 0 {
        endpoints
            .iter()
            .filter(|e| e.has_https_source && e.tls_leaf_sha256.is_some())
            .count() as f64
            / (https_endpoints as f64)
    } else {
        0.0
    };
    let finger_cov = cov_ptr.max(cov_tls);
    let n_factor = if n_f64 > 0.0 { (n_f64 / 10.0).min(1.0) } else { 0.0 };
    let confidence_val = 0.15
        + 0.35 * cov_provider
        + 0.25 * cov_region
        + 0.15 * finger_cov
        + 0.10 * n_factor;
    let confidence_score = (100.0 * clamp01(confidence_val)).round() as u64;

    (
        Scores {
            c_op: clamp01(c_op),
            c_provider: clamp01(c_provider),
            c_region: clamp01(c_region),
            c_prefix: clamp01(c_prefix),
            c_small: clamp01(c_small),
            centralization_score,
            unscored,
            unscored_reason,
        },
        Confidence {
            value: confidence_score,
            cov_provider,
            cov_region,
            cov_ptr,
            cov_tls,
        },
    )
}

fn hhi_normalized(counts: &BTreeMap<String, usize>, n: usize) -> f64 {
    if n == 0 {
        return 1.0;
    }
    let mut non_zero = 0usize;
    let mut hhi = 0.0;
    for count in counts.values() {
        if *count > 0 {
            non_zero += 1;
            let share = (*count as f64) / (n as f64);
            hhi += share * share;
        }
    }
    if non_zero <= 1 {
        return 1.0;
    }
    let m = non_zero as f64;
    (hhi - 1.0 / m) / (1.0 - 1.0 / m)
}

fn clamp01(value: f64) -> f64 {
    value.max(0.0).min(1.0)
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
    fn score_edges() {
        let metrics = compute_metrics(&[], 0);
        let (scores, confidence) = compute_scores(&[], 0, &metrics);
        assert_eq!(scores.centralization_score, 0);
        assert_eq!(confidence.value, 15);

        let eps = vec![endpoint("1.1.1.1")];
        let metrics = compute_metrics(&eps, 1);
        let (scores, _) = compute_scores(&eps, 1, &metrics);
        assert!((scores.c_op - 1.0).abs() < 1e-6);

        let eps = vec![endpoint("1.1.1.1"), endpoint("1.1.1.2")];
        let metrics = compute_metrics(&eps, 2);
        let (scores, _) = compute_scores(&eps, 2, &metrics);
        assert!((scores.c_small - (2.0 / 3.0)).abs() < 1e-6);

        let eps = vec![endpoint("1.1.1.1"), endpoint("1.1.1.2"), endpoint("1.1.1.3")];
        let metrics = compute_metrics(&eps, 3);
        let (scores, _) = compute_scores(&eps, 3, &metrics);
        assert!((scores.c_small - (1.0 / 3.0)).abs() < 1e-6);

        let eps = vec![
            endpoint("1.1.1.1"),
            endpoint("1.1.1.2"),
            endpoint("1.1.1.3"),
            endpoint("1.1.1.4"),
        ];
        let metrics = compute_metrics(&eps, 4);
        let (scores, _) = compute_scores(&eps, 4, &metrics);
        assert!((scores.c_small).abs() < 1e-6);
    }

    #[test]
    fn hhi_normalization() {
        let mut counts = BTreeMap::new();
        counts.insert("aws".to_string(), 4);
        assert!((hhi_normalized(&counts, 4) - 1.0).abs() < 1e-6);

        let mut counts = BTreeMap::new();
        counts.insert("aws".to_string(), 2);
        counts.insert("gcp".to_string(), 2);
        assert!(hhi_normalized(&counts, 4).abs() < 1e-6);
    }
}
