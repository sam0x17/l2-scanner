use crate::http::HttpClient;
use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::env;
use std::net::IpAddr;
use std::str::FromStr;

pub const AWS_IP_RANGES_URL: &str = "https://ip-ranges.amazonaws.com/ip-ranges.json";
pub const GCP_IP_RANGES_URL: &str = "https://www.gstatic.com/ipranges/cloud.json";
pub const AZURE_IP_RANGES_PAGE_URL: &str = "https://www.microsoft.com/en-us/download/details.aspx?id=56519";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Aws,
    Gcp,
    Azure,
    Other,
    Unknown,
}

impl Provider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Gcp => "gcp",
            Provider::Azure => "azure",
            Provider::Other => "other",
            Provider::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PrefixEntry {
    pub net: IpNet,
    pub provider: Provider,
    pub region: String,
}

#[derive(Debug, Clone)]
pub struct CloudDb {
    v4: Vec<PrefixEntry>,
    v6: Vec<PrefixEntry>,
}

impl CloudDb {
    pub async fn load(http: &HttpClient) -> Result<(Self, Vec<String>)> {
        let mut warnings = Vec::new();
        let mut entries = Vec::new();

        match http.fetch_bytes(AWS_IP_RANGES_URL).await {
            Ok(bytes) => match parse_aws(&bytes) {
                Ok(mut aws) => entries.append(&mut aws),
                Err(err) => warnings.push(format!("aws ranges parse failed: {err}")),
            },
            Err(err) => warnings.push(format!("aws ranges fetch failed: {err}")),
        }

        match http.fetch_bytes(GCP_IP_RANGES_URL).await {
            Ok(bytes) => match parse_gcp(&bytes) {
                Ok(mut gcp) => entries.append(&mut gcp),
                Err(err) => warnings.push(format!("gcp ranges parse failed: {err}")),
            },
            Err(err) => warnings.push(format!("gcp ranges fetch failed: {err}")),
        }

        let azure_url = match env::var("AZURE_IP_RANGES_URL").ok() {
            Some(url) => Some(url),
            None => match fetch_azure_url(http).await {
                Ok(url) => Some(url),
                Err(err) => {
                    warnings.push(format!("azure url fetch failed: {err}"));
                    None
                }
            },
        };

        if let Some(url) = azure_url {
            match http.fetch_bytes(&url).await {
                Ok(bytes) => match parse_azure(&bytes) {
                    Ok(mut azure) => entries.append(&mut azure),
                    Err(err) => warnings.push(format!("azure ranges parse failed: {err}")),
                },
                Err(err) => warnings.push(format!("azure ranges fetch failed: {err}")),
            }
        }

        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for entry in entries {
            match entry.net {
                IpNet::V4(_) => v4.push(entry),
                IpNet::V6(_) => v6.push(entry),
            }
        }
        Ok((Self { v4, v6 }, warnings))
    }

    pub fn lookup(&self, ip: IpAddr) -> (Provider, String) {
        let entries = match ip {
            IpAddr::V4(_) => &self.v4,
            IpAddr::V6(_) => &self.v6,
        };
        let mut best: Option<&PrefixEntry> = None;
        for entry in entries {
            if entry.net.contains(&ip) {
                let prefix = entry.net.prefix_len();
                let best_prefix = best.map(|b| b.net.prefix_len()).unwrap_or(0);
                if best.is_none() || prefix > best_prefix {
                    best = Some(entry);
                }
            }
        }
        if let Some(entry) = best {
            let region = if entry.region.is_empty() { "unknown" } else { &entry.region };
            (entry.provider, region.to_string())
        } else {
            (Provider::Unknown, "unknown".to_string())
        }
    }

    #[cfg(test)]
    pub fn from_entries(entries: Vec<PrefixEntry>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for entry in entries {
            match entry.net {
                IpNet::V4(_) => v4.push(entry),
                IpNet::V6(_) => v6.push(entry),
            }
        }
        Self { v4, v6 }
    }
}

async fn fetch_azure_url(http: &HttpClient) -> Result<String> {
    let html = http.fetch_text(AZURE_IP_RANGES_PAGE_URL).await?;
    if let Some(url) = extract_json_url(&html) {
        return Ok(url);
    }
    Err(anyhow::anyhow!("azure json url not found"))
}

fn extract_json_url(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"https?://[^"']+\.json"#).ok()?;
    let mut urls: Vec<String> = re.find_iter(html).map(|m| m.as_str().to_string()).collect();
    urls.sort();
    urls.into_iter().find(|u| u.contains("microsoft") || u.contains("download"))
}

fn parse_aws(bytes: &[u8]) -> Result<Vec<PrefixEntry>> {
    #[derive(Deserialize)]
    struct AwsRanges {
        prefixes: Vec<AwsPrefix>,
        #[serde(default)]
        ipv6_prefixes: Vec<AwsPrefixV6>,
    }
    #[derive(Deserialize)]
    struct AwsPrefix {
        ip_prefix: String,
        region: String,
    }
    #[derive(Deserialize)]
    struct AwsPrefixV6 {
        ipv6_prefix: String,
        region: String,
    }

    let ranges: AwsRanges = serde_json::from_slice(bytes).context("parse aws json")?;
    let mut entries = Vec::new();
    for p in ranges.prefixes {
        if let Ok(net) = IpNet::from_str(&p.ip_prefix) {
            entries.push(PrefixEntry {
                net,
                provider: Provider::Aws,
                region: p.region,
            });
        }
    }
    for p in ranges.ipv6_prefixes {
        if let Ok(net) = IpNet::from_str(&p.ipv6_prefix) {
            entries.push(PrefixEntry {
                net,
                provider: Provider::Aws,
                region: p.region,
            });
        }
    }
    Ok(entries)
}

fn parse_gcp(bytes: &[u8]) -> Result<Vec<PrefixEntry>> {
    #[derive(Deserialize)]
    struct GcpRanges {
        prefixes: Vec<GcpPrefix>,
    }
    #[derive(Deserialize)]
    struct GcpPrefix {
        #[serde(default, rename = "ipv4Prefix")]
        ipv4_prefix: Option<String>,
        #[serde(default, rename = "ipv6Prefix")]
        ipv6_prefix: Option<String>,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        region: Option<String>,
    }

    let ranges: GcpRanges = serde_json::from_slice(bytes).context("parse gcp json")?;
    let mut entries = Vec::new();
    for p in ranges.prefixes {
        let region = p.scope.or(p.region).unwrap_or_else(|| "unknown".to_string());
        if let Some(prefix) = p.ipv4_prefix {
            if let Ok(net) = IpNet::from_str(&prefix) {
                entries.push(PrefixEntry {
                    net,
                    provider: Provider::Gcp,
                    region: region.clone(),
                });
            }
        }
        if let Some(prefix) = p.ipv6_prefix {
            if let Ok(net) = IpNet::from_str(&prefix) {
                entries.push(PrefixEntry {
                    net,
                    provider: Provider::Gcp,
                    region: region.clone(),
                });
            }
        }
    }
    Ok(entries)
}

fn parse_azure(bytes: &[u8]) -> Result<Vec<PrefixEntry>> {
    #[derive(Deserialize)]
    struct AzureRoot {
        values: Vec<AzureValue>,
    }
    #[derive(Deserialize)]
    struct AzureValue {
        name: Option<String>,
        properties: AzureProperties,
    }
    #[derive(Deserialize)]
    struct AzureProperties {
        #[serde(default)]
        region: Option<String>,
        #[serde(default, rename = "addressPrefixes")]
        address_prefixes: Vec<String>,
    }

    let root: AzureRoot = serde_json::from_slice(bytes).context("parse azure json")?;
    let mut entries = Vec::new();
    for value in root.values {
        let region = value
            .properties
            .region
            .clone()
            .filter(|r| !r.trim().is_empty())
            .or_else(|| value.name.as_ref().and_then(|n| extract_region_from_name(n)))
            .unwrap_or_else(|| "unknown".to_string());
        for prefix in value.properties.address_prefixes {
            if let Ok(net) = IpNet::from_str(&prefix) {
                entries.push(PrefixEntry {
                    net,
                    provider: Provider::Azure,
                    region: region.clone(),
                });
            }
        }
    }
    Ok(entries)
}

fn extract_region_from_name(name: &str) -> Option<String> {
    let segment = name.split('.').last()?.trim();
    if segment.is_empty() {
        return None;
    }
    if segment.eq_ignore_ascii_case("azurecloud") || segment.eq_ignore_ascii_case("all") {
        return None;
    }
    Some(segment.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn most_specific_prefix_wins() {
        let entries = vec![
            PrefixEntry {
                net: IpNet::from_str("10.0.0.0/8").unwrap(),
                provider: Provider::Aws,
                region: "us-east-1".to_string(),
            },
            PrefixEntry {
                net: IpNet::from_str("10.1.0.0/16").unwrap(),
                provider: Provider::Gcp,
                region: "us-central1".to_string(),
            },
        ];
        let db = CloudDb::from_entries(entries);
        let (provider, region) = db.lookup("10.1.2.3".parse::<IpAddr>().unwrap());
        assert_eq!(provider, Provider::Gcp);
        assert_eq!(region, "us-central1");
    }
}
