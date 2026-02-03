use anyhow::{Context, Result};
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::timeout;
use trust_dns_resolver::config::{ResolverConfig, ResolverOpts};
use trust_dns_resolver::TokioAsyncResolver;

#[derive(Clone)]
pub struct Resolver {
    resolver: TokioAsyncResolver,
    timeout: Duration,
}

impl Resolver {
    pub async fn new(timeout: Duration) -> Result<Self> {
        let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());
        Ok(Self { resolver, timeout })
    }

    pub async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>> {
        let lookup = timeout(self.timeout, self.resolver.lookup_ip(host))
            .await
            .context("dns timeout")??;
        Ok(lookup.iter().collect())
    }

    pub async fn reverse_lookup(&self, ip: IpAddr) -> Result<Option<String>> {
        let result = timeout(self.timeout, self.resolver.reverse_lookup(ip)).await;
        let lookup = match result {
            Ok(Ok(lookup)) => lookup,
            _ => return Ok(None),
        };
        let name = lookup.iter().next().map(|n| n.to_utf8());
        Ok(name)
    }
}
