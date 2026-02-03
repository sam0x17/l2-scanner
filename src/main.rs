use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use directories::BaseDirs;
use futures::stream::{self, FuturesUnordered, StreamExt};
use l2_scanner::cache::Cache;
use l2_scanner::chainlist::{self, ChainRegistry};
use l2_scanner::cloud::{CloudDb, Provider};
use l2_scanner::cluster::cluster_endpoints;
use l2_scanner::http::HttpClient;
use l2_scanner::ip_utils::{derive_prefixes, ip_family};
use l2_scanner::registry::l2beat::{self, Project};
use l2_scanner::report::{Endpoint, ProjectReport, ScoreIpsReport};
use l2_scanner::resolve::Resolver;
use l2_scanner::score::{compute_metrics, compute_scores};
use l2_scanner::scrape::l2beat_project;
use l2_scanner::tls;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;
use url::Url;

fn init_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[derive(Parser)]
#[command(name = "l2-scanner")]
#[command(about = "Estimate operational centralization of Ethereum L2 ecosystems")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Scan {
        #[arg(long = "only")]
        only: Vec<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long = "max-rpcs", default_value = "5")]
        max_rpcs: usize,
        #[arg(long, default_value = "16")]
        concurrency: usize,
        #[arg(long = "timeout-ms", default_value = "5000")]
        timeout_ms: u64,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "ndjson")]
        format: OutputFormat,
        #[arg(long, default_value_t = false)]
        summary: bool,
        #[arg(long, default_value = "10")]
        summary_bottom: usize,
        #[arg(long, default_value_t = false)]
        summary_only: bool,
        #[arg(long = "no-tls", default_value_t = false)]
        no_tls: bool,
        #[arg(long = "no-verify-rpcs", default_value_t = false)]
        no_verify_rpcs: bool,
        #[arg(long = "cache-dir")]
        cache_dir: Option<PathBuf>,
    },
    ScoreIps {
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

#[derive(ValueEnum, Clone, Copy)]
enum OutputFormat {
    Json,
    Ndjson,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    init_crypto_provider();

    let cli = Cli::parse();
    match cli.command.unwrap_or_else(default_command) {
        Commands::Scan {
            only,
            limit,
            max_rpcs,
            concurrency,
            timeout_ms,
            out,
            format,
            summary,
            summary_bottom,
            summary_only,
            no_tls,
            no_verify_rpcs,
            cache_dir,
        } => {
            let opts = ScanOptions {
                only,
                limit,
                max_rpcs,
                concurrency,
                timeout_ms,
                out,
                format,
                summary,
                summary_bottom,
                summary_only,
                no_tls,
                no_verify_rpcs,
                cache_dir,
            };
            run_scan(opts).await?;
        }
        Commands::ScoreIps { file } => {
            run_score_ips(file).await?;
        }
    }

    Ok(())
}

fn default_command() -> Commands {
    Commands::Scan {
        only: Vec::new(),
        limit: None,
        max_rpcs: 5,
        concurrency: 16,
        timeout_ms: 5000,
        out: None,
        format: OutputFormat::Ndjson,
        summary: true,
        summary_bottom: 10,
        summary_only: true,
        no_tls: false,
        no_verify_rpcs: false,
        cache_dir: None,
    }
}

struct ScanOptions {
    only: Vec<String>,
    limit: Option<usize>,
    max_rpcs: usize,
    concurrency: usize,
    timeout_ms: u64,
    out: Option<PathBuf>,
    format: OutputFormat,
    summary: bool,
    summary_bottom: usize,
    summary_only: bool,
    no_tls: bool,
    no_verify_rpcs: bool,
    cache_dir: Option<PathBuf>,
}

struct RpcTarget {
    url: String,
    host: String,
    port: u16,
    scheme: String,
}

async fn run_scan(opts: ScanOptions) -> Result<()> {
    let mut opts = opts;
    if opts.concurrency == 0 {
        opts.concurrency = 1;
    }
    let cache_dir = match opts.cache_dir.clone() {
        Some(dir) => dir,
        None => {
            let base = BaseDirs::new().context("locate base dirs")?;
            base.cache_dir().join("l2-scanner")
        }
    };
    let cache = Cache::new(cache_dir)?;
    let timeout = Duration::from_millis(opts.timeout_ms);
    let http = HttpClient::new(cache.clone(), timeout, 2)?;
    let resolver = Resolver::new(timeout).await?;

    let (cloud_db, cloud_warnings) = CloudDb::load(&http).await?;
    let cloud_db = Arc::new(cloud_db);
    let mut global_notes = cloud_warnings;
    global_notes.push("scores reflect RPC endpoint infrastructure, not validator/sequencer decentralization".to_string());
    let chainlist_entries = match chainlist::fetch_chainlist(&http).await {
        Ok(list) => list,
        Err(err) => {
            warn!("chainlist fetch failed: {}", err);
            global_notes.push(format!("chainlist fetch failed: {err}"));
            Vec::new()
        }
    };
    let defillama_entries = match chainlist::fetch_defillama_chainlist(&http).await {
        Ok(list) => list,
        Err(err) => {
            warn!("defillama chainlist fetch failed: {}", err);
            global_notes.push(format!("defillama chainlist fetch failed: {err}"));
            Vec::new()
        }
    };
    let chain_registry = ChainRegistry::new([chainlist_entries, defillama_entries].concat());

    let mut projects = l2beat::fetch_projects(&http).await.unwrap_or_default();
    if !opts.only.is_empty() {
        let only: HashSet<String> = opts.only.iter().cloned().collect();
        projects.retain(|p| only.contains(&p.slug));
    }
    if let Some(limit) = opts.limit {
        projects.truncate(limit);
    }

    let mut reports = Vec::new();
    for project in projects {
        let report = scan_project(
            &project,
            &http,
            &resolver,
            cloud_db.clone(),
            &global_notes,
            &chain_registry,
            &opts,
        )
        .await;
        reports.push(report);
    }

    reports.sort_by(|a, b| {
        match (a.scores.unscored, b.scores.unscored) {
            (true, false) => std::cmp::Ordering::Greater,
            (false, true) => std::cmp::Ordering::Less,
            _ => b
                .scores
                .centralization_score
                .cmp(&a.scores.centralization_score)
                .then_with(|| a.slug.cmp(&b.slug)),
        }
    });

    if opts.out.is_some() {
        write_reports(&reports, opts.format, opts.out.clone())?;
    } else if !opts.summary_only {
        write_reports(&reports, opts.format, None)?;
    }
    if opts.summary {
        let mut handle: Box<dyn Write> = if opts.summary_only || opts.out.is_some() {
            Box::new(io::stdout())
        } else {
            Box::new(io::stderr())
        };
        write_summary(&reports, opts.summary_bottom, &mut handle)?;
    }
    Ok(())
}

fn write_summary(reports: &[ProjectReport], bottom: usize, writer: &mut dyn Write) -> io::Result<()> {
    for report in reports {
        writeln!(writer, "{}", format_summary_line(report))?;
    }
    if bottom > 0 {
        writeln!(writer)?;
        let count = bottom.min(reports.len());
        writeln!(writer, "bottom {}:", count)?;
        for report in reports.iter().skip(reports.len().saturating_sub(count)) {
            writeln!(writer, "{}", format_summary_line(report))?;
        }
    }
    Ok(())
}

fn format_summary_line(report: &ProjectReport) -> String {
    let score = report.scores.centralization_score;
    let conf = report.confidence.value;
    let n = report.metrics.n;
    let unscored = if report.scores.unscored { "True" } else { "False" };
    let name = report.name.as_deref().unwrap_or("").trim();
    if name.is_empty() {
        format!(
            "{:3} conf={:3} n={:2} unscored={} {}",
            score, conf, n, unscored, report.slug
        )
    } else {
        format!(
            "{:3} conf={:3} n={:2} unscored={} {} {}",
            score, conf, n, unscored, report.slug, name
        )
    }
}

async fn scan_project(
    project: &Project,
    http: &HttpClient,
    resolver: &Resolver,
    cloud_db: Arc<CloudDb>,
    global_notes: &[String],
    chain_registry: &ChainRegistry,
    opts: &ScanOptions,
) -> ProjectReport {
    let mut notes = global_notes.to_vec();
    let chain_id = match l2beat_project::fetch_chain_id(http, &project.slug).await {
        Ok(Some(id)) => Some(id),
        Ok(None) => {
            notes.push("chain id not found".to_string());
            None
        }
        Err(err) => {
            notes.push(format!("chain id fetch failed: {err}"));
            None
        }
    };

    let mut endpoints: Vec<Endpoint> = Vec::new();
    if let Some(chain_id) = chain_id {
        let candidate_limit = if opts.no_verify_rpcs {
            opts.max_rpcs
        } else {
            (opts.max_rpcs * 5).min(50)
        };
        let rpcs = chain_registry.lookup_rpcs(chain_id, candidate_limit);
        let mut filtered = Vec::new();
        for url in rpcs {
            match Url::parse(&url) {
                Ok(parsed) => {
                    let scheme = parsed.scheme();
                    if scheme == "http" || scheme == "https" {
                        filtered.push(url);
                    } else {
                        notes.push(format!("unsupported rpc scheme: {url}"));
                    }
                }
                Err(err) => notes.push(format!("rpc url parse failed ({url}): {err}")),
            }
        }
        let mut rpcs = filtered;
        if !opts.no_verify_rpcs && !rpcs.is_empty() {
            let (verified, verify_notes) = verify_rpcs(
                http,
                chain_id,
                rpcs.clone(),
                opts.max_rpcs,
                Duration::from_millis(opts.timeout_ms),
                opts.concurrency,
            )
            .await;
            notes.extend(verify_notes);
            rpcs = verified;
        } else {
            rpcs.truncate(opts.max_rpcs);
        }
        if rpcs.is_empty() {
            notes.push("no rpc urls found".to_string());
        }
        let mut targets = Vec::new();
        for url in rpcs {
            match parse_rpc_url(&url) {
                Ok(target) => targets.push(target),
                Err(err) => notes.push(format!("rpc url parse failed ({url}): {err}")),
            }
        }

        let mut endpoint_map: HashMap<String, Endpoint> = HashMap::new();
        let stream = stream::iter(targets.into_iter().map(|target| {
            let resolver = resolver.clone();
            async move {
                let ips = resolver.resolve_host(&target.host).await;
                (target, ips)
            }
        }))
        .buffer_unordered(opts.concurrency);

        tokio::pin!(stream);
        while let Some((target, result)) = stream.next().await {
            match result {
                Ok(ips) => {
                    for ip in ips {
                        let key = ip.to_string();
                        let entry = endpoint_map.entry(key.clone()).or_insert_with(|| Endpoint {
                            ip: key.clone(),
                            port: target.port,
                            host: target.host.clone(),
                            url: target.url.clone(),
                            source_kind: "rpc_url".to_string(),
                            source_urls: vec![target.url.clone()],
                            provider: Provider::Unknown,
                            region: "unknown".to_string(),
                            ptr: None,
                            tls_leaf_sha256: None,
                            ip_family: ip_family(&ip).to_string(),
                            derived_prefixes: derive_prefixes(&ip),
                            has_https_source: target.scheme == "https",
                            tls_host: if target.scheme == "https" { Some(target.host.clone()) } else { None },
                            tls_port: if target.scheme == "https" { Some(target.port) } else { None },
                        });
                        if !entry.source_urls.contains(&target.url) {
                            entry.source_urls.push(target.url.clone());
                        }
                        if target.scheme == "https" {
                            entry.has_https_source = true;
                            if entry.tls_host.is_none() {
                                entry.tls_host = Some(target.host.clone());
                            }
                            if entry.tls_port.is_none() {
                                entry.tls_port = Some(target.port);
                            }
                        }
                    }
                }
                Err(err) => {
                    notes.push(format!("dns resolve failed for {}: {err}", target.host));
                }
            }
        }

        endpoints = endpoint_map.into_values().collect();

        let stream = stream::iter(endpoints.into_iter().map(|mut endpoint| {
            let resolver = resolver.clone();
            let cloud_db = cloud_db.clone();
            let no_tls = opts.no_tls;
            let timeout = Duration::from_millis(opts.timeout_ms);
            async move {
                let mut local_notes = Vec::new();
                if let Ok(ip) = endpoint.ip.parse::<IpAddr>() {
                    let (provider, region) = cloud_db.lookup(ip);
                    endpoint.provider = provider;
                    endpoint.region = region;
                    match resolver.reverse_lookup(ip).await {
                        Ok(ptr) => endpoint.ptr = ptr,
                        Err(err) => local_notes.push(format!("ptr lookup failed for {}: {err}", endpoint.ip)),
                    }
                }
                if !no_tls && endpoint.has_https_source {
                    if let Some(host) = endpoint.tls_host.clone() {
                        let port = endpoint.tls_port.unwrap_or(endpoint.port);
                        match tls::fetch_tls_fingerprint(&host, port, timeout).await {
                            Ok(hash) => endpoint.tls_leaf_sha256 = Some(hash),
                            Err(err) => local_notes.push(format!("tls fingerprint failed for {}:{}: {err}", host, port)),
                        }
                    }
                }
                (endpoint, local_notes)
            }
        }))
        .buffer_unordered(opts.concurrency);

        tokio::pin!(stream);
        let mut enriched = Vec::new();
        while let Some((endpoint, local_notes)) = stream.next().await {
            notes.extend(local_notes);
            enriched.push(endpoint);
        }
        endpoints = enriched;
        endpoints.sort_by(|a, b| a.ip.cmp(&b.ip));
        for endpoint in &mut endpoints {
            endpoint.source_urls.sort();
            endpoint.source_urls.dedup();
        }
    }

    let clusters = cluster_endpoints(&endpoints);
    let metrics = compute_metrics(&endpoints, clusters.k);
    let (scores, confidence) = compute_scores(&endpoints, clusters.k, &metrics);

    notes.sort();
    notes.dedup();

    ProjectReport {
        slug: project.slug.clone(),
        name: Some(project.name.clone()),
        chain_id,
        endpoints,
        clusters,
        metrics,
        scores,
        confidence,
        notes,
    }
}

fn parse_rpc_url(url: &str) -> Result<RpcTarget> {
    let parsed = Url::parse(url).context("parse url")?;
    let scheme = parsed.scheme().to_string();
    if scheme != "https" && scheme != "http" {
        return Err(anyhow::anyhow!("unsupported scheme"));
    }
    let host = parsed.host_str().ok_or_else(|| anyhow::anyhow!("missing host"))?;
    let port = parsed.port_or_known_default().ok_or_else(|| anyhow::anyhow!("unknown port"))?;
    Ok(RpcTarget {
        url: url.to_string(),
        host: host.to_string(),
        port,
        scheme,
    })
}

async fn verify_rpcs(
    http: &HttpClient,
    chain_id: u64,
    candidates: Vec<String>,
    max_rpcs: usize,
    timeout: Duration,
    concurrency: usize,
) -> (Vec<String>, Vec<String>) {
    let mut notes = Vec::new();
    let mut valid: Vec<(usize, String)> = Vec::new();
    let mut inflight: FuturesUnordered<_> = FuturesUnordered::new();
    let mut iter = candidates.into_iter().enumerate();
    let client = http.client().clone();

    loop {
        while inflight.len() < concurrency {
            match iter.next() {
                Some((idx, url)) => {
                    let client = client.clone();
                    inflight.push(async move {
                        let result = check_rpc_chain_id(client, &url, chain_id, timeout).await;
                        (idx, url, result)
                    });
                }
                None => break,
            }
        }
        match inflight.next().await {
            Some((idx, url, Ok(true))) => {
                valid.push((idx, url));
                if valid.len() >= max_rpcs {
                    break;
                }
            }
            Some((_idx, url, Ok(false))) => {
                notes.push(format!("rpc chain id mismatch: {url}"));
            }
            Some((_idx, url, Err(err))) => {
                notes.push(format!("rpc verify failed for {url}: {err}"));
            }
            None => break,
        }
        if inflight.is_empty() && valid.len() >= max_rpcs {
            break;
        }
    }

    valid.sort_by_key(|(idx, _)| *idx);
    let urls = valid.into_iter().map(|(_, url)| url).collect();
    (urls, notes)
}

async fn check_rpc_chain_id(
    client: reqwest::Client,
    url: &str,
    chain_id: u64,
    timeout: Duration,
) -> Result<bool> {
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_chainId",
        "params": []
    });
    let resp = client.post(url).timeout(timeout).json(&payload).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow::anyhow!("http {}", resp.status()));
    }
    let value: serde_json::Value = resp.json().await?;
    let result = value.get("result");
    let chain_hex = match result {
        Some(v) if v.is_string() => v.as_str().unwrap_or(""),
        Some(v) if v.is_u64() => return Ok(v.as_u64().unwrap_or(0) == chain_id),
        _ => "",
    };
    if chain_hex.is_empty() {
        return Err(anyhow::anyhow!("missing result"));
    }
    let trimmed = chain_hex.trim_start_matches("0x");
    let parsed = u64::from_str_radix(trimmed, 16)
        .map_err(|_| anyhow::anyhow!("invalid chain id"))?;
    Ok(parsed == chain_id)
}

fn write_reports(reports: &[ProjectReport], format: OutputFormat, out: Option<PathBuf>) -> Result<()> {
    let mut writer: Box<dyn Write> = match out {
        Some(path) => Box::new(File::create(path)?),
        None => Box::new(io::stdout()),
    };
    match format {
        OutputFormat::Ndjson => {
            for report in reports {
                let line = serde_json::to_string(report)?;
                writeln!(writer, "{}", line)?;
            }
        }
        OutputFormat::Json => {
            let data = serde_json::to_string(reports)?;
            writer.write_all(data.as_bytes())?;
        }
    }
    Ok(())
}

async fn run_score_ips(file: Option<PathBuf>) -> Result<()> {
    let mut input = String::new();
    match file {
        Some(path) => {
            let mut file = File::open(path)?;
            file.read_to_string(&mut input)?;
        }
        None => {
            io::stdin().read_to_string(&mut input)?;
        }
    }

    let mut notes = Vec::new();
    let mut ips = Vec::new();
    for token in input
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|t| !t.is_empty())
    {
        match token.parse::<IpAddr>() {
            Ok(ip) => ips.push(ip),
            Err(_) => notes.push(format!("invalid ip: {token}")),
        }
    }
    let mut seen = HashSet::new();
    ips.retain(|ip| seen.insert(ip.to_string()));

    let base = BaseDirs::new().context("locate base dirs")?;
    let cache_dir = base.cache_dir().join("l2-scanner");
    let cache = Cache::new(cache_dir)?;
    let timeout = Duration::from_millis(5000);
    let http = HttpClient::new(cache.clone(), timeout, 1)?;
    let resolver = Resolver::new(timeout).await?;
    let (cloud_db, cloud_warnings) = CloudDb::load(&http).await?;
    notes.extend(cloud_warnings);

    let mut endpoints = Vec::new();
    for ip in ips {
        let prefixes = derive_prefixes(&ip);
        let (provider, region) = cloud_db.lookup(ip);
        let ptr = resolver.reverse_lookup(ip).await.unwrap_or(None);
        endpoints.push(Endpoint {
            ip: ip.to_string(),
            port: 0,
            host: "".to_string(),
            url: "".to_string(),
            source_kind: "input_ip".to_string(),
            source_urls: Vec::new(),
            provider,
            region,
            ptr,
            tls_leaf_sha256: None,
            ip_family: ip_family(&ip).to_string(),
            derived_prefixes: prefixes,
            has_https_source: false,
            tls_host: None,
            tls_port: None,
        });
    }

    endpoints.sort_by(|a, b| a.ip.cmp(&b.ip));
    notes.sort();
    notes.dedup();
    let clusters = cluster_endpoints(&endpoints);
    let metrics = compute_metrics(&endpoints, clusters.k);
    let (scores, confidence) = compute_scores(&endpoints, clusters.k, &metrics);

    let report = ScoreIpsReport {
        endpoints,
        clusters,
        metrics,
        scores,
        confidence,
        notes,
    };

    let output = serde_json::to_string(&report)?;
    println!("{}", output);

    Ok(())
}
