use crate::http::HttpClient;
use anyhow::Result;
use regex::Regex;

pub const L2BEAT_PROJECT_BASE_URL: &str = "https://l2beat.com/scaling/projects";

pub async fn fetch_chain_id(http: &HttpClient, slug: &str) -> Result<Option<u64>> {
    let url = format!("{}/{}", L2BEAT_PROJECT_BASE_URL, slug);
    let html = http.fetch_text(&url).await?;
    Ok(parse_chain_id(&html))
}

pub fn parse_chain_id(html: &str) -> Option<u64> {
    let re = Regex::new(r"(?i)Chain\s*ID[^0-9]{0,12}(\d{1,10})").ok()?;
    let caps = re.captures(html)?;
    let value = caps.get(1)?.as_str();
    value.parse::<u64>().ok()
}
