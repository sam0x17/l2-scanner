use crate::http::HttpClient;
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::HashSet;

pub const L2BEAT_SUMMARY_URL: &str = "https://l2beat.com/api/scaling/summary";

#[derive(Debug, Clone)]
pub struct Project {
    pub slug: String,
    pub name: String,
}

pub async fn fetch_projects(http: &HttpClient) -> Result<Vec<Project>> {
    let bytes = http.fetch_bytes(L2BEAT_SUMMARY_URL).await?;
    let value: Value = serde_json::from_slice(&bytes).context("parse l2beat summary")?;
    let mut projects = extract_projects(&value);
    projects.sort_by(|a, b| a.slug.cmp(&b.slug));
    let mut seen = HashSet::new();
    projects.retain(|p| seen.insert(p.slug.clone()));
    Ok(projects)
}

fn extract_projects(value: &Value) -> Vec<Project> {
    if let Some(arr) = value.get("projects").and_then(|v| v.as_array()) {
        return extract_from_array(arr);
    }
    if let Some(map) = value.get("projects").and_then(|v| v.as_object()) {
        return extract_from_object(map.values());
    }
    if let Some(arr) = value.get("data").and_then(|v| v.as_array()) {
        return extract_from_array(arr);
    }
    if let Some(map) = value.get("data").and_then(|v| v.as_object()) {
        return extract_from_object(map.values());
    }
    let mut found = Vec::new();
    find_project_nodes(value, &mut found);
    found
}

fn find_project_nodes(value: &Value, out: &mut Vec<Project>) {
    match value {
        Value::Array(arr) => {
            let extracted = extract_from_array(arr);
            if !extracted.is_empty() {
                out.extend(extracted);
            } else {
                for v in arr {
                    find_project_nodes(v, out);
                }
            }
        }
        Value::Object(map) => {
            let extracted = extract_from_object(map.values());
            if !extracted.is_empty() {
                out.extend(extracted);
            }
            for v in map.values() {
                find_project_nodes(v, out);
            }
        }
        _ => {}
    }
}

fn extract_from_array(arr: &[Value]) -> Vec<Project> {
    let mut projects = Vec::new();
    for item in arr {
        if let Value::Object(map) = item {
            let slug = map
                .get("slug")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if slug.is_empty() {
                continue;
            }
            let name = map
                .get("name")
                .and_then(|v| v.as_str())
                .or_else(|| map.get("displayName").and_then(|v| v.as_str()))
                .or_else(|| map.get("shortName").and_then(|v| v.as_str()))
                .unwrap_or(&slug)
                .trim()
                .to_string();
            projects.push(Project { slug, name });
        }
    }
    projects
}

fn extract_from_object<'a>(values: impl Iterator<Item = &'a Value>) -> Vec<Project> {
    let mut projects = Vec::new();
    for item in values {
        if let Value::Object(map) = item {
            if let Some(project) = extract_from_map(map) {
                projects.push(project);
            }
        }
    }
    projects
}

fn extract_from_map(map: &serde_json::Map<String, Value>) -> Option<Project> {
    let slug = map
        .get("slug")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if slug.is_empty() {
        return None;
    }
    let name = map
        .get("name")
        .and_then(|v| v.as_str())
        .or_else(|| map.get("displayName").and_then(|v| v.as_str()))
        .or_else(|| map.get("shortName").and_then(|v| v.as_str()))
        .unwrap_or(&slug)
        .trim()
        .to_string();
    Some(Project { slug, name })
}
