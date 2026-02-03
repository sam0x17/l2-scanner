use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use std::time::Instant;
use time::OffsetDateTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheMeta {
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub fetched_at: String,
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub bytes: Vec<u8>,
    pub meta: CacheMeta,
}

#[derive(Debug, Clone)]
pub struct Cache {
    dir: PathBuf,
}

impl Cache {
    pub fn new(dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&dir).context("create cache dir")?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn load(&self, url: &str) -> Result<Option<CacheEntry>> {
        let (data_path, meta_path, _) = self.paths(url);
        if !data_path.exists() || !meta_path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&data_path).context("read cache data")?;
        let meta_bytes = fs::read(&meta_path).context("read cache meta")?;
        let meta: CacheMeta = serde_json::from_slice(&meta_bytes).context("parse cache meta")?;
        Ok(Some(CacheEntry { bytes, meta }))
    }

    pub fn store(&self, url: &str, bytes: &[u8], etag: Option<String>, last_modified: Option<String>) -> Result<()> {
        let (data_path, meta_path, lock_path) = self.paths(url);
        self.acquire_lock(&lock_path)?;
        let result = (|| {
            let temp_data = data_path.with_extension("tmp");
            let temp_meta = meta_path.with_extension("tmp");
            {
                let mut file = fs::File::create(&temp_data).context("create temp data")?;
                file.write_all(bytes).context("write temp data")?;
                file.sync_all().ok();
            }
            let meta = CacheMeta {
                url: url.to_string(),
                etag,
                last_modified,
                fetched_at: OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?,
            };
            let meta_bytes = serde_json::to_vec(&meta).context("serialize cache meta")?;
            {
                let mut file = fs::File::create(&temp_meta).context("create temp meta")?;
                file.write_all(&meta_bytes).context("write temp meta")?;
                file.sync_all().ok();
            }
            fs::rename(&temp_data, &data_path).context("rename cache data")?;
            fs::rename(&temp_meta, &meta_path).context("rename cache meta")?;
            Ok(())
        })();
        self.release_lock(&lock_path);
        result
    }

    fn paths(&self, url: &str) -> (PathBuf, PathBuf, PathBuf) {
        let key = self.hash_url(url);
        let data_path = self.dir.join(format!("{}.bin", key));
        let meta_path = self.dir.join(format!("{}.json", key));
        let lock_path = self.dir.join(format!("{}.lock", key));
        (data_path, meta_path, lock_path)
    }

    fn hash_url(&self, url: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(url.as_bytes());
        hex::encode(hasher.finalize())
    }

    fn acquire_lock(&self, path: &Path) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match fs::OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Instant::now() >= deadline {
                        return Err(err).context("cache lock timeout");
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(err) => return Err(err).context("create cache lock"),
            }
        }
    }

    fn release_lock(&self, path: &Path) {
        let _ = fs::remove_file(path);
    }
}
