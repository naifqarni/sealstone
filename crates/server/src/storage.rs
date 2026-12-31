//! Encrypted chunk storage: a local directory or any S3-compatible bucket.
//! Chunks are opaque ciphertext named by their SHA-256; this layer never
//! sees a key.

use std::sync::Arc;

use anyhow::Context;
use bytes::Bytes;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};

#[derive(Clone)]
pub struct BlobStore {
    inner: Arc<dyn ObjectStore>,
    prefix: String,
}

impl BlobStore {
    pub fn from_config(spec: &str) -> anyhow::Result<Self> {
        if let Some(rest) = spec.strip_prefix("s3://") {
            let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
            if bucket.is_empty() {
                anyhow::bail!("SEALSTONE_STORAGE: s3://bucket[/prefix]");
            }
            let s3 = object_store::aws::AmazonS3Builder::from_env()
                .with_bucket_name(bucket)
                .build()
                .context("S3 storage (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION, AWS_ENDPOINT)")?;
            Ok(BlobStore { inner: Arc::new(s3), prefix: prefix.trim_matches('/').to_string() })
        } else {
            std::fs::create_dir_all(spec).with_context(|| format!("creating {spec}"))?;
            let fs = object_store::local::LocalFileSystem::new_with_prefix(spec)?;
            Ok(BlobStore { inner: Arc::new(fs), prefix: String::new() })
        }
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        BlobStore { inner: Arc::new(object_store::memory::InMemory::new()), prefix: String::new() }
    }

    fn path(&self, space: &[u8; 32], blob: &[u8; 32]) -> ObjPath {
        // Fan out by the first byte of the blob id so directories stay small on disk.
        let name = format!("v1/{}/{}/{}", hex::encode(space), hex::encode(&blob[..1]), hex::encode(blob));
        if self.prefix.is_empty() { ObjPath::from(name) } else { ObjPath::from(format!("{}/{name}", self.prefix)) }
    }

    pub async fn put(&self, space: &[u8; 32], blob: &[u8; 32], data: Bytes) -> anyhow::Result<()> {
        self.inner.put(&self.path(space, blob), data.into()).await?;
        Ok(())
    }

    pub async fn get(&self, space: &[u8; 32], blob: &[u8; 32]) -> anyhow::Result<Option<Bytes>> {
        match self.inner.get(&self.path(space, blob)).await {
            Ok(r) => Ok(Some(r.bytes().await?)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Copies a stored chunk to another space (same bytes, same name).
    pub async fn copy(&self, from: &[u8; 32], to: &[u8; 32], blob: &[u8; 32]) -> anyhow::Result<()> {
        self.inner.copy(&self.path(from, blob), &self.path(to, blob)).await?;
        Ok(())
    }

    pub async fn delete(&self, space: &[u8; 32], blob: &[u8; 32]) -> anyhow::Result<()> {
        match self.inner.delete(&self.path(space, blob)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
