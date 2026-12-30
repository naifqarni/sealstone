//! File contents: split into chunks, each padded and encrypted on its own.
//!
//! Each file version has its own random key. A chunk's position and the
//! number of chunks are bound into its encryption, so the server can't
//! reorder, drop, swap or truncate chunks without the download failing; the
//! whole file is then checked against the SHA-256 in the signed entry.
//! Padding (Padmé) hides exact sizes: at most 12% overhead, leaking
//! O(log log n) bits of the size instead of O(log n).

use crate::Error;
use crate::crypto::{self, Hash, SecretKey};
use crate::space::{ChunkRef, FileVersion};

pub const CHUNK_SIZE: usize = 4 << 20;
/// Largest encrypted chunk the server should accept.
pub const MAX_BLOB_BYTES: usize = padme(CHUNK_SIZE + 1) + crypto::NONCE_LEN + crypto::TAG_LEN;

/// Padmé padded length (Nikitin et al., PETS 2019).
pub const fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros(); // floor(log2 len)
    let s = u32::BITS - e.leading_zeros(); // floor(log2 e) + 1
    let last_bits = e - s;
    let mask = (1usize << last_bits) - 1;
    (len + mask) & !mask
}

fn pad(data: &[u8]) -> Vec<u8> {
    let target = padme(data.len() + 1);
    let mut v = Vec::with_capacity(target);
    v.extend_from_slice(data);
    v.push(0x80);
    v.resize(target, 0);
    v
}

fn unpad(mut v: Vec<u8>) -> Result<Vec<u8>, Error> {
    while let Some(&0) = v.last() {
        v.pop();
    }
    if v.pop() != Some(0x80) {
        return Err(Error::Malformed("chunk padding"));
    }
    Ok(v)
}

fn chunk_key(file_key: &SecretKey) -> SecretKey {
    file_key.derive("sealstone/v1/chunk", &[])
}

fn chunk_aad(index: u32, count: u32) -> Hash {
    crypto::sha256_parts(
        "sealstone/v1/chunk-aad",
        &[&index.to_be_bytes(), &count.to_be_bytes()],
    )
}

/// Number of chunks for a file of `size` bytes (an empty file has none).
pub fn chunk_count(size: u64) -> Result<u32, Error> {
    let n = size.div_ceil(CHUNK_SIZE as u64);
    u32::try_from(n).map_err(|_| Error::Invalid("file too large"))
}

/// Encrypts a file chunk by chunk, so large files never sit in memory whole.
pub struct Encryptor {
    key: SecretKey,
    size: u64,
    count: u32,
    next: u32,
    hasher: Sha256Stream,
    chunks: Vec<ChunkRef>,
}

impl Encryptor {
    pub fn new(size: u64) -> Result<Self, Error> {
        Ok(Encryptor {
            key: SecretKey::generate(),
            size,
            count: chunk_count(size)?,
            next: 0,
            hasher: Sha256Stream::new(),
            chunks: Vec::new(),
        })
    }

    pub fn chunk_count(&self) -> u32 {
        self.count
    }

    /// Encrypts the next chunk. Every chunk but the last must be exactly
    /// [`CHUNK_SIZE`] bytes. Returns the blob id and the bytes to upload.
    pub fn next_chunk(&mut self, data: &[u8]) -> Result<(Hash, Vec<u8>), Error> {
        if self.next >= self.count {
            return Err(Error::Invalid("more chunks than the file size allows"));
        }
        let is_last = self.next + 1 == self.count;
        let expected = if is_last {
            (self.size - u64::from(self.next) * CHUNK_SIZE as u64) as usize
        } else {
            CHUNK_SIZE
        };
        if data.len() != expected {
            return Err(Error::Invalid("chunk has the wrong length"));
        }
        self.hasher.update(data);
        let ct = crypto::seal(
            &chunk_key(&self.key),
            &pad(data),
            &chunk_aad(self.next, self.count),
        );
        let id = crypto::sha256(&ct);
        self.chunks.push(ChunkRef {
            blob: id,
            size: data.len() as u32,
        });
        self.next += 1;
        Ok((id, ct))
    }

    /// Finishes once every chunk is done; the result goes into a `PutFile` op.
    pub fn finish(self, mime: &str, modified: u64) -> Result<FileVersion, Error> {
        if self.next != self.count {
            return Err(Error::Invalid("not all chunks were encrypted"));
        }
        Ok(FileVersion {
            size: self.size,
            mime: mime.to_string(),
            modified,
            chunks: self.chunks,
            key: *self.key.as_bytes(),
            sha256: self.hasher.finish(),
        })
    }
}

/// Decrypts a file version chunk by chunk, in order, checking everything.
pub struct Decryptor<'a> {
    version: &'a FileVersion,
    key: SecretKey,
    next: u32,
    hasher: Sha256Stream,
}

impl<'a> Decryptor<'a> {
    pub fn new(version: &'a FileVersion) -> Result<Self, Error> {
        crate::space::check_version(version)?;
        if chunk_count(version.size)? as usize != version.chunks.len() {
            return Err(Error::Invalid("wrong number of chunks for the file size"));
        }
        Ok(Decryptor {
            version,
            key: SecretKey::from_bytes(version.key),
            next: 0,
            hasher: Sha256Stream::new(),
        })
    }

    /// The blob to fetch next, or None when done.
    pub fn next_blob(&self) -> Option<Hash> {
        self.version.chunks.get(self.next as usize).map(|c| c.blob)
    }

    pub fn next_chunk(&mut self, blob: &[u8]) -> Result<Vec<u8>, Error> {
        let c = self
            .version
            .chunks
            .get(self.next as usize)
            .ok_or(Error::Invalid("no more chunks"))?;
        if crypto::sha256(blob) != c.blob {
            return Err(Error::Decrypt);
        }
        let count = self.version.chunks.len() as u32;
        let data = unpad(crypto::open(
            &chunk_key(&self.key),
            blob,
            &chunk_aad(self.next, count),
        )?)?;
        if data.len() != c.size as usize {
            return Err(Error::Decrypt);
        }
        self.hasher.update(&data);
        self.next += 1;
        Ok(data)
    }

    /// Call after the last chunk: checks the whole file's hash.
    pub fn finish(self) -> Result<(), Error> {
        if self.next as usize != self.version.chunks.len() {
            return Err(Error::Invalid("download incomplete"));
        }
        if !crypto::ct_eq(&self.hasher.finish(), &self.version.sha256) {
            return Err(Error::Decrypt);
        }
        Ok(())
    }
}

/// Incremental SHA-256 built on libcrux's one-shot function would need the
/// whole file in memory, so this hashes a chain of chunk hashes instead:
/// H(H(c0) || H(c1) || ...). It is collision resistant if SHA-256 is.
struct Sha256Stream {
    acc: Vec<u8>,
}

impl Sha256Stream {
    fn new() -> Self {
        Sha256Stream { acc: Vec::new() }
    }
    fn update(&mut self, data: &[u8]) {
        self.acc.extend_from_slice(&crypto::sha256(data));
    }
    fn finish(&self) -> Hash {
        crypto::sha256_parts("sealstone/v1/file-hash", &[&self.acc])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(size: usize) {
        let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let mut enc = Encryptor::new(size as u64).unwrap();
        let mut blobs = Vec::new();
        for part in data.chunks(CHUNK_SIZE) {
            blobs.push(enc.next_chunk(part).unwrap());
        }
        let v = enc.finish("application/octet-stream", 0).unwrap();
        let mut dec = Decryptor::new(&v).unwrap();
        let mut out = Vec::new();
        for (id, b) in &blobs {
            assert_eq!(dec.next_blob(), Some(*id));
            out.extend(dec.next_chunk(b).unwrap());
        }
        dec.finish().unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn sizes() {
        for s in [
            0,
            1,
            2,
            100,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            2 * CHUNK_SIZE + 17,
        ] {
            roundtrip(s);
        }
    }

    #[test]
    fn reorder_and_truncate_fail() {
        let data = vec![7u8; 2 * CHUNK_SIZE + 5];
        let mut enc = Encryptor::new(data.len() as u64).unwrap();
        let blobs: Vec<_> = data
            .chunks(CHUNK_SIZE)
            .map(|p| enc.next_chunk(p).unwrap())
            .collect();
        let v = enc.finish("x", 0).unwrap();
        // Swapped chunks (even with ids swapped to match).
        let mut v2 = v.clone();
        v2.chunks.swap(0, 1);
        let mut dec = Decryptor::new(&v2).unwrap();
        assert!(dec.next_chunk(&blobs[1].1).is_err());
        // Truncated list.
        let mut v3 = v.clone();
        v3.chunks.pop();
        assert!(Decryptor::new(&v3).is_err());
        // Wrong blob bytes.
        let mut dec = Decryptor::new(&v).unwrap();
        assert!(dec.next_chunk(&blobs[1].1).is_err());
        // Finishing early.
        let mut dec = Decryptor::new(&v).unwrap();
        dec.next_chunk(&blobs[0].1).unwrap();
        assert!(dec.finish().is_err());
    }

    #[test]
    fn padme_bounds() {
        for l in [1usize, 2, 3, 9, 100, 1000, 65537, CHUNK_SIZE + 1] {
            let p = padme(l);
            assert!(p >= l && p as f64 <= l as f64 * 1.12 + 2.0, "{l} -> {p}");
        }
        assert!(MAX_BLOB_BYTES < CHUNK_SIZE + CHUNK_SIZE / 8);
    }
}
