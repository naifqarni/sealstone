//! File contents: split into chunks, each padded and encrypted on its own.
//!
//! Each file version has its own random key. A chunk's position and the
//! number of chunks are bound into its encryption, so the server can't
//! reorder, drop, swap or truncate chunks without the download failing; the
//! whole file is then checked against the SHA-256 in the signed entry.
//!
//! Sizes: the server sees only [`padded_size`] of a file, never its exact
//! size. The whole file (not each chunk) is rounded up with Padmé, with a
//! floor of [`MIN_PADDED`], and laid out so that the number of blobs and
//! every blob's length follow from the padded size alone: full blobs hold
//! [`CHUNK_SIZE`] bytes, the data comes first, and chunks past the end of
//! the data are padding only (plaintext size 0). Padmé (Nikitin et al.,
//! PETS 2019) adds at most 6.25% above the floor and 3.13% from 64 KiB
//! (about half that on average), and leaks O(log log n) bits of the size
//! instead of O(log n).
//!
//! Files written before this layout padded each chunk on its own (so the
//! chunk count showed the size to 4 MiB); they still open unchanged.

use crate::Error;
use crate::crypto::{self, Hash, SecretKey};
use crate::space::{ChunkRef, FileVersion};

pub const CHUNK_SIZE: usize = 4 << 20;
/// Smallest padded size: every file under 4 KiB looks the same.
pub const MIN_PADDED: u64 = 4 << 10;
/// Largest encrypted chunk the server should accept (the older per-chunk
/// layout's full chunk; the current one's is smaller).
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

/// What the server learns of a file of `size` bytes: its size rounded up
/// with Padmé, at least [`MIN_PADDED`].
pub const fn padded_size(size: u64) -> u64 {
    let p = padme_u64(size);
    if p < MIN_PADDED { MIN_PADDED } else { p }
}

const fn padme_u64(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = u64::BITS - 1 - len.leading_zeros();
    let s = u32::BITS - e.leading_zeros();
    let mask = (1u64 << (e - s)) - 1;
    // No overflow: len is a file size, far below 2^63.
    (len + mask) & !mask
}

/// Number of blobs a file of `size` bytes is stored in (at least one, so
/// even an empty file looks like any other small one).
pub fn padded_chunk_count(size: u64) -> Result<u32, Error> {
    let n = padded_size(size).div_ceil(CHUNK_SIZE as u64).max(1);
    u32::try_from(n).map_err(|_| Error::Invalid("file too large"))
}

/// Plaintext length of blob `index` (before the 0x80 end mark): it
/// depends only on the padded size.
fn padded_chunk_len(size: u64, index: u32) -> usize {
    let p = padded_size(size);
    (p.saturating_sub(u64::from(index) * CHUNK_SIZE as u64)).min(CHUNK_SIZE as u64) as usize
}

/// `data`, the 0x80 end mark, then zeros up to `target` + 1 bytes.
fn pad_to(data: &[u8], target: usize) -> Vec<u8> {
    debug_assert!(data.len() <= target);
    let mut v = Vec::with_capacity(target + 1);
    v.extend_from_slice(data);
    v.push(0x80);
    v.resize(target + 1, 0);
    v
}

#[cfg(test)]
fn pad(data: &[u8]) -> Vec<u8> {
    let target = padme(data.len() + 1);
    let mut v = Vec::with_capacity(target);
    v.extend_from_slice(data);
    v.push(0x80);
    v.resize(target, 0);
    v
}

pub(crate) fn unpad(mut v: Vec<u8>) -> Result<Vec<u8>, Error> {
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
    crypto::sha256_parts("sealstone/v1/chunk-aad", &[&index.to_be_bytes(), &count.to_be_bytes()])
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
        Ok(Encryptor { key: SecretKey::generate(), size, count: padded_chunk_count(size)?, next: 0, hasher: Sha256Stream::new(), chunks: Vec::new() })
    }

    /// Every blob of the file, the padding-only ones included.
    pub fn chunk_count(&self) -> u32 {
        self.count
    }

    /// Chunks that carry file data; [`Encryptor::next_chunk`] takes these.
    pub fn data_chunk_count(&self) -> u32 {
        // chunk_count(size) <= count, so this fits.
        self.size.div_ceil(CHUNK_SIZE as u64) as u32
    }

    /// After every data chunk: the next padding-only blob to upload, or None
    /// once the file is complete.
    pub fn next_padding(&mut self) -> Option<Result<(Hash, Vec<u8>), Error>> {
        if self.next >= self.count {
            return None;
        }
        if self.next < self.data_chunk_count() {
            return Some(Err(Error::Invalid("file data still missing")));
        }
        Some(Ok(self.seal_next(&[])))
    }

    fn seal_next(&mut self, data: &[u8]) -> (Hash, Vec<u8>) {
        let target = padded_chunk_len(self.size, self.next);
        let ct = crypto::seal(&chunk_key(&self.key), &pad_to(data, target), &chunk_aad(self.next, self.count));
        let id = crypto::sha256(&ct);
        self.chunks.push(ChunkRef { blob: id, size: data.len() as u32 });
        self.next += 1;
        (id, ct)
    }

    /// Encrypts the next chunk. Every chunk but the last must be exactly
    /// [`CHUNK_SIZE`] bytes. Returns the blob id and the bytes to upload.
    pub fn next_chunk(&mut self, data: &[u8]) -> Result<(Hash, Vec<u8>), Error> {
        let data_chunks = self.data_chunk_count();
        if self.next >= data_chunks {
            return Err(Error::Invalid("more chunks than the file size allows"));
        }
        let is_last = self.next + 1 == data_chunks;
        let expected = if is_last { (self.size - u64::from(self.next) * CHUNK_SIZE as u64) as usize } else { CHUNK_SIZE };
        if data.len() != expected {
            return Err(Error::Invalid("chunk has the wrong length"));
        }
        self.hasher.update(data);
        Ok(self.seal_next(data))
    }

    /// Finishes once every chunk is done; the result goes into a `PutFile` op.
    pub fn finish(self, mime: &str, modified: u64) -> Result<FileVersion, Error> {
        if self.next != self.count {
            return Err(Error::Invalid("not all chunks were encrypted"));
        }
        Ok(FileVersion { size: self.size, mime: mime.to_string(), modified, chunks: self.chunks, key: *self.key.as_bytes(), sha256: self.hasher.finish() })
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
        Ok(Decryptor { version, key: SecretKey::from_bytes(version.key), next: 0, hasher: Sha256Stream::new() })
    }

    /// The blob to fetch next, or None when done.
    pub fn next_blob(&self) -> Option<Hash> {
        self.version.chunks.get(self.next as usize).map(|c| c.blob)
    }

    pub fn next_chunk(&mut self, blob: &[u8]) -> Result<Vec<u8>, Error> {
        let c = self.version.chunks.get(self.next as usize).ok_or(Error::Invalid("no more chunks"))?;
        if crypto::sha256(blob) != c.blob {
            return Err(Error::Decrypt);
        }
        let count = self.version.chunks.len() as u32;
        let data = unpad(crypto::open(&chunk_key(&self.key), blob, &chunk_aad(self.next, count))?)?;
        if data.len() != c.size as usize {
            return Err(Error::Decrypt);
        }
        // Padding-only chunks add nothing to the file or its hash.
        if !data.is_empty() {
            self.hasher.update(&data);
        }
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

    fn encrypt(data: &[u8]) -> (FileVersion, Vec<(Hash, Vec<u8>)>) {
        let mut enc = Encryptor::new(data.len() as u64).unwrap();
        let mut blobs = Vec::new();
        for part in data.chunks(CHUNK_SIZE) {
            blobs.push(enc.next_chunk(part).unwrap());
        }
        while let Some(b) = enc.next_padding() {
            blobs.push(b.unwrap());
        }
        assert_eq!(blobs.len() as u32, enc.chunk_count());
        (enc.finish("application/octet-stream", 0).unwrap(), blobs)
    }

    fn decrypt(v: &FileVersion, blobs: &[(Hash, Vec<u8>)]) -> Vec<u8> {
        let mut dec = Decryptor::new(v).unwrap();
        let mut out = Vec::new();
        for (id, b) in blobs {
            assert_eq!(dec.next_blob(), Some(*id));
            out.extend(dec.next_chunk(b).unwrap());
        }
        assert_eq!(dec.next_blob(), None);
        dec.finish().unwrap();
        out
    }

    fn roundtrip(size: usize) {
        let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let (v, blobs) = encrypt(&data);
        assert_eq!(decrypt(&v, &blobs), data);
    }

    #[test]
    fn sizes() {
        for s in [0, 1, 2, 100, 4095, 4096, 4097, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE + 17] {
            roundtrip(s);
        }
    }

    /// What the server sees (blob count and every blob's length) follows
    /// from the padded size alone.
    #[test]
    fn server_sees_only_the_padded_size() {
        let seen = |size: u64| -> Vec<usize> {
            let mut enc = Encryptor::new(size).unwrap();
            let mut lens = Vec::new();
            let mut left = size;
            while left > 0 {
                let n = left.min(CHUNK_SIZE as u64);
                lens.push(enc.next_chunk(&vec![1u8; n as usize]).unwrap().1.len());
                left -= n;
            }
            while let Some(b) = enc.next_padding() {
                lens.push(b.unwrap().1.len());
            }
            lens
        };
        // Sizes sharing a padded size look the same, across 4 MiB bounds too.
        let groups: [&[u64]; 4] = [
            &[0, 1, 700, 4096],
            &[4097, 4100, 4160],
            &[(CHUNK_SIZE as u64) - 60_000, CHUNK_SIZE as u64],
            &[3 * CHUNK_SIZE as u64 + 5, padded_size(3 * CHUNK_SIZE as u64 + 5)],
        ];
        for g in groups {
            let first = seen(g[0]);
            for &s in &g[1..] {
                assert_eq!(padded_size(s), padded_size(g[0]), "{s}");
                assert_eq!(seen(s), first, "{s} vs {}", g[0]);
            }
        }
        // Around 100 MB: the padded size hides the size to about 2 MiB.
        // (Layout only: encrypting 200 MB would make the test slow.)
        let (a, b) = (100_000_000u64, padded_size(100_000_000) - 1);
        assert_eq!(padded_chunk_count(a).unwrap(), padded_chunk_count(b).unwrap());
        assert!((0..padded_chunk_count(a).unwrap()).all(|i| padded_chunk_len(a, i) == padded_chunk_len(b, i)));
        assert!(padded_size(a) - a < 2 << 20);
    }

    #[test]
    fn overhead_stays_small() {
        let mut worst_large: f64 = 0.0;
        let mut s = 65_536u64;
        while s < 1 << 34 {
            for d in [0u64, 1, s / 3, s / 2 + 7] {
                let l = s + d;
                let extra = (padded_size(l) - l) as f64 / l as f64;
                worst_large = worst_large.max(extra);
            }
            s = s * 3 / 2;
        }
        assert!(worst_large <= 0.0313, "{worst_large}");
        for l in [4097u64, 5000, 10_000, 40_000, 65_535] {
            assert!((padded_size(l) - l) as f64 / l as f64 <= 0.0625, "{l}");
        }
        assert_eq!(padded_size(0), MIN_PADDED);
        assert!(padded_chunk_count(0).unwrap() == 1);
    }

    /// Files stored before whole-file padding (each chunk padded alone, no
    /// padding chunks) still open.
    #[test]
    fn older_per_chunk_layout_still_opens() {
        for size in [0usize, 5, CHUNK_SIZE, 2 * CHUNK_SIZE + 17] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7 % 253) as u8).collect();
            let key = SecretKey::generate();
            let count = chunk_count(size as u64).unwrap();
            let mut chunks = Vec::new();
            let mut blobs = Vec::new();
            let mut h = Sha256Stream::new();
            for (i, part) in data.chunks(CHUNK_SIZE).enumerate() {
                h.update(part);
                let ct = crypto::seal(&chunk_key(&key), &pad(part), &chunk_aad(i as u32, count));
                let id = crypto::sha256(&ct);
                chunks.push(ChunkRef { blob: id, size: part.len() as u32 });
                blobs.push((id, ct));
            }
            let v = FileVersion { size: size as u64, mime: "x".into(), modified: 0, chunks, key: *key.as_bytes(), sha256: h.finish() };
            assert_eq!(decrypt(&v, &blobs), data);
        }
    }

    #[test]
    fn padding_chunks_are_checked() {
        let data = vec![9u8; 10];
        let (v, blobs) = encrypt(&data);
        assert_eq!(v.chunks.len(), 1);
        let big = vec![3u8; 3 * CHUNK_SIZE + 5];
        let (v, blobs2) = encrypt(&big);
        assert_eq!(v.chunks.len(), 4);
        // Data may not follow padding, and no extra padding chunks.
        let mut bad = v.clone();
        bad.chunks.push(ChunkRef { blob: blobs[0].0, size: 0 });
        assert_eq!(bad.chunks.len(), padded_chunk_count(bad.size).unwrap() as usize + 1);
        assert!(Decryptor::new(&bad).is_err(), "one padding chunk too many");
        let mut bad = v.clone();
        bad.chunks[1].size = 0;
        bad.chunks[3].size = CHUNK_SIZE as u32;
        assert!(Decryptor::new(&bad).is_err());
        // A padding blob with data in it fails, though its hash matches.
        let key = SecretKey::from_bytes(v.key);
        let ct = crypto::seal(&chunk_key(&key), &pad_to(b"x", 4), &chunk_aad(0, 1));
        let mut one = encrypt(&[]).0;
        one.key = v.key;
        one.chunks[0].blob = crypto::sha256(&ct);
        let mut dec = Decryptor::new(&one).unwrap();
        assert!(dec.next_chunk(&ct).is_err());
        let _ = blobs2;
    }

    #[test]
    fn reorder_and_truncate_fail() {
        let data = vec![7u8; 2 * CHUNK_SIZE + 5];
        let (v, blobs) = encrypt(&data);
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
            assert_eq!(padme_u64(l as u64), p as u64);
        }
        assert!(MAX_BLOB_BYTES < CHUNK_SIZE + CHUNK_SIZE / 8);
        assert!(CHUNK_SIZE + 1 + crypto::NONCE_LEN + crypto::TAG_LEN <= MAX_BLOB_BYTES);
    }
}
