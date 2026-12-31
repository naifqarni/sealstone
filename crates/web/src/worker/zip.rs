//! A streaming ZIP writer for "download as one zip" (folders, several
//! files), stored without compression as Proton Drive's web client and
//! most browser zippers do: files in a drive are mostly compressed already,
//! and storing keeps the archive's exact size known before the first byte,
//! so the browser can show real progress.
//!
//! Each file's CRC-32 is only known once its bytes have passed, so it goes
//! in a data descriptor after the data (general purpose bit 3). ZIP64
//! fields are written for any file or offset past 4 GiB. Names are UTF-8
//! (bit 11). The layout is fixed by the entries alone, which `size` uses to
//! compute the archive's length in advance; a test checks the two agree.

/// One thing in the archive: a file of `size` bytes, or a folder.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Path inside the archive, '/'-separated, without a leading '/'.
    pub path: String,
    pub size: u64,
    pub folder: bool,
    /// Seconds since 1970 (shown as the file's date in the archive).
    pub modified: u64,
}

const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const DESCRIPTOR: u32 = 0x0807_4b50;
const END: u32 = 0x0605_4b50;
const END64: u32 = 0x0606_4b50;
const LOCATOR64: u32 = 0x0706_4b50;
const MAX32: u64 = 0xFFFF_FFFF;
const FLAGS: u16 = (1 << 3) | (1 << 11);

fn name(e: &Entry) -> String {
    if e.folder { format!("{}/", e.path.trim_end_matches('/')) } else { e.path.clone() }
}

/// ZIP64 is needed for this entry's sizes.
fn big(e: &Entry) -> bool {
    e.size >= MAX32
}

fn local_len(e: &Entry) -> u64 {
    30 + name(e).len() as u64 + if big(e) { 20 } else { 0 }
}

fn descriptor_len(e: &Entry) -> u64 {
    if e.folder {
        0
    } else if big(e) {
        24
    } else {
        16
    }
}

fn central_len(e: &Entry, offset: u64) -> u64 {
    46 + name(e).len() as u64 + central_extra(e, offset).len() as u64
}

fn central_extra(e: &Entry, offset: u64) -> Vec<u8> {
    let mut x = Vec::new();
    if big(e) {
        x.extend_from_slice(&e.size.to_le_bytes());
        x.extend_from_slice(&e.size.to_le_bytes());
    }
    if offset >= MAX32 {
        x.extend_from_slice(&offset.to_le_bytes());
    }
    if x.is_empty() {
        return x;
    }
    let mut h = vec![0x01, 0x00];
    h.extend_from_slice(&(x.len() as u16).to_le_bytes());
    h.extend_from_slice(&x);
    h
}

/// Byte offsets of each entry's local header, and where the central
/// directory starts.
fn layout(entries: &[Entry]) -> (Vec<u64>, u64) {
    let mut at = 0u64;
    let mut offsets = Vec::with_capacity(entries.len());
    for e in entries {
        offsets.push(at);
        at += local_len(e) + if e.folder { 0 } else { e.size } + descriptor_len(e);
    }
    (offsets, at)
}

fn needs_zip64_end(entries: &[Entry], cd_start: u64, cd_len: u64) -> bool {
    entries.len() >= 0xFFFF || cd_start >= MAX32 || cd_len >= MAX32
}

/// The archive's exact length.
pub fn size(entries: &[Entry]) -> u64 {
    let (offsets, cd_start) = layout(entries);
    let cd_len: u64 = entries.iter().zip(&offsets).map(|(e, o)| central_len(e, *o)).sum();
    cd_start + cd_len + if needs_zip64_end(entries, cd_start, cd_len) { 56 + 20 } else { 0 } + 22
}

/// MS-DOS date and time (UTC), clamped to 1980..2107.
fn dos_time(secs: u64) -> (u16, u16) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    if y < 1980 {
        return (0, (1 << 5) | 1);
    }
    let y = y.min(2107);
    let date = (((y - 1980) as u16) << 9) | ((m as u16) << 5) | d as u16;
    let time = (((rem / 3600) as u16) << 11) | ((((rem / 60) % 60) as u16) << 5) | ((rem % 60) / 2) as u16;
    (time, date)
}

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// CRC-32 (IEEE), fed piece by piece.
#[derive(Clone, Copy)]
pub struct Crc(u32);

impl Default for Crc {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc {
    pub fn new() -> Self {
        Self(0xFFFF_FFFF)
    }
    pub fn update(&mut self, data: &[u8]) {
        let mut c = self.0;
        for b in data {
            c = CRC_TABLE[((c ^ *b as u32) & 0xFF) as usize] ^ (c >> 8);
        }
        self.0 = c;
    }
    pub fn finish(self) -> u32 {
        !self.0
    }
}

/// Writes the archive's framing; the caller streams each file's bytes
/// between `begin` and `end`.
pub struct Writer {
    entries: Vec<Entry>,
    offsets: Vec<u64>,
    crcs: Vec<u32>,
}

impl Writer {
    pub fn new(entries: Vec<Entry>) -> Self {
        let (offsets, _) = layout(&entries);
        Self { crcs: vec![0; entries.len()], entries, offsets }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The local header of entry `i`.
    pub fn begin(&self, i: usize) -> Vec<u8> {
        let e = &self.entries[i];
        let n = name(e);
        let (time, date) = dos_time(e.modified);
        let mut h = Vec::with_capacity(local_len(e) as usize);
        h.extend_from_slice(&LOCAL.to_le_bytes());
        h.extend_from_slice(&(if big(e) { 45u16 } else { 20u16 }).to_le_bytes());
        h.extend_from_slice(&(if e.folder { 1u16 << 11 } else { FLAGS }).to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes()); // stored
        h.extend_from_slice(&time.to_le_bytes());
        h.extend_from_slice(&date.to_le_bytes());
        // CRC and sizes follow in the data descriptor (folders: all zero).
        h.extend_from_slice(&0u32.to_le_bytes());
        let s = if big(e) { MAX32 as u32 } else { 0 };
        h.extend_from_slice(&s.to_le_bytes());
        h.extend_from_slice(&s.to_le_bytes());
        h.extend_from_slice(&(n.len() as u16).to_le_bytes());
        h.extend_from_slice(&(if big(e) { 20u16 } else { 0 }).to_le_bytes());
        h.extend_from_slice(n.as_bytes());
        if big(e) {
            h.extend_from_slice(&[0x01, 0x00, 16, 0]);
            h.extend_from_slice(&0u64.to_le_bytes());
            h.extend_from_slice(&0u64.to_le_bytes());
        }
        h
    }

    /// The data descriptor after entry `i`'s bytes.
    pub fn end(&mut self, i: usize, crc: u32) -> Vec<u8> {
        let e = &self.entries[i];
        self.crcs[i] = crc;
        if e.folder {
            return Vec::new();
        }
        let mut d = Vec::with_capacity(24);
        d.extend_from_slice(&DESCRIPTOR.to_le_bytes());
        d.extend_from_slice(&crc.to_le_bytes());
        if big(e) {
            d.extend_from_slice(&e.size.to_le_bytes());
            d.extend_from_slice(&e.size.to_le_bytes());
        } else {
            d.extend_from_slice(&(e.size as u32).to_le_bytes());
            d.extend_from_slice(&(e.size as u32).to_le_bytes());
        }
        d
    }

    /// The central directory and end records.
    pub fn finish(&self) -> Vec<u8> {
        let (_, cd_start) = layout(&self.entries);
        let mut out = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let n = name(e);
            let off = self.offsets[i];
            let extra = central_extra(e, off);
            let (time, date) = dos_time(e.modified);
            let zip64 = !extra.is_empty();
            out.extend_from_slice(&CENTRAL.to_le_bytes());
            out.extend_from_slice(&((3u16 << 8) | if zip64 { 45 } else { 20 }).to_le_bytes()); // made by Unix
            out.extend_from_slice(&(if zip64 { 45u16 } else { 20u16 }).to_le_bytes());
            out.extend_from_slice(&(if e.folder { 1u16 << 11 } else { FLAGS }).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&time.to_le_bytes());
            out.extend_from_slice(&date.to_le_bytes());
            out.extend_from_slice(&self.crcs[i].to_le_bytes());
            let s = if big(e) { MAX32 as u32 } else { e.size as u32 };
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // comment
            out.extend_from_slice(&0u16.to_le_bytes()); // disk
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
            // External attributes: Unix mode (rw-r--r-- or rwxr-xr-x dir) and the DOS folder bit.
            let attrs: u32 = if e.folder { (0o040755 << 16) | 0x10 } else { 0o100644 << 16 };
            out.extend_from_slice(&attrs.to_le_bytes());
            out.extend_from_slice(&(off.min(MAX32) as u32).to_le_bytes());
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(&extra);
        }
        let cd_len = out.len() as u64;
        let count = self.entries.len() as u64;
        if needs_zip64_end(&self.entries, cd_start, cd_len) {
            let end64_at = cd_start + cd_len;
            out.extend_from_slice(&END64.to_le_bytes());
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&cd_len.to_le_bytes());
            out.extend_from_slice(&cd_start.to_le_bytes());
            out.extend_from_slice(&LOCATOR64.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&end64_at.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
        }
        out.extend_from_slice(&END.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        let c16 = count.min(0xFFFF) as u16;
        out.extend_from_slice(&c16.to_le_bytes());
        out.extend_from_slice(&c16.to_le_bytes());
        out.extend_from_slice(&(cd_len.min(MAX32) as u32).to_le_bytes());
        out.extend_from_slice(&(cd_start.min(MAX32) as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

/// Makes a path unique among those already used (a folder and a file, or
/// two picked items, can share a name): "a.txt" becomes "a (2).txt".
pub fn unique(path: String, used: &mut std::collections::HashSet<String>) -> String {
    // Compared without case: Windows and macOS file systems treat
    // "Report.pdf" and "report.pdf" as one file, so one would overwrite
    // the other when unzipped. The shown name keeps its case.
    if used.insert(path.to_lowercase()) {
        return path;
    }
    let (dir, file) = match path.rfind('/') {
        Some(i) => (&path[..=i], &path[i + 1..]),
        None => ("", path.as_str()),
    };
    let (stem, ext) = match file.rfind('.') {
        Some(i) if i > 0 => (&file[..i], &file[i..]),
        _ => (file, ""),
    };
    for n in 2.. {
        let p = format!("{dir}{stem} ({n}){ext}");
        if used.insert(p.to_lowercase()) {
            return p;
        }
    }
    unreachable!()
}

/// A node name made safe for every extractor: the characters Windows
/// refuses in names (< > : " | ? * \\) become "_", and so do trailing dots
/// and spaces, which Windows drops. Only the name inside the zip changes.
pub fn safe_name(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\') { '_' } else { c }).collect();
    let keep = s.trim_end_matches(['.', ' ']).len();
    let cut = s.len() - keep;
    s.truncate(keep);
    s.extend(std::iter::repeat_n('_', cut));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(entries: Vec<Entry>, data: &dyn Fn(usize) -> Vec<u8>) -> Vec<u8> {
        let mut w = Writer::new(entries.clone());
        let mut out = Vec::new();
        for i in 0..entries.len() {
            out.extend(w.begin(i));
            let mut crc = Crc::new();
            if !entries[i].folder {
                let d = data(i);
                crc.update(&d);
                out.extend(d);
            }
            out.extend(w.end(i, crc.finish()));
        }
        out.extend(w.finish());
        out
    }

    #[test]
    fn crc_matches_known_value() {
        let mut c = Crc::new();
        c.update(b"123456789");
        assert_eq!(c.finish(), 0xCBF4_3926);
    }

    #[test]
    fn dos_time_known_dates() {
        // 2026-12-31 12:34:56 UTC
        let (t, d) = dos_time(1_798_720_496);
        assert_eq!(d >> 9, 2026 - 1980);
        assert_eq!((d >> 5) & 0xF, 12);
        assert_eq!(d & 0x1F, 31);
        assert_eq!(t >> 11, 12);
        assert_eq!((t >> 5) & 0x3F, 34);
        assert_eq!((t & 0x1F) * 2, 56);
        assert_eq!(dos_time(0).1, (1 << 5) | 1);
    }

    #[test]
    fn size_is_exact_and_archive_reads_back() {
        let entries = vec![
            Entry { path: "Reports".into(), size: 0, folder: true, modified: 1_798_720_496 },
            Entry { path: "Reports/q4 تقرير.txt".into(), size: 11, folder: false, modified: 1_798_720_496 },
            Entry { path: "empty.bin".into(), size: 0, folder: false, modified: 0 },
            Entry { path: "b.bin".into(), size: 70_000, folder: false, modified: 1_700_000_000 },
        ];
        let data = |i: usize| match i {
            1 => b"hello world".to_vec(),
            3 => (0..70_000u32).map(|x| (x * 7) as u8).collect(),
            _ => vec![],
        };
        let z = build(entries.clone(), &data);
        assert_eq!(z.len() as u64, size(&entries));
        // Read it back from the central directory, as an unzipper does.
        let eocd = z.len() - 22;
        assert_eq!(u32::from_le_bytes(z[eocd..eocd + 4].try_into().unwrap()), END);
        let count = u16::from_le_bytes(z[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
        let mut at = u32::from_le_bytes(z[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        assert_eq!(count, 4);
        for (i, e) in entries.iter().enumerate() {
            assert_eq!(u32::from_le_bytes(z[at..at + 4].try_into().unwrap()), CENTRAL);
            let crc = u32::from_le_bytes(z[at + 16..at + 20].try_into().unwrap());
            let size = u32::from_le_bytes(z[at + 24..at + 28].try_into().unwrap()) as usize;
            let nlen = u16::from_le_bytes(z[at + 28..at + 30].try_into().unwrap()) as usize;
            let xlen = u16::from_le_bytes(z[at + 30..at + 32].try_into().unwrap()) as usize;
            let off = u32::from_le_bytes(z[at + 42..at + 46].try_into().unwrap()) as usize;
            let n = std::str::from_utf8(&z[at + 46..at + 46 + nlen]).unwrap();
            assert_eq!(n, name(e));
            assert_eq!(size as u64, e.size);
            let lnlen = u16::from_le_bytes(z[off + 26..off + 28].try_into().unwrap()) as usize;
            let body = &z[off + 30 + lnlen..off + 30 + lnlen + size];
            assert_eq!(body, data(i).as_slice());
            let mut c = Crc::new();
            c.update(body);
            assert_eq!(crc, c.finish());
            at += 46 + nlen + xlen;
        }
    }

    #[test]
    fn zip64_sizes_are_exact() {
        let entries = vec![
            Entry { path: "huge.iso".into(), size: 5 << 30, folder: false, modified: 0 },
            Entry { path: "after.txt".into(), size: 10, folder: false, modified: 0 },
        ];
        let w = Writer::new(entries.clone());
        // Framing only (the 5 GiB body is not built): local headers,
        // descriptors and the directory must add up to `size`.
        let framing: u64 = (0..2).map(|i| w.begin(i).len() as u64).sum::<u64>() + 24 + 16 + w.finish().len() as u64;
        assert_eq!(framing + (5 << 30) + 10, size(&entries));
        assert_eq!(w.begin(0).len() as u64, local_len(&entries[0]));
        // The second entry starts past 4 GiB, so its offset is in ZIP64 extra.
        assert!(w.finish().windows(4).any(|x| x == END64.to_le_bytes()));
    }

    #[test]
    fn unique_names() {
        let mut used = Default::default();
        assert_eq!(unique("a.txt".into(), &mut used), "a.txt");
        assert_eq!(unique("a.txt".into(), &mut used), "a (2).txt");
        assert_eq!(unique("d/x".into(), &mut used), "d/x");
        assert_eq!(unique("d/x".into(), &mut used), "d/x (2)");
        assert_eq!(unique(".env".into(), &mut used), ".env");
        assert_eq!(unique(".env".into(), &mut used), ".env (2)");
        assert_eq!(unique("Report.PDF".into(), &mut used), "Report.PDF");
        assert_eq!(unique("report.pdf".into(), &mut used), "report (2).pdf");
        assert_eq!(unique("REPORT (2).pdf".into(), &mut used), "REPORT (2) (2).pdf");
    }

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("a:b"), "a_b");
        assert_eq!(safe_name("<x>|\"y\"?*\\"), "_x___y____");
        assert_eq!(safe_name("notes. "), "notes__");
        assert_eq!(safe_name("..."), "___");
        assert_eq!(safe_name("ok.txt"), "ok.txt");
        assert_eq!(safe_name("ملف.txt"), "ملف.txt");
    }
}
