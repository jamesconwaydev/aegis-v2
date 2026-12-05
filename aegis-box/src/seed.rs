// SPDX-License-Identifier: MIT OR Apache-2.0
//! The honeypot's CA, trusted inside a box in honeypot mode (design
//! §4.5): appended to the box's system bundle, and given a hashed entry
//! where the bundle has a hashed directory, through the overlay, before
//! the restore. The host's bundle is never touched. `ca.pem` is written
//! by the honeypot, which runs unprivileged and answers hostile trees,
//! so it is read with a size cap and taken only as one certificate.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

use aegis_proto::boxed::Seeded;
use sha1::{Digest, Sha1};

use crate::build::openat2_resolve;

/// Seeding follows no link, so what is written is the path recorded.
fn openat2(root: &OwnedFd, path: &str, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    openat2_resolve(root, path, flags, libc::RESOLVE_NO_SYMLINKS)
}

/// The honeypot's certificate.
pub const CA_PEM: &str = "/var/lib/aegis-honeypot/ca.pem";
/// Most bytes `ca.pem` may have.
pub const MAX_CA: usize = 16 * 1024;
/// The system bundle, and its hashed directory, as Rocky lays them out.
pub const BUNDLE: &str = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
pub const HASH_DIR: &str = "/etc/pki/ca-trust/extracted/pem/directory-hash";

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// A certificate taken as the honeypot's CA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ca {
    /// The PEM block, rewritten from its checked lines.
    pub pem: String,
    /// OpenSSL's subject hash, which names the hashed entry.
    pub hash: u32,
}

/// Reads `ca_pem` and appends it to the bundle below `root`, with a
/// hashed entry if `root` has the hashed directory. Returns what it
/// touched.
pub fn append(root: &Path, ca_pem: &Path) -> Result<Seeded, String> {
    let ca = read(ca_pem)?;
    let r = crate::build::open_dir(root)?;
    let s = plan(&r, &ca);
    write(&r, &ca, &s)?;
    Ok(s)
}

/// Reads and checks `ca_pem`: a regular file, not a link, at most
/// `MAX_CA` bytes, holding one PEM certificate and nothing else.
pub fn read(ca_pem: &Path) -> Result<Ca, String> {
    let what = |e: std::io::Error| format!("{}: {e}", ca_pem.display());
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(ca_pem)
        .map_err(what)?;
    if !f.metadata().map_err(what)?.is_file() {
        return Err(format!("{}: not a regular file", ca_pem.display()));
    }
    let mut b = Vec::new();
    f.take(MAX_CA as u64 + 1)
        .read_to_end(&mut b)
        .map_err(what)?;
    parse(&b).map_err(|e| format!("{}: {e}", ca_pem.display()))
}

/// One PEM certificate, with only blank lines around it.
pub fn parse(data: &[u8]) -> Result<Ca, String> {
    if data.len() > MAX_CA {
        return Err(format!("more than {MAX_CA} bytes"));
    }
    let text = std::str::from_utf8(data).map_err(|_| "not text")?;
    let mut body: Option<Vec<&str>> = None;
    let mut inside = false;
    for l in text.lines().map(str::trim) {
        match (inside, l) {
            (false, "") => {}
            (false, BEGIN) if body.is_none() => {
                inside = true;
                body = Some(Vec::new());
            }
            (true, END) => inside = false,
            (true, l) if !l.is_empty() && l.bytes().all(is_b64) => {
                body.get_or_insert_with(Vec::new).push(l);
            }
            _ => return Err("not one PEM certificate and nothing else".into()),
        }
    }
    let body = body.filter(|_| !inside).ok_or("no PEM certificate")?;
    let der = unbase64(&body.concat()).ok_or("bad base64")?;
    let hash = subject_hash(&der)?;
    // Re-wrapped at 64 columns, as PEM is written.
    let b64 = body.concat();
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect();
    let pem = format!("{BEGIN}\n{}\n{END}\n", lines.join("\n"));
    Ok(Ca { pem, hash })
}

fn is_b64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')
}

/// Strict base64: padded, `=` only at the end.
fn unbase64(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 || b[..b.len() - pad].contains(&b'=') {
        return None;
    }
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'=' => Some(0),
        _ => None,
    };
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for q in b.chunks(4) {
        let n = q
            .iter()
            .try_fold(0u32, |a, &c| Some(a << 6 | u32::from(val(c)?)))?;
        out.extend_from_slice(&n.to_be_bytes()[1..]);
    }
    out.truncate(out.len() - pad);
    Some(out)
}

/// One DER element at the start of `b`: its tag, its content and what
/// follows. Definite, minimal lengths only.
fn der(b: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let short = || "truncated DER".to_string();
    let (&tag, b) = b.split_first().ok_or_else(short)?;
    if tag & 0x1f == 0x1f {
        return Err("a multi-byte DER tag".into());
    }
    let (&l, b) = b.split_first().ok_or_else(short)?;
    let (len, b) = if l < 0x80 {
        (usize::from(l), b)
    } else {
        let n = usize::from(l & 0x7f);
        if !(1..=3).contains(&n) || b.len() < n || b[0] == 0 {
            return Err("a bad DER length".into());
        }
        let len = b[..n].iter().fold(0, |a, &x| a << 8 | usize::from(x));
        if len < 0x80 {
            return Err("a bad DER length".into());
        }
        (len, &b[n..])
    };
    if b.len() < len {
        return Err(short());
    }
    Ok((tag, &b[..len], &b[len..]))
}

/// Element `want` at the start of `b`: its content and what follows.
fn expect(b: &[u8], want: u8) -> Result<(&[u8], &[u8]), String> {
    match der(b)? {
        (t, c, r) if t == want => Ok((c, r)),
        (t, ..) => Err(format!("DER tag {t:#04x} where {want:#04x} belongs")),
    }
}

fn enc(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let len = (n as u32).to_be_bytes();
        let skip = len.iter().take_while(|&&x| x == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&len[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// The subject of the certificate `cert`, hashed as OpenSSL's
/// `X509_NAME_hash` does: SHA-1 of the canonical name, the first four
/// bytes little-endian.
fn subject_hash(cert: &[u8]) -> Result<u32, String> {
    let (c, rest) = expect(cert, 0x30)?;
    if !rest.is_empty() {
        return Err("bytes after the certificate".into());
    }
    let (tbs, r) = expect(c, 0x30)?;
    let (_, r) = expect(r, 0x30)?;
    let (_, r) = expect(r, 0x03)?;
    if !r.is_empty() {
        return Err("not a certificate".into());
    }
    let mut f = tbs;
    if let Ok((0xa0, _, r)) = der(f) {
        f = r;
    }
    for tag in [0x02, 0x30, 0x30, 0x30] {
        f = expect(f, tag)?.1;
    }
    let (subject, _) = expect(f, 0x30)?;
    let d = Sha1::digest(canon(subject)?);
    Ok(u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
}

/// OpenSSL's canonical encoding of a name (`x509_name_canon`): each RDN's
/// SET, without the outer SEQUENCE, its string values as lower-case
/// UTF8String with the spaces trimmed and collapsed.
fn canon(name: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut f = name;
    while !f.is_empty() {
        let (set, r) = expect(f, 0x31)?;
        f = r;
        let mut entries = Vec::new();
        let mut s = set;
        while !s.is_empty() {
            let (atv, r) = expect(s, 0x30)?;
            s = r;
            let (oid, r) = expect(atv, 0x06)?;
            let (tag, val, r) = der(r)?;
            if !r.is_empty() {
                return Err("bytes after a name's value".into());
            }
            let text: Option<String> = match tag {
                0x0c => Some(
                    std::str::from_utf8(val)
                        .map_err(|_| "a bad UTF8String")?
                        .into(),
                ),
                // PrintableString, T61String, IA5String, VisibleString: a
                // byte a character.
                0x13 | 0x14 | 0x16 | 0x1a => Some(val.iter().map(|&b| char::from(b)).collect()),
                0x1c | 0x1e => return Err("a BMP or universal string in the subject".into()),
                _ => None,
            };
            let v = match text {
                Some(t) => enc(0x0c, &canon_str(&t)),
                None => enc(tag, val),
            };
            entries.push(enc(0x30, &[enc(0x06, oid), v].concat()));
        }
        // DER orders a SET OF by encoding.
        entries.sort();
        out.extend(enc(0x31, &entries.concat()));
    }
    Ok(out)
}

/// `asn1_string_canon`: ASCII space runs trimmed and collapsed, ASCII
/// lower-cased, everything else kept.
fn canon_str(s: &str) -> Vec<u8> {
    let sp = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let b = s.as_bytes();
    let start = b.iter().position(|c| !sp(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !sp(c)).map_or(start, |e| e + 1);
    let mut out = Vec::with_capacity(end - start);
    let mut gap = false;
    for &c in &b[start..end] {
        if sp(&c) {
            gap = true;
            continue;
        }
        if gap {
            out.push(b' ');
            gap = false;
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Where `ca` goes below `root`: the bundle, and the first free
/// `<hash>.<n>` in the hashed directory if `root` has one.
pub fn plan(root: &OwnedFd, ca: &Ca) -> Seeded {
    let mut paths = vec![BUNDLE.to_string()];
    let rel = |p: &str| p.trim_start_matches('/').to_string();
    if openat2(root, &rel(HASH_DIR), libc::O_PATH | libc::O_DIRECTORY).is_ok() {
        let free = (0..10)
            .map(|n| format!("{HASH_DIR}/{:08x}.{n}", ca.hash))
            .find(|p| {
                // A link, dangling or not, is there: not free.
                openat2(root, &rel(p), libc::O_PATH | libc::O_NOFOLLOW)
                    .is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT))
            });
        paths.extend(free);
    }
    Seeded { paths }
}

/// Writes `ca` to each of `s.paths` below `root`: appended to the bundle,
/// a new file for the hashed entry. Nothing leaves `root`.
pub fn write(root: &OwnedFd, ca: &Ca, s: &Seeded) -> Result<(), String> {
    for p in &s.paths {
        let rel = p.trim_start_matches('/');
        let what = |e: std::io::Error| format!("{p}: {e}");
        if p == BUNDLE {
            let f = File::from(openat2(root, rel, libc::O_RDWR | libc::O_APPEND).map_err(what)?);
            let m = f.metadata().map_err(what)?;
            if !m.is_file() {
                return Err(format!("{p}: not a regular file"));
            }
            let mut last = *b"\n";
            if m.len() > 0 {
                f.read_exact_at(&mut last, m.len() - 1).map_err(what)?;
            }
            let lead = if last[0] == b'\n' { "" } else { "\n" };
            (&f).write_all(format!("{lead}{}", ca.pem).as_bytes())
                .map_err(what)?;
        } else {
            let (dir, name) = rel
                .rsplit_once('/')
                .ok_or_else(|| format!("{p}: no directory"))?;
            let d = openat2(root, dir, libc::O_PATH | libc::O_DIRECTORY).map_err(what)?;
            let n = std::ffi::CString::new(name).map_err(|e| format!("{p}: {e}"))?;
            let fl =
                libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_WRONLY | libc::O_CLOEXEC;
            // SAFETY: a directory descriptor and a NUL-terminated name.
            let fd = unsafe { libc::openat(d.as_raw_fd(), n.as_ptr(), fl, 0o644) };
            if fd < 0 {
                return Err(what(std::io::Error::last_os_error()));
            }
            // SAFETY: a fresh descriptor nothing else owns.
            let mut f = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
            f.write_all(ca.pem.as_bytes()).map_err(what)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(n: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/ca")
                .join(n),
        )
        .unwrap()
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A box root with the bundle, and the hashed directory if `hashed`.
    fn root(tag: &str, hashed: bool) -> Dir {
        let d = std::env::temp_dir().join(format!("aegis-box-seed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let pem = d.join("etc/pki/ca-trust/extracted/pem");
        std::fs::create_dir_all(&pem).unwrap();
        std::fs::write(pem.join("tls-ca-bundle.pem"), "# bundle\nCERTS").unwrap();
        if hashed {
            std::fs::create_dir(pem.join("directory-hash")).unwrap();
            std::fs::write(pem.join("directory-hash/d42bcbbd.0"), "taken").unwrap();
        }
        Dir(d)
    }

    #[test]
    fn the_subject_hash_is_openssls() {
        // From `openssl x509 -noout -hash` on each fixture.
        for (f, h) in [
            ("one.pem", 0xd42b_cbbd),
            ("mixed.pem", 0xddc7_c3bb),
            ("printable.pem", 0x0860_fb4b),
        ] {
            assert_eq!(parse(&fixture(f)).unwrap().hash, h, "{f}");
        }
        assert_eq!(canon_str("  Aegis \t Test\x0bOrg  "), b"aegis test org");
        assert_eq!(canon_str(" \u{e9}T\u{c9} "), "\u{e9}t\u{c9}".as_bytes());
        assert_eq!(canon_str("   "), b"");
    }

    #[test]
    fn seeding_appends_one_certificate_and_records_the_paths() {
        let r = root("append", true);
        let ca_file = r.0.join("ca.pem");
        std::fs::write(&ca_file, fixture("one.pem")).unwrap();
        let s = append(&r.0, &ca_file).unwrap();
        let entry = format!("{HASH_DIR}/d42bcbbd.1");
        assert_eq!(s.paths, [BUNDLE.to_string(), entry.clone()]);
        let pem = String::from_utf8(fixture("one.pem")).unwrap();
        let bundle = std::fs::read_to_string(r.0.join(&BUNDLE[1..])).unwrap();
        assert_eq!(bundle, format!("# bundle\nCERTS\n{pem}"));
        assert_eq!(bundle.matches(BEGIN).count(), 1);
        let e = r.0.join(&entry[1..]);
        assert_eq!(std::fs::read_to_string(&e).unwrap(), pem);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&e).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::read_to_string(r.0.join(&HASH_DIR[1..]).join("d42bcbbd.0")).unwrap(),
            "taken"
        );
        // Without the hashed directory: the bundle alone.
        let r = root("append-flat", false);
        let ca_file = r.0.join("ca.pem");
        std::fs::write(&ca_file, fixture("mixed.pem")).unwrap();
        assert_eq!(append(&r.0, &ca_file).unwrap().paths, [BUNDLE]);
    }

    #[test]
    fn seeding_stays_inside_the_root() {
        let r = root("escape", false);
        let outside = r.0.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("bundle"), "host").unwrap();
        let b = r.0.join(&BUNDLE[1..]);
        std::fs::remove_file(&b).unwrap();
        // An absolute link resolves inside the root, where there is none.
        std::os::unix::fs::symlink(outside.join("bundle"), &b).unwrap();
        let ca_file = r.0.join("ca.pem");
        std::fs::write(&ca_file, fixture("one.pem")).unwrap();
        assert!(append(&r.0, &ca_file).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.join("bundle")).unwrap(),
            "host"
        );
    }

    #[test]
    fn a_ca_file_that_is_oversize_or_not_one_certificate_seeds_nothing() {
        let one = String::from_utf8(fixture("one.pem")).unwrap();
        let big = format!("{one}{}", "\n".repeat(17 * 1024));
        let two = format!("{one}{}", String::from_utf8(fixture("mixed.pem")).unwrap());
        let key = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n\
                   -----END PRIVATE KEY-----\n";
        let with_key = format!("{one}{key}");
        let not_cert = format!("{BEGIN}\nAAAA\n{END}\n");
        let unended = one.replace(END, "");
        let bad_b64 = one.replacen("MII", "M=I", 1);
        for (what, body) in [
            ("17 KiB", big.as_str()),
            ("two certificates", &two),
            ("a key", key),
            ("a certificate and a key", &with_key),
            ("garbage", "hello\n"),
            ("empty", ""),
            ("not DER", &not_cert),
            ("unended", &unended),
            ("bad base64", &bad_b64),
        ] {
            assert!(parse(body.as_bytes()).is_err(), "{what}");
            let r = root(&format!("bad-{}", what.replace(' ', "-")), true);
            let ca_file = r.0.join("ca.pem");
            std::fs::write(&ca_file, body).unwrap();
            let before = std::fs::read(r.0.join(&BUNDLE[1..])).unwrap();
            assert!(append(&r.0, &ca_file).is_err(), "{what}");
            assert_eq!(
                std::fs::read(r.0.join(&BUNDLE[1..])).unwrap(),
                before,
                "{what}"
            );
            let hashed = std::fs::read_dir(r.0.join(&HASH_DIR[1..])).unwrap().count();
            assert_eq!(hashed, 1, "{what}");
        }
        // A link, or no file at all, isn't read.
        let r = root("link", false);
        let real = r.0.join("real.pem");
        std::fs::write(&real, fixture("one.pem")).unwrap();
        std::os::unix::fs::symlink(&real, r.0.join("ca.pem")).unwrap();
        assert!(read(&r.0.join("ca.pem")).is_err());
        assert!(read(&r.0.join("none.pem")).is_err());
        assert!(read(&real).is_ok());
    }

    #[test]
    fn der_lengths_are_checked() {
        assert!(der(&[0x30]).is_err());
        assert!(
            der(&[0x30, 0x81, 0x05]).is_err(),
            "long form for a short length"
        );
        assert!(der(&[0x30, 0x80]).is_err(), "indefinite");
        assert!(der(&[0x30, 0x02, 0x00]).is_err(), "short content");
        assert!(der(&[0x1f, 0x01, 0x00]).is_err());
        assert_eq!(
            der(&[0x04, 0x01, 0xaa, 0xbb]).unwrap(),
            (0x04, &[0xaa][..], &[0xbb][..])
        );
        let long = enc(0x04, &[7; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(der(&long).unwrap().1.len(), 300);
        assert_eq!(unbase64("aGk="), Some(b"hi".to_vec()));
        assert_eq!(unbase64("aG=k"), None);
        assert_eq!(unbase64("aGk"), None);
    }

    #[test]
    fn a_link_in_the_box_is_never_followed() {
        let ca = parse(&fixture("one.pem")).unwrap();
        // The bundle a link to another file in the box: nothing written.
        let r = root("link-bundle", false);
        let b = r.0.join(&BUNDLE[1..]);
        std::fs::remove_file(&b).unwrap();
        std::fs::write(r.0.join("etc/other"), "other").unwrap();
        std::os::unix::fs::symlink("../../../../other", &b).unwrap();
        let fd = crate::build::open_dir(&r.0).unwrap();
        let s = plan(&fd, &ca);
        assert!(write(&fd, &ca, &s).is_err());
        assert_eq!(
            std::fs::read_to_string(r.0.join("etc/other")).unwrap(),
            "other"
        );
        // A dangling hashed link isn't a free name.
        let r = root("link-hash", true);
        let h = r.0.join(&HASH_DIR[1..]);
        std::fs::remove_file(h.join("d42bcbbd.0")).unwrap();
        std::os::unix::fs::symlink("/nowhere", h.join("d42bcbbd.0")).unwrap();
        let fd = crate::build::open_dir(&r.0).unwrap();
        assert_eq!(plan(&fd, &ca).paths[1], format!("{HASH_DIR}/d42bcbbd.1"));
    }

    #[test]
    fn the_certificate_is_rewrapped_at_64_columns() {
        let one = String::from_utf8(fixture("one.pem")).unwrap();
        let body: String = one.lines().filter(|l| !l.starts_with("-----")).collect();
        let long = format!("{BEGIN}\n{body}\n{END}\n");
        let ca = parse(long.as_bytes()).unwrap();
        assert!(ca.pem.lines().all(|l| l.len() <= 64), "{}", ca.pem);
        assert_eq!(ca.pem, one);
    }
}
