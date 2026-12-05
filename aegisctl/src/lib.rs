// SPDX-License-Identifier: MIT OR Apache-2.0
//! What `aegisctl` shares with its fuzz targets: the box's upper layer,
//! read the way the incident's own files are, and the config lookup.

pub mod boxfs;

/// The value of `key` in `[section]`, unquoted. Line-based and lenient:
/// preflight must work on a file aegisd would reject.
pub fn config_value(src: &str, section: &str, key: &str) -> Option<String> {
    let mut inside = false;
    for l in src.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        if l.starts_with('[') {
            inside = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) == Some(section);
        } else if inside {
            if let Some((k, v)) = l.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
                }
            }
        }
    }
    None
}
