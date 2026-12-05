// SPDX-License-Identifier: MIT OR Apache-2.0
//! What `aegisctl` shares with its fuzz targets: the box's upper layer,
//! read the way the incident's own files are, the merge planner, and
//! the config lookup.

pub mod boxfs;
pub mod merge;

use aegis_proto::clean;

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

/// Rows of cells as left-aligned columns, two spaces apart. The last
/// column is not padded.
pub fn table(rows: &[Vec<String>]) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| clean(c)).collect())
        .collect();
    let rows = &rows[..];
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let w: Vec<usize> = (0..cols)
        .map(|i| {
            rows.iter()
                .filter_map(|r| r.get(i))
                .map(|c| c.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if i + 1 == r.len() {
                    c.clone()
                } else {
                    format!("{c:<0$}", w[i])
                }
            })
            .collect();
        out += line.join("  ").trim_end();
        out.push('\n');
    }
    out
}
