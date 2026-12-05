// SPDX-License-Identifier: MIT OR Apache-2.0
//! Configuration: one main file plus `allowlist.d/*.toml` drop-ins.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::de::{self, DeserializeOwned, Deserializer};
use serde::Deserialize;
use toml::Spanned;

use aegis_proto::honeypot::at_least_one;
pub use aegis_proto::honeypot::HoneypotConfig;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Audit,
    Enforce,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    pub mode: Mode,
    pub score_threshold_quarantine: u32,
    pub score_threshold_throttle: u32,
}

impl Default for General {
    fn default() -> Self {
        Self {
            mode: Mode::Audit,
            score_threshold_quarantine: 80,
            score_threshold_throttle: 50,
        }
    }
}

fn non_negative<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    let v = f64::deserialize(d)?;
    if v.is_finite() && v >= 0.0 {
        Ok(v)
    } else {
        Err(de::Error::custom(format!(
            "must be a finite number >= 0, got {v}"
        )))
    }
}

fn positive<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    let v = f64::deserialize(d)?;
    if v.is_finite() && v > 0.0 {
        Ok(v)
    } else {
        Err(de::Error::custom(format!(
            "must be a finite number > 0, got {v}"
        )))
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Weights {
    #[serde(deserialize_with = "non_negative")]
    pub tmp_exec: f64,
    #[serde(deserialize_with = "non_negative")]
    pub memfd_create: f64,
    #[serde(deserialize_with = "non_negative")]
    pub memfd_exec: f64,
    #[serde(deserialize_with = "non_negative")]
    pub ptrace_system_daemon: f64,
    #[serde(deserialize_with = "non_negative")]
    pub egress_scan: f64,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            tmp_exec: 25.0,
            memfd_create: 20.0,
            memfd_exec: 65.0,
            ptrace_system_daemon: 45.0,
            egress_scan: 40.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    #[serde(deserialize_with = "positive")]
    pub window_secs: f64,
    #[serde(deserialize_with = "at_least_one")]
    pub distinct_targets: u32,
    #[serde(deserialize_with = "at_least_one")]
    pub failed_connects: u32,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            window_secs: 2.0,
            distinct_targets: 20,
            failed_connects: 10,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringConfig {
    pub weights: Weights,
    #[serde(deserialize_with = "positive")]
    pub half_life_secs: f64,
    pub scan: ScanConfig,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            weights: Weights::default(),
            half_life_secs: 30.0,
            scan: ScanConfig::default(),
        }
    }
}

/// An absolute path. Names are refused: a process picks its own name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
struct AbsPath(PathBuf);

impl TryFrom<String> for AbsPath {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        if s.starts_with('/') {
            Ok(Self(PathBuf::from(s)))
        } else {
            Err(format!(
                "{s:?} is not an absolute path; use the full path of the executable, \
                 because process names can be spoofed"
            ))
        }
    }
}

fn abs_paths<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PathBuf>, D::Error> {
    Ok(Vec::<AbsPath>::deserialize(d)?
        .into_iter()
        .map(|p| p.0)
        .collect())
}

/// Exactly 64 hex characters.
#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Sha256Hex([u8; 32]);

impl TryFrom<String> for Sha256Hex {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let b = s.as_bytes();
        if b.len() != 64 || !b.iter().all(u8::is_ascii_hexdigit) {
            return Err(format!(
                "a SHA-256 pin must be exactly 64 hex characters, got {} characters",
                s.chars().count()
            ));
        }
        let nib = |c: u8| (c as char).to_digit(16).unwrap() as u8;
        let mut out = [0u8; 32];
        for (o, pair) in out.iter_mut().zip(b.chunks(2)) {
            *o = nib(pair[0]) << 4 | nib(pair[1]);
        }
        Ok(Self(out))
    }
}

fn pins<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(PathBuf, [u8; 32])>, D::Error> {
    let m = BTreeMap::<AbsPath, Sha256Hex>::deserialize(d)?;
    Ok(m.into_iter().map(|(k, v)| (k.0, v.0)).collect())
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Allowlist {
    /// Verified executables whose children are not scored for tmp exec.
    #[serde(deserialize_with = "abs_paths")]
    pub excluded_parent_processes: Vec<PathBuf>,
    /// Confined domains whose processes skip the tmp exec and
    /// memfd_create scores. unconfined_t and aegis_box_t are ignored here.
    pub excluded_selinux_domains: Vec<String>,
    /// Verified executables allowed to call memfd_create and exec a memfd.
    #[serde(deserialize_with = "abs_paths")]
    pub memfd_callers: Vec<PathBuf>,
    /// Verified debuggers allowed to attach to system daemons.
    #[serde(deserialize_with = "abs_paths")]
    pub ptrace_tracers: Vec<PathBuf>,
    /// Verified scanners, forgiven when run by root from a terminal.
    #[serde(deserialize_with = "abs_paths")]
    pub scan_binaries: Vec<PathBuf>,
    /// Path and SHA-256, as `Verifier::verify` takes them. When files
    /// disagree, the last one read wins, and drop-ins are read after the
    /// main file, so a drop-in can re-pin a path the main file pinned.
    #[serde(deserialize_with = "pins")]
    pub pinned: Vec<(PathBuf, [u8; 32])>,
}

impl Allowlist {
    /// Every executable an allowlist entry or a pin names: the only
    /// files worth verifying, since a verdict changes nothing for any
    /// other.
    pub fn verify_paths(&self) -> std::collections::BTreeSet<PathBuf> {
        [
            &self.excluded_parent_processes,
            &self.memfd_callers,
            &self.ptrace_tracers,
            &self.scan_binaries,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .chain(self.pinned.iter().map(|(p, _)| p.clone()))
        .collect()
    }
}

/// What a quarantined tree can reach on the network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// Nothing: every connect and send is refused.
    #[default]
    Drop,
    /// Only the honeypot, on loopback, for the observation window.
    Honeypot,
}

impl NetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkMode::Drop => "drop",
            NetworkMode::Honeypot => "honeypot",
        }
    }
}

/// Where a quarantined tree's writes go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilesystemMode {
    /// Nowhere: the tree stays frozen, as in v0.3.
    #[default]
    Refuse,
    /// Into a box: the tree is migrated onto an overlay root and runs on.
    Overlay,
}

impl FilesystemMode {
    pub fn as_str(self) -> &'static str {
        match self {
            FilesystemMode::Refuse => "refuse",
            FilesystemMode::Overlay => "overlay",
        }
    }
}

/// The least `overlay_max_size_mb` a box is built with.
const OVERLAY_MIN_MB: u32 = 300;

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QuarantineConfig {
    pub filesystem: FilesystemMode,
    #[serde(deserialize_with = "at_least_one")]
    pub overlay_max_size_mb: u32,
    /// With `network = "honeypot"`, how long the tree is observed before
    /// it is frozen.
    #[serde(deserialize_with = "at_least_one")]
    pub auto_expire_seconds: u64,
    pub network: NetworkMode,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            filesystem: FilesystemMode::Refuse,
            overlay_max_size_mb: 512,
            auto_expire_seconds: 3600,
            network: NetworkMode::Drop,
        }
    }
}

fn percent<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let v = u32::deserialize(d)?;
    if (1..=100).contains(&v) {
        Ok(v)
    } else {
        Err(de::Error::custom(format!("must be 1 to 100, got {v}")))
    }
}

fn at_least<'de, const N: u32, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let v = u32::deserialize(d)?;
    if v >= N {
        Ok(v)
    } else {
        Err(de::Error::custom(format!("must be at least {N}, got {v}")))
    }
}

/// The limits a throttled tree runs under (enforce mode).
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThrottleConfig {
    /// Percent of one CPU.
    #[serde(deserialize_with = "percent")]
    pub cpu_quota_percent: u32,
    /// Above this the kernel reclaims hard and slows the tree down.
    #[serde(deserialize_with = "at_least::<16, _>")]
    pub memory_high_mb: u32,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            cpu_quota_percent: 25,
            memory_high_mb: 256,
        }
    }
}

/// The limits of a box (`filesystem = "overlay"`).
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BoxConfig {
    /// Boxes running at once; more get v0.3 behaviour.
    #[serde(deserialize_with = "at_least_one")]
    pub max_incidents: u32,
    /// The most memory.high a box gets. A tree whose resident size plus
    /// 128 MiB is over it isn't migrated, so below 256 hardly any is.
    #[serde(deserialize_with = "at_least::<256, _>")]
    pub max_memory_mb: u32,
    /// pids.max in a box.
    #[serde(deserialize_with = "at_least_one")]
    pub max_tasks: u32,
    /// Keep the CRIU memory images after cutover.
    pub keep_images: bool,
}

impl Default for BoxConfig {
    fn default() -> Self {
        Self {
            max_incidents: 4,
            max_memory_mb: 1024,
            max_tasks: 256,
            keep_images: false,
        }
    }
}

/// Where to send OTLP logs (`http://` or `https://`).
#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpConfig {
    pub endpoint: String,
    /// Extra request headers, for auth tokens. Values are never logged.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_otlp_timeout")]
    pub timeout_secs: u64,
}

fn default_otlp_timeout() -> u64 {
    5
}

impl fmt::Debug for OtlpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpConfig")
            .field("endpoint", &self.endpoint)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl OtlpConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_http(
            "otlp endpoint",
            &self.endpoint,
            true,
            self.timeout_secs,
            &self.headers,
            "[telemetry.otlp.headers]",
        )?;
        // /v1/logs and /v1/metrics are appended, so a query or fragment
        // would end up in the middle of the URL.
        if self.endpoint.contains(['?', '#']) {
            return Err("otlp endpoint must not have a query or fragment".into());
        }
        Ok(())
    }
}

/// The rule for every outbound HTTP target: http or https, a host, no
/// credentials in the URL, sane timeout, headers that can't smuggle a
/// second header.
fn validate_http(
    what: &str,
    url: &str,
    show_url: bool,
    timeout_secs: u64,
    headers: &BTreeMap<String, String>,
    table: &str,
) -> Result<(), String> {
    let bad = |s: &str| s.chars().any(|c| c.is_control());
    let host = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or(format!("{what} must start with http:// or https://"))?;
    if bad(url) {
        return Err(format!("{what} has control characters"));
    }
    if url.contains(' ') {
        return Err(format!("{what} must not contain spaces"));
    }
    // The authority ends at the path, query or fragment, so an `@` in a
    // query string is fine.
    let authority = host.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(format!(
            "{what} must not carry user:pass@; put credentials in {table}"
        ));
    }
    // An IPv6 literal keeps its colons inside the brackets; the port is
    // whatever follows the host's `:`.
    let (name, port) = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((addr, rest))
                if (rest.is_empty() || rest.starts_with(':'))
                    && addr.parse::<std::net::Ipv6Addr>().is_ok() =>
            {
                (addr, rest.strip_prefix(':'))
            }
            _ => return Err(format!("{what} has a bad [IPv6] host")),
        },
        None => match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    if name.is_empty() {
        // A webhook URL can carry a token, so only the endpoint is echoed.
        return Err(if show_url {
            format!("{what} has no host (got {url:?})")
        } else {
            format!("{what} has no host")
        });
    }
    // `:` only ever reaches here inside an IPv6 literal that already parsed.
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._:".contains(c))
    {
        return Err(format!(
            "{what} host may only use letters, digits, '-', '.' and '_'"
        ));
    }
    // ureq quietly falls back to 80 or 443 for a port it can't read.
    if port.is_some_and(|p| !p.is_empty() && !p.parse::<u16>().is_ok_and(|n| n > 0)) {
        return Err(format!("{what} port must be a number from 1 to 65535"));
    }
    // The client's own parser has the last word on the path and query.
    if ureq::http::Uri::try_from(url).is_err() {
        return Err(format!("{what} is not a valid URL"));
    }
    if timeout_secs == 0 {
        return Err(format!("{what} timeout_secs must be at least 1"));
    }
    for (k, v) in headers {
        // RFC 7230 token characters.
        let token = !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !token {
            return Err(format!("{what} header name {k:?} is not a valid token"));
        }
        if bad(v) {
            return Err(format!(
                "{what} header {k} has control characters in its value"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    /// `{incident, verdict, score, ...}`
    #[default]
    Json,
    /// `{"text": "<one-line message>"}`
    Slack,
}

/// Where to post a note when an incident reaches throttle, then
/// quarantine (`http://` or `https://`).
#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub format: WebhookFormat,
    /// Extra request headers, for auth tokens. Values are never logged.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_otlp_timeout")]
    pub timeout_secs: u64,
}

impl fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("url", &"<hidden>")
            .field("format", &self.format)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl WebhookConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_http(
            "webhook url",
            &self.url,
            false,
            self.timeout_secs,
            &self.headers,
            "[telemetry.webhook.headers]",
        )
    }
}

/// journald is always on and has no switch.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    pub jsonl: Option<PathBuf>,
    pub otlp: Option<OtlpConfig>,
    pub webhook: Vec<WebhookConfig>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IncidentConfig {
    pub dir: PathBuf,
}

impl Default for IncidentConfig {
    fn default() -> Self {
        Self {
            dir: aegis_proto::INCIDENTS.into(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub scoring: ScoringConfig,
    pub allowlist: Allowlist,
    pub quarantine: QuarantineConfig,
    #[serde(rename = "box")]
    pub boxed: BoxConfig,
    pub throttle: ThrottleConfig,
    pub honeypot: HoneypotConfig,
    pub telemetry: TelemetryConfig,
    pub incidents: IncidentConfig,
}

/// Drop-ins may only carry allowlist rules.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DropIn {
    #[serde(default)]
    allowlist: Allowlist,
}

/// Displays as `path:line:col: message`, or `path: message` when the
/// problem has no single place in the file.
#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub path: PathBuf,
    pub line_col: Option<(usize, usize)>,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.path.display())?;
        if let Some((l, c)) = self.line_col {
            write!(f, ":{l}:{c}")?;
        }
        write!(f, ": {}", self.message)
    }
}

impl std::error::Error for ConfigError {}

impl ConfigError {
    fn at(path: &Path, src: &str, offset: Option<usize>, message: impl Into<String>) -> Self {
        let line_col = offset.map(|o| {
            let before = &src[..o.min(src.len())];
            let line = before.matches('\n').count() + 1;
            let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            (line, col)
        });
        Self {
            path: path.to_owned(),
            line_col,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub path: PathBuf,
    pub message: String,
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|e| ConfigError {
        path: path.to_owned(),
        line_col: None,
        message: e.to_string(),
    })
}

fn parse<T: DeserializeOwned>(path: &Path, src: &str) -> Result<T, ConfigError> {
    toml::from_str(src)
        .map_err(|e| ConfigError::at(path, src, e.span().map(|s| s.start), e.message()))
}

/// A second look at the main file, only to get exact spans for the
/// checks that need more than one field.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Spans {
    general: SpanGeneral,
    honeypot: SpanHoneypot,
    quarantine: SpanQuarantine,
    incidents: SpanIncidents,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SpanIncidents {
    dir: Option<Spanned<PathBuf>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SpanQuarantine {
    filesystem: Option<Spanned<FilesystemMode>>,
    overlay_max_size_mb: Option<Spanned<u32>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SpanHoneypot {
    tcp_port: Option<Spanned<u32>>,
    dns_port: Option<Spanned<u32>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SpanGeneral {
    mode: Option<Spanned<Mode>>,
    score_threshold_throttle: Option<Spanned<u32>>,
    score_threshold_quarantine: Option<Spanned<u32>>,
}

/// SELinux types that are never an exclusion, listed or not, with why.
/// Anyone at an unconfined login can be in either.
pub const NEVER_EXCLUDED: &[(&str, &str)] = &[
    (
        "unconfined_t",
        "every root shell and many services run in it",
    ),
    (
        "aegis_box_t",
        "it's the box helper's unconfined domain, which any unconfined login can enter",
    ),
];

fn unconfined_warning(path: &Path, a: &Allowlist) -> Vec<Warning> {
    NEVER_EXCLUDED
        .iter()
        .filter(|(t, _)| a.excluded_selinux_domains.iter().any(|d| d == t))
        .map(|(t, why)| Warning {
            path: path.to_owned(),
            message: format!(
                "{t} is in excluded_selinux_domains; {why}, so this lets an attacker skip \
                 scoring; it is ignored"
            ),
        })
        .collect()
}

/// Where enforce mode looks for what it needs, so tests can point
/// elsewhere.
pub struct Host {
    pub lsm_file: PathBuf,
    /// Where nft may live; any one existing is enough.
    pub nft: Vec<PathBuf>,
    /// Holds `net/tcp` and `net/udp`.
    pub proc_root: PathBuf,
    /// Where criu may live; any one existing is enough.
    pub criu: Vec<PathBuf>,
    /// The helper's template unit.
    pub box_unit: PathBuf,
    /// How many box paths were looked up, so a test can see that
    /// `filesystem = "refuse"` looks up none.
    pub box_lookups: std::cell::Cell<u32>,
}

impl Host {
    pub fn real() -> Self {
        Self {
            lsm_file: "/sys/kernel/security/lsm".into(),
            nft: crate::enforce::nft::NFT_PATHS.map(PathBuf::from).into(),
            proc_root: "/proc".into(),
            criu: vec!["/usr/sbin/criu".into(), "/usr/bin/criu".into()],
            box_unit: "/usr/lib/systemd/system/aegis-box@.service".into(),
            box_lookups: Default::default(),
        }
    }

    fn box_file(&self, p: &Path) -> bool {
        self.box_lookups.set(self.box_lookups.get() + 1);
        p.is_file()
    }
}

impl Config {
    #[cfg(test)]
    pub fn load(main: &Path, dropin_dir: &Path, host: &Host) -> Result<Config, ConfigError> {
        Self::load_on(main, dropin_dir, host).map(|(c, _)| c)
    }

    /// Like `load`, plus warnings for settings that are legal but unwise.
    /// Drop-ins (`*.toml` in `dropin_dir`, lexical order) add to the
    /// allowlist lists. A pin in a later file replaces an earlier pin for
    /// the same path, including one from the main file.
    pub fn load_checked(
        main: &Path,
        dropin_dir: &Path,
    ) -> Result<(Config, Vec<Warning>), ConfigError> {
        Self::load_on(main, dropin_dir, &Host::real())
    }

    fn load_on(
        main: &Path,
        dropin_dir: &Path,
        host: &Host,
    ) -> Result<(Config, Vec<Warning>), ConfigError> {
        let src = read(main)?;
        let mut cfg: Config = parse(main, &src)?;

        let spans: Spans = parse(main, &src)?;
        let start = |o: &Option<Spanned<_>>| o.as_ref().map(|v| v.span().start);
        if cfg.general.mode == Mode::Enforce {
            let bpf_lsm = std::fs::read_to_string(&host.lsm_file)
                .is_ok_and(|l| l.trim().split(',').any(|m| m == "bpf"));
            let msg = if !bpf_lsm {
                Some("enforce mode needs the BPF LSM (see docs/preflight.md#bpf-lsm)")
            } else if !host.nft.iter().any(|p| p.is_file()) {
                Some("enforce mode needs nftables (dnf install nftables)")
            } else {
                None
            };
            if let Some(msg) = msg {
                return Err(ConfigError::at(
                    main,
                    &src,
                    spans.general.mode.as_ref().map(|v| v.span().start),
                    msg,
                ));
            }
        }
        if let Some(msg) = cfg.telemetry.otlp.as_ref().and_then(|o| o.validate().err()) {
            return Err(ConfigError::at(main, &src, None, msg));
        }
        if let Some(msg) = cfg
            .telemetry
            .webhook
            .iter()
            .find_map(|w| w.validate().err())
        {
            return Err(ConfigError::at(main, &src, None, msg));
        }
        let (thr, quar) = (
            cfg.general.score_threshold_throttle,
            cfg.general.score_threshold_quarantine,
        );
        if thr >= quar {
            let at = start(&spans.general.score_threshold_throttle)
                .or(start(&spans.general.score_threshold_quarantine));
            return Err(ConfigError::at(
                main,
                &src,
                at,
                format!(
                    "score_threshold_throttle ({thr}) must be below \
                     score_threshold_quarantine ({quar})"
                ),
            ));
        }
        let hp = &cfg.honeypot;
        if hp.tcp_port == hp.dns_port {
            let at = start(&spans.honeypot.dns_port).or(start(&spans.honeypot.tcp_port));
            return Err(ConfigError::at(
                main,
                &src,
                at,
                format!(
                    "tcp_port and dns_port must differ, both are {}",
                    hp.tcp_port
                ),
            ));
        }
        let q = &cfg.quarantine;
        if q.filesystem == FilesystemMode::Overlay && q.overlay_max_size_mb < OVERLAY_MIN_MB {
            let at = start(&spans.quarantine.overlay_max_size_mb).or(spans
                .quarantine
                .filesystem
                .as_ref()
                .map(|v| v.span().start));
            return Err(ConfigError::at(
                main,
                &src,
                at,
                format!(
                    "overlay_max_size_mb must be at least {OVERLAY_MIN_MB} with \
                     filesystem = \"overlay\", got {}",
                    q.overlay_max_size_mb
                ),
            ));
        }
        // The helper looks for its job only under the default directory,
        // and the policy labels only that one, so a box anywhere else
        // would fail every time.
        if q.filesystem == FilesystemMode::Overlay
            && cfg.incidents.dir != Path::new(aegis_proto::INCIDENTS)
        {
            let at = spans
                .incidents
                .dir
                .as_ref()
                .map(|v| v.span().start)
                .or(spans.quarantine.filesystem.as_ref().map(|v| v.span().start));
            return Err(ConfigError::at(
                main,
                &src,
                at,
                format!(
                    "filesystem = \"overlay\" needs [incidents] dir to be {}, the only \
                     directory the box helper and its SELinux policy use; got {}",
                    aegis_proto::INCIDENTS,
                    cfg.incidents.dir.display()
                ),
            ));
        }
        let mut warnings: Vec<Warning> = unconfined_warning(main, &cfg.allowlist)
            .into_iter()
            .collect();
        // Existence only: aegisd can't run criu under its policy. `criu
        // check` itself runs in preflight and before every migration, and
        // the migration's own pre-check is the gate. Audit mode never
        // boxes, and refuse looks at nothing new.
        if cfg.general.mode == Mode::Enforce && q.filesystem == FilesystemMode::Overlay {
            let mut missing = Vec::new();
            if !host.criu.iter().any(|p| host.box_file(p)) {
                missing.push("criu is not installed (dnf install criu)".to_string());
            }
            if !host.box_file(&host.box_unit) {
                missing.push(format!("{} is missing", host.box_unit.display()));
            }
            warnings.extend(missing.into_iter().map(|m| Warning {
                path: main.to_owned(),
                message: format!(
                    "quarantine.filesystem = \"overlay\" but {m}; until it is there, \
                     quarantines get v0.3 behaviour"
                ),
            }));
        }
        // Audit mode never reads [honeypot], so there is nothing to warn
        // about. The real gate is at quarantine time.
        if cfg.general.mode == Mode::Enforce
            && cfg.quarantine.network == NetworkMode::Honeypot
            && !aegis_proto::honeypot_listening(&host.proc_root, hp.tcp_port, hp.dns_port)
                .unwrap_or(false)
        {
            warnings.push(Warning {
                path: main.to_owned(),
                message: format!(
                    "quarantine.network = \"honeypot\" but nothing is listening on 0.0.0.0 \
                     TCP {} and UDP {}; until aegis-honeypot.socket is up, quarantines \
                     fall back to drop",
                    hp.tcp_port, hp.dns_port
                ),
            });
        }

        let mut files: Vec<PathBuf> = match std::fs::read_dir(dropin_dir) {
            Ok(rd) => rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.extension().is_some_and(|x| x == "toml")
                        && !p
                            .file_name()
                            .is_some_and(|n| n.as_encoded_bytes()[0] == b'.')
                        && p.metadata().is_ok_and(|m| m.is_file())
                })
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                return Err(ConfigError {
                    path: dropin_dir.to_owned(),
                    line_col: None,
                    message: e.to_string(),
                })
            }
        };
        files.sort();
        for f in files {
            let d: DropIn = parse(&f, &read(&f)?)?;
            warnings.extend(unconfined_warning(&f, &d.allowlist));
            let a = &mut cfg.allowlist;
            a.excluded_parent_processes
                .extend(d.allowlist.excluded_parent_processes);
            a.excluded_selinux_domains
                .extend(d.allowlist.excluded_selinux_domains);
            a.memfd_callers.extend(d.allowlist.memfd_callers);
            a.ptrace_tracers.extend(d.allowlist.ptrace_tracers);
            a.scan_binaries.extend(d.allowlist.scan_binaries);
            for (p, h) in d.allowlist.pinned {
                a.pinned.retain(|(q, _)| *q != p);
                a.pinned.push((p, h));
            }
        }

        Ok((cfg, warnings))
    }
}

/// The running config. A reload that fails leaves the old one in place.
pub struct ConfigHandle {
    main: PathBuf,
    dropin_dir: PathBuf,
    cur: RwLock<Arc<Config>>,
}

impl ConfigHandle {
    pub fn new(main: PathBuf, dropin_dir: PathBuf) -> Result<(Self, Vec<Warning>), ConfigError> {
        let (cfg, warnings) = Config::load_checked(&main, &dropin_dir)?;
        let h = Self {
            main,
            dropin_dir,
            cur: RwLock::new(Arc::new(cfg)),
        };
        Ok((h, warnings))
    }

    pub fn current(&self) -> Arc<Config> {
        self.cur.read().unwrap().clone()
    }

    pub fn reload(&self) -> Result<Vec<Warning>, ConfigError> {
        let (cfg, warnings) = Config::load_checked(&self.main, &self.dropin_dir)?;
        *self.cur.write().unwrap() = Arc::new(cfg);
        Ok(warnings)
    }
}

/// Where the honeypot reads its settings. Not in /run/aegis-v2, which is
/// 0700 root: the package's tmpfiles.d makes this directory 2750
/// root:aegis-honeypot, so the file takes the honeypot's group from it
/// with no user database lookup (one can reach systemd-userdbd, which
/// SELinux keeps aegisd from).
pub const HONEYPOT_FILE: &str = "/run/aegis-honeypot/config.toml";

/// Hands the honeypot `[honeypot]` and nothing else from `c`: the rest
/// of the config can hold webhook and OTLP secrets. Written whole or not
/// at all (temp file, then rename), 0640, its group from the setgid
/// directory. Only in honeypot mode; drop mode writes nothing, as v0.2.3
/// wrote nothing.
pub fn write_honeypot_file(c: &Config, path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if c.quarantine.network != NetworkMode::Honeypot {
        return Ok(());
    }
    let tmp = path.with_extension("toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    // The unit's UMask would leave the group out.
    f.set_permissions(std::fs::Permissions::from_mode(0o640))?;
    // Serialized whole, so a field added to HoneypotConfig can't be
    // left out of what the honeypot reads.
    #[derive(serde::Serialize)]
    struct Only<'a> {
        honeypot: &'a HoneypotConfig,
    }
    let text = toml::to_string(&Only {
        honeypot: &c.honeypot,
    })
    .map_err(std::io::Error::other)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!("aegis-cfg-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("allowlist.d")).unwrap();
            Self(d)
        }
        fn main(&self, body: &str) -> PathBuf {
            let p = self.0.join("config.toml");
            std::fs::write(&p, body).unwrap();
            p
        }
        fn dropin(&self, name: &str, body: &str) {
            std::fs::write(self.0.join("allowlist.d").join(name), body).unwrap();
        }
        fn dir(&self) -> PathBuf {
            self.0.join("allowlist.d")
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A host with neither the BPF LSM nor nft, whatever this machine has.
    fn bare(t: &Dir) -> Host {
        Host {
            lsm_file: t.0.join("no-lsm"),
            nft: vec![t.0.join("no-nft")],
            proc_root: t.0.join("no-proc"),
            criu: vec![t.0.join("no-criu")],
            box_unit: t.0.join("no-unit"),
            box_lookups: Default::default(),
        }
    }

    fn load(t: &Dir, body: &str) -> Result<Config, ConfigError> {
        Config::load(&t.main(body), &t.dir(), &bare(t))
    }

    #[test]
    fn honeypot_file_holds_only_honeypot_settings() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let t = Dir::new("hp-file");
        // As tmpfiles.d makes it: the file takes the group from here.
        let dir = t.0.join("aegis-honeypot");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::chown(&dir, None, Some(4242)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2750)).unwrap();
        let path = dir.join("config.toml");
        let c = load(
            &t,
            "[quarantine]\nnetwork = \"honeypot\"\n[honeypot]\nsession_seconds = 9\n\
             [telemetry.otlp]\nendpoint = \"https://h:4318\"\n\
             [telemetry.otlp.headers]\nAuthorization = \"Bearer s3cret\"\n",
        )
        .unwrap();
        write_honeypot_file(&c, &path).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains("s3cret"), "{body}");
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Only {
            honeypot: HoneypotConfig,
        }
        assert_eq!(toml::from_str::<Only>(&body).unwrap().honeypot, c.honeypot);
        let m = std::fs::metadata(&path).unwrap();
        assert_eq!((m.mode() & 0o7777, m.gid()), (0o640, 4242));
        assert!(!path.with_extension("toml.tmp").exists());
    }

    #[test]
    fn drop_mode_writes_no_honeypot_file() {
        let t = Dir::new("hp-drop");
        let path = t.0.join("aegis-honeypot.toml");
        for body in [
            "",
            "[quarantine]\nnetwork = \"drop\"\n[honeypot]\ntcp_port = 3000\n",
        ] {
            let c = load(&t, body).unwrap();
            write_honeypot_file(&c, &path).unwrap();
            assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 2, "{body:?}");
            assert!(!path.exists());
        }
    }

    #[test]
    fn otlp_config_validates() {
        let t = Dir::new("otlp");
        let c = load(
            &t,
            "[telemetry.otlp]\nendpoint = \"https://h:4318\"\n[telemetry.otlp.headers]\nAuthorization = \"Bearer s3cret\"\n",
        )
        .unwrap();
        let o = c.telemetry.otlp.unwrap();
        assert_eq!(o.timeout_secs, 5);
        assert!(!format!("{o:?}").contains("s3cret"));
        for bad in [
            "endpoint = \"ftp://h\"",
            "endpoint = \"https://user:pw@h:4318\"",
            "endpoint = \"http://h\\nX: y\"",
            "endpoint = \"http://h\"\ntimeout_secs = 0",
            "endpoint = \"http://h\"\n[telemetry.otlp.headers]\n\"Bad Name\" = \"v\"",
            "endpoint = \"http://h\"\n[telemetry.otlp.headers]\nX = \"a\\r\\nB: c\"",
            "endpoint = \"http:///v1/logs\"",
            "endpoint = \"http://:4318\"",
            "endpoint = \"https://\"",
            "endpoint = \"http://[]:4318\"",
            "endpoint = \"http://?x\"",
            "endpoint = \"http://[::1\"",
            "endpoint = \"http://[::1/v1/logs\"",
            "endpoint = \"http://[::1]x:4318\"",
            "endpoint = \"http://[zz]\"",
            "endpoint = \"http://[[::1]]\"",
            "endpoint = \"http://[::1]]\"",
            "endpoint = \"http://h[::1]\"",
            "endpoint = \"http://h:abc\"",
            "endpoint = \"http://h:99999\"",
            "endpoint = \"http://h:0\"",
            "endpoint = \"http://[::1]:8a\"",
            "endpoint = \"http://hé/x\"",
            "endpoint = \"http://h\\\\x/y\"",
            "endpoint = \"http://h%41/\"",
            "endpoint = \"http://h/a<b>\"",
            "endpoint = \"http://h/\\tx\"",
            "endpoint = \"http://h/v1/logs?k=v\"",
            "endpoint = \"http://h#x\"",
        ] {
            let r = load(&t, &format!("[telemetry.otlp]\n{bad}\n"));
            assert!(r.is_err(), "{bad}");
        }
        for good in [
            "http://h",
            "http://h:4318/v1/logs",
            "http://[::1]:4318",
            "https://[fd00::1]/v1/logs",
            "http://[::1]",
            "http://[::1]/p",
            "http://h:",
            "http://h./x",
            "http://h_1.example-2:65535",
        ] {
            let r = load(&t, &format!("[telemetry.otlp]\nendpoint = {good:?}\n"));
            assert!(r.is_ok(), "{good}: {r:?}");
        }
        let e = load(&t, "[telemetry.otlp]\nendpoint = \"http:///v1/logs\"\n").unwrap_err();
        assert_eq!(
            e.message,
            "otlp endpoint has no host (got \"http:///v1/logs\")"
        );
        let e = load(&t, "[telemetry.otlp]\nendpoint = \"http://h/a b\"\n").unwrap_err();
        assert_eq!(e.message, "otlp endpoint must not contain spaces");
        let e = load(&t, "[telemetry.otlp]\nendpoint = \"http://[::1:4318\"\n").unwrap_err();
        assert_eq!(e.message, "otlp endpoint has a bad [IPv6] host");
        let e = load(&t, "[telemetry.otlp]\nendpoint = \"http://h:abc\"\n").unwrap_err();
        assert_eq!(
            e.message,
            "otlp endpoint port must be a number from 1 to 65535"
        );
    }

    #[test]
    fn webhook_config_validates() {
        let t = Dir::new("webhook");
        let c = load(
            &t,
            "[[telemetry.webhook]]\nurl = \"https://h/x\"\nformat = \"slack\"\n[telemetry.webhook.headers]\nAuthorization = \"Bearer s3cret\"\n[[telemetry.webhook]]\nurl = \"http://h\"\n",
        )
        .unwrap();
        let w = &c.telemetry.webhook;
        assert_eq!(
            (w[0].format, w[1].format),
            (WebhookFormat::Slack, WebhookFormat::Json)
        );
        assert_eq!(w[1].timeout_secs, 5);
        assert!(!format!("{:?}", w[0]).contains("s3cret"));
        for bad in [
            "url = \"ftp://h\"",
            "url = \"https://hooks.example.com/T0/s3cret@h\"\nformat = \"xml\"",
            "url = \"https://user:pw@h/x\"",
            "url = \"http://h\"\ntimeout_secs = 0",
            "url = \"http://h\"\n[telemetry.webhook.headers]\nX = \"a\\r\\nB: c\"",
            "url = \"https:///x\"",
            "url = \"https://:8443/hook\"",
            "url = \"https://h:abc/x\"",
            "url = \"https://h?x=a b\"",
        ] {
            let r = load(&t, &format!("[[telemetry.webhook]]\n{bad}\n"));
            assert!(r.is_err(), "{bad}");
        }
        // The URL can carry a token, so the message leaves it out.
        let e = load(
            &t,
            "[[telemetry.webhook]]\nurl = \"https://:8443/s3cret\"\n",
        )
        .unwrap_err();
        assert_eq!(e.message, "webhook url has no host");
        let e = load(&t, "[[telemetry.webhook]]\nurl = \"https://[::1/s3cret\"\n").unwrap_err();
        assert_eq!(e.message, "webhook url has a bad [IPv6] host");
        // A query is the webhook's business, even with an @ in it.
        for good in [
            "https://h/hook?token=a@b",
            "https://h/hook#a@b",
            "https://[::1]:8443/x",
        ] {
            let r = load(&t, &format!("[[telemetry.webhook]]\nurl = {good:?}\n"));
            assert!(r.is_ok(), "{good}: {r:?}");
        }
        let e = load(&t, "[[telemetry.webhook]]\nurl = \"https://h/a b\"\n").unwrap_err();
        assert_eq!(e.message, "webhook url must not contain spaces");
    }

    #[test]
    fn defaults_match_spec() {
        let t = Dir::new("defaults");
        let c = load(&t, "").unwrap();
        assert_eq!(c.general.mode, Mode::Audit);
        assert_eq!(c.general.score_threshold_throttle, 50);
        assert_eq!(c.general.score_threshold_quarantine, 80);
        assert_eq!(c.quarantine.overlay_max_size_mb, 512);
        assert_eq!(c.quarantine.auto_expire_seconds, 3600);
        assert_eq!(c.throttle.cpu_quota_percent, 25);
        assert_eq!(c.throttle.memory_high_mb, 256);
        assert_eq!(c.quarantine.network, NetworkMode::Drop);
        assert_eq!(c.quarantine.filesystem, FilesystemMode::Refuse);
        assert_eq!(c.quarantine.filesystem.as_str(), "refuse");
        let b = &c.boxed;
        assert_eq!(
            (b.max_incidents, b.max_memory_mb, b.max_tasks, b.keep_images),
            (4, 1024, 256, false)
        );
        let h = &c.honeypot;
        assert_eq!(
            (h.tcp_port, h.dns_port, h.max_session_bytes),
            (2580, 2553, 4194304)
        );
        assert_eq!(
            (h.session_seconds, h.max_tasks, h.max_incidents),
            (300, 256, 32)
        );
        assert_eq!(c.scoring.half_life_secs, 30.0);
        assert_eq!(c.scoring.weights.tmp_exec, 25.0);
        let w = &c.scoring.weights;
        assert_eq!(
            (
                w.tmp_exec,
                w.memfd_create,
                w.memfd_exec,
                w.ptrace_system_daemon,
                w.egress_scan
            ),
            (25.0, 20.0, 65.0, 45.0, 40.0)
        );
        let sc = &c.scoring.scan;
        assert_eq!(
            (sc.window_secs, sc.distinct_targets, sc.failed_connects),
            (2.0, 20, 10)
        );
        assert_eq!(
            c.incidents.dir,
            PathBuf::from("/var/lib/aegis-v2/incidents")
        );
        assert_eq!(
            c.telemetry,
            TelemetryConfig {
                jsonl: None,
                otlp: None,
                webhook: vec![]
            }
        );
        assert_eq!(c.allowlist, Allowlist::default());
        assert_eq!(c, Config::default());
    }

    #[test]
    fn enforce_refused_without_bpf_lsm() {
        let t = Dir::new("enforce-lsm");
        let host = bare(&t);
        std::fs::write(&host.lsm_file, "lockdown,capability,selinux\n").unwrap();
        std::fs::write(&host.nft[0], "").unwrap();
        let m = t.main("[general]\nmode = \"enforce\"\n");
        let e = Config::load(&m, &t.dir(), &host).unwrap_err();
        assert_eq!(
            e.message,
            "enforce mode needs the BPF LSM (see docs/preflight.md#bpf-lsm)"
        );
        assert_eq!(e.line_col, Some((2, 8)));
        // Neither file at all: still the LSM message, first.
        let e = load(&t, "[general]\nmode = \"enforce\"\n").unwrap_err();
        assert!(e.message.contains("BPF LSM"), "{e}");
    }

    #[test]
    fn enforce_refused_without_nft() {
        let t = Dir::new("enforce-nft");
        let host = bare(&t);
        std::fs::write(&host.lsm_file, "lockdown,bpf\n").unwrap();
        let m = t.main("[general]\nmode = \"enforce\"\n");
        let e = Config::load(&m, &t.dir(), &host).unwrap_err();
        assert_eq!(
            e.message,
            "enforce mode needs nftables (dnf install nftables)"
        );
        assert_eq!(e.line_col, Some((2, 8)));
    }

    #[test]
    fn enforce_accepted_with_lsm_and_nft() {
        let t = Dir::new("enforce-ok");
        let host = bare(&t);
        std::fs::write(&host.lsm_file, "lockdown,capability,selinux,bpf\n").unwrap();
        std::fs::write(&host.nft[0], "").unwrap();
        let m = t.main("[general]\nmode = \"enforce\"\n");
        let c = Config::load(&m, &t.dir(), &host).unwrap();
        assert_eq!(c.general.mode, Mode::Enforce);
    }

    #[test]
    fn throttle_must_be_below_quarantine() {
        let t = Dir::new("thresholds");
        let e = load(
            &t,
            "[general]\nscore_threshold_throttle = 90\nscore_threshold_quarantine = 80\n",
        )
        .unwrap_err();
        assert!(e.message.contains("must be below"), "{e}");
        assert_eq!(e.line_col.unwrap().0, 2);
    }

    #[test]
    fn unknown_key_is_error_with_line_number() {
        let t = Dir::new("unknown");
        let e = load(&t, "[general]\nmode = \"audit\"\nbogus = 1\n").unwrap_err();
        assert_eq!(e.line_col.unwrap().0, 3, "{e}");
        assert!(e.to_string().contains("config.toml:3:"), "{e}");
        assert!(e.message.contains("bogus"), "{e}");
    }

    #[test]
    fn dropins_merge_in_lexical_order() {
        let t = Dir::new("dropins");
        t.dropin(
            "10-b.toml",
            "[allowlist]\nexcluded_parent_processes = [\"/usr/bin/b\"]\n",
        );
        t.dropin(
            "00-a.toml",
            "[allowlist]\nexcluded_parent_processes = [\"/usr/bin/a\"]\n",
        );
        t.dropin("ignored.txt", "not toml at all");
        let c = load(&t, "").unwrap();
        assert_eq!(
            c.allowlist.excluded_parent_processes,
            [PathBuf::from("/usr/bin/a"), PathBuf::from("/usr/bin/b")]
        );
    }

    #[test]
    fn aegisctl_merge_allow_rules_load_as_a_drop_in() {
        use aegisctl::merge::{add_rule, allow_rule};
        let t = Dir::new("allow-rule");
        let h = |c: char| c.to_string().repeat(64);
        // Each root fired these itself, so each is on its lists.
        let fired = |exe: &str, sigs: &[&str]| {
            let ev: Vec<_> = sigs
                .iter()
                .map(|s| serde_json::json!({"signal": s}))
                .collect();
            let inc = serde_json::json!({"root": {"tgid": 7, "start_time_ns": 1, "exe": exe},
                "evidence": ev});
            let tl = vec![serde_json::json!({"tgid": 7, "start_time_ns": 1, "evidence": ev})];
            (inc, tl)
        };
        let (a, ta) = fired("/opt/a", &["memfd_exec", "egress_scan"]);
        let (b, tb) = fired("/opt/b b", &["ptrace_system_daemon", "tmp_exec"]);
        let mut f = add_rule("", &allow_rule(&a, &ta, &h('a'), Some(&h('a'))).unwrap().0).unwrap();
        f = add_rule(&f, &allow_rule(&b, &tb, &h('b'), Some(&h('b'))).unwrap().0).unwrap();
        // The file merge --allow owns.
        t.dropin("10-aegisctl.toml", &f);
        let c = load(&t, "").unwrap();
        let a = PathBuf::from("/opt/a");
        let b = PathBuf::from("/opt/b b");
        assert_eq!(c.allowlist.memfd_callers, std::slice::from_ref(&a));
        assert_eq!(c.allowlist.scan_binaries, std::slice::from_ref(&a));
        assert_eq!(c.allowlist.ptrace_tracers, std::slice::from_ref(&b));
        assert_eq!(c.allowlist.pinned, [(a, [0xaa; 32]), (b, [0xbb; 32])]);
    }

    #[test]
    fn later_dropin_replaces_pin_for_same_path() {
        let t = Dir::new("pins");
        let h = |c: char| c.to_string().repeat(64);
        t.dropin(
            "00.toml",
            &format!("[allowlist.pinned]\n\"/opt/x\" = \"{}\"\n", h('a')),
        );
        t.dropin(
            "10.toml",
            &format!("[allowlist.pinned]\n\"/opt/x\" = \"{}\"\n", h('B')),
        );
        let c = load(&t, "").unwrap();
        assert_eq!(c.allowlist.pinned, [(PathBuf::from("/opt/x"), [0xBB; 32])]);
    }

    #[test]
    fn bad_pin_hex_is_error_with_location() {
        let t = Dir::new("badpin");
        t.dropin("00.toml", "[allowlist.pinned]\n\"/opt/x\" = \"abc\"\n");
        let e = load(&t, "").unwrap_err();
        assert!(e.message.contains("64 hex"), "{e}");
        assert_eq!(e.line_col.unwrap().0, 2);
        assert!(e.path.ends_with("00.toml"));
        t.dropin(
            "00.toml",
            &format!("[allowlist.pinned]\n\"/opt/x\" = \"{}\"\n", "g".repeat(64)),
        );
        assert!(load(&t, "").is_err());
    }

    #[test]
    fn bare_parent_name_is_error() {
        let t = Dir::new("barename");
        let e = load(&t, "[allowlist]\nexcluded_parent_processes = [\"dnf\"]\n").unwrap_err();
        assert!(
            e.message.contains("absolute path") && e.message.contains("spoofed"),
            "{e}"
        );
        assert_eq!(e.line_col.unwrap().0, 2);
    }

    #[test]
    fn bad_scoring_values_rejected() {
        let t = Dir::new("scoring");
        assert!(load(&t, "[scoring.weights]\ntmp_exec = -1.0\n").is_err());
        assert!(load(&t, "[scoring.weights]\ntmp_exec = nan\n").is_err());
        assert!(load(&t, "[scoring]\nhalf_life_secs = 0.0\n").is_err());
        assert!(load(&t, "[scoring.weights]\ntmp_exec = 0.0\n").is_ok());
    }

    #[test]
    fn aegis_box_t_in_allowlist_warns() {
        let t = Dir::new("box-domain");
        let m =
            t.main("[allowlist]\nexcluded_selinux_domains = [\"aegis_box_t\", \"unconfined_t\"]\n");
        let (_, w) = Config::load_checked(&m, &t.dir()).unwrap();
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w.iter().any(|w| w.message.contains("aegis_box_t")));
        assert!(w.iter().any(|w| w.message.contains("unconfined_t")));
    }

    #[test]
    fn unconfined_t_in_allowlist_warns() {
        let t = Dir::new("unconfined");
        let m = t.main("[allowlist]\nexcluded_selinux_domains = [\"unconfined_t\"]\n");
        let (c, w) = Config::load_checked(&m, &t.dir()).unwrap();
        assert_eq!(c.allowlist.excluded_selinux_domains, ["unconfined_t"]);
        assert_eq!(w.len(), 1);
        assert!(w[0].message.contains("unconfined_t"));
    }

    #[test]
    fn reload_failure_keeps_previous() {
        let t = Dir::new("reload");
        let m = t.main("[quarantine]\noverlay_max_size_mb = 100\n");
        let h = ConfigHandle::new(m.clone(), t.dir()).unwrap().0;
        assert_eq!(h.current().quarantine.overlay_max_size_mb, 100);

        t.main("[quarantine]\noverlay_max_size_mb = 200\n");
        h.reload().unwrap();
        assert_eq!(h.current().quarantine.overlay_max_size_mb, 200);

        t.main("[quarantine]\noverlay_max_size_mb = \n");
        assert!(h.reload().is_err());
        assert_eq!(h.current().quarantine.overlay_max_size_mb, 200);
    }

    #[test]
    fn shipped_config_equals_defaults() {
        let t = Dir::new("shipped");
        let c = load(&t, include_str!("../../packaging/config.toml")).unwrap();
        assert_eq!(c, Config::default());

        // Serde fills missing keys, so equality alone would pass on a
        // file that left one out. Every key must be written down.
        let table: toml::Table = include_str!("../../packaging/config.toml").parse().unwrap();
        for key in [
            "general.mode",
            "general.score_threshold_throttle",
            "general.score_threshold_quarantine",
            "scoring.half_life_secs",
            "scoring.weights.tmp_exec",
            "scoring.weights.memfd_create",
            "scoring.weights.memfd_exec",
            "scoring.weights.ptrace_system_daemon",
            "scoring.weights.egress_scan",
            "scoring.scan.window_secs",
            "scoring.scan.distinct_targets",
            "scoring.scan.failed_connects",
            "quarantine.overlay_max_size_mb",
            "quarantine.auto_expire_seconds",
            "quarantine.network",
            "quarantine.filesystem",
            "box.max_incidents",
            "box.max_memory_mb",
            "box.max_tasks",
            "box.keep_images",
            "honeypot.tcp_port",
            "honeypot.dns_port",
            "honeypot.max_session_bytes",
            "honeypot.session_seconds",
            "honeypot.max_tasks",
            "honeypot.max_incidents",
            "throttle.cpu_quota_percent",
            "throttle.memory_high_mb",
            "incidents.dir",
        ] {
            let mut v = Some(&table);
            let mut leaf = None;
            for part in key.split('.') {
                leaf = v.and_then(|t| t.get(part));
                v = leaf.and_then(|x| x.as_table());
            }
            assert!(leaf.is_some(), "packaging/config.toml is missing {key}");
        }
    }

    #[test]
    fn dropin_unconfined_t_warns_with_its_own_path() {
        let t = Dir::new("dropin-unconfined");
        t.dropin(
            "00.toml",
            "[allowlist]\nexcluded_selinux_domains = [\"unconfined_t\"]\n",
        );
        let m = t.main("");
        let (_, w) = Config::load_checked(&m, &t.dir()).unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].path.ends_with("allowlist.d/00.toml"), "{}", w[0]);
    }

    #[test]
    fn handle_new_returns_startup_warnings() {
        let t = Dir::new("handle-warn");
        let m = t.main("[allowlist]\nexcluded_selinux_domains = [\"unconfined_t\"]\n");
        let (_, w) = ConfigHandle::new(m, t.dir()).unwrap();
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn spans_are_exact_for_inline_tables() {
        let t = Dir::new("spans");
        let e = load(
            &t,
            "[general]\nscore_threshold_quarantine = 60\n\"score_threshold_throttle\" = 70\n",
        )
        .unwrap_err();
        assert_eq!(e.line_col.unwrap().0, 3, "{e}");
        // `load` runs on a bare host, so enforce fails on its span.
        let e = load(&t, "[scoring]\n[general]\nmode = \"enforce\"\n").unwrap_err();
        assert_eq!(e.line_col.unwrap().0, 3);
        assert!(e.message.contains("BPF LSM"), "{e}");
        let e = load(&t, "general = { mode = \"enforce\" }\n").unwrap_err();
        assert_eq!(e.line_col.unwrap().0, 1);
    }

    #[test]
    fn honeypot_round_trip() {
        let t = Dir::new("hp-ok");
        let c = load(
            &t,
            "[quarantine]\nnetwork = \"honeypot\"\n[honeypot]\ntcp_port = 3000\n\
             dns_port = 3001\nmax_session_bytes = 10\nsession_seconds = 20\n\
             max_tasks = 30\nmax_incidents = 4\n",
        )
        .unwrap();
        assert_eq!(c.quarantine.network, NetworkMode::Honeypot);
        assert_eq!(c.quarantine.network.as_str(), "honeypot");
        assert_eq!(
            c.honeypot,
            HoneypotConfig {
                tcp_port: 3000,
                dns_port: 3001,
                max_session_bytes: 10,
                session_seconds: 20,
                max_tasks: 30,
                max_incidents: 4,
            }
        );
        // Audit mode accepts it and says nothing.
        let m = t.main("[quarantine]\nnetwork = \"honeypot\"\n");
        let (_, w) = Config::load_on(&m, &t.dir(), &bare(&t)).unwrap();
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn honeypot_errors_carry_their_line() {
        let t = Dir::new("hp-bad");
        for (body, line, msg) in [
            ("[quarantine]\nnetwork = \"open\"\n", 2, "open"),
            ("[honeypot]\ntcp_port = 80\n", 2, "1024 to 65535"),
            ("[honeypot]\n\ndns_port = 65536\n", 3, "1024 to 65535"),
            (
                "[honeypot]\ntcp_port = 4000\ndns_port = 4000\n",
                3,
                "must differ",
            ),
            ("[honeypot]\nmax_session_bytes = 0\n", 2, "at least 1"),
            ("[honeypot]\nsession_seconds = 0\n", 2, "at least 1"),
            ("[honeypot]\nmax_tasks = 0\n", 2, "at least 1"),
            ("[honeypot]\nmax_incidents = 0\n", 2, "at least 1"),
            ("[honeypot]\nbogus = 1\n", 2, "bogus"),
        ] {
            let e = load(&t, body).unwrap_err();
            assert_eq!(e.line_col.unwrap().0, line, "{body:?}: {e}");
            assert!(e.message.contains(msg), "{body:?}: {e}");
        }
        // Default ports are both fine and distinct when only one is set
        // to the other's default.
        let e = load(&t, "[honeypot]\ntcp_port = 2553\n").unwrap_err();
        assert!(e.message.contains("must differ"), "{e}");
    }

    #[test]
    fn honeypot_mode_warns_when_ports_are_not_listening() {
        let t = Dir::new("hp-warn");
        let host = bare(&t);
        std::fs::write(&host.lsm_file, "lockdown,bpf\n").unwrap();
        std::fs::write(&host.nft[0], "").unwrap();
        let m = t.main("[general]\nmode = \"enforce\"\n[quarantine]\nnetwork = \"honeypot\"\n");
        let (_, w) = Config::load_on(&m, &t.dir(), &host).unwrap();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].message.contains("TCP 2580 and UDP 2553"), "{}", w[0]);
        // With both listening, no warning.
        let net = host.proc_root.join("net");
        std::fs::create_dir_all(&net).unwrap();
        let head = "sl local rem st\n";
        std::fs::write(
            net.join("tcp"),
            format!("{head}0: 00000000:0A14 00000000:0000 0A 0:0\n"),
        )
        .unwrap();
        std::fs::write(
            net.join("udp"),
            format!("{head}0: 00000000:09F9 00000000:0000 07 0:0\n"),
        )
        .unwrap();
        let (_, w) = Config::load_on(&m, &t.dir(), &host).unwrap();
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn box_round_trip() {
        let t = Dir::new("box-ok");
        let c = load(
            &t,
            "[quarantine]\nfilesystem = \"overlay\"\nnetwork = \"drop\"\n\
             overlay_max_size_mb = 512\nauto_expire_seconds = 3600\n\
             [box]\nmax_incidents = 2\nmax_memory_mb = 256\nmax_tasks = 1\n\
             keep_images = true\n",
        )
        .unwrap();
        assert_eq!(c.quarantine.filesystem, FilesystemMode::Overlay);
        assert_eq!(c.quarantine.filesystem.as_str(), "overlay");
        assert_eq!(
            c.boxed,
            BoxConfig {
                max_incidents: 2,
                max_memory_mb: 256,
                max_tasks: 1,
                keep_images: true,
            }
        );
    }

    #[test]
    fn overlay_refuses_an_incidents_dir_the_helper_and_policy_dont_use() {
        let t = Dir::new("box-incidents");
        let e = load(
            &t,
            "[quarantine]\nfilesystem = \"overlay\"\n[incidents]\ndir = \"/srv/incidents\"\n",
        )
        .unwrap_err();
        assert_eq!(e.line_col.unwrap().0, 4, "{e}");
        for m in [
            "filesystem = \"overlay\"",
            "[incidents] dir",
            "/var/lib/aegis-v2/incidents",
        ] {
            assert!(e.message.contains(m), "{m}: {e}");
        }
        // The default, spelled out or with a trailing slash, is fine, and
        // so is any directory without a box.
        for dir in [
            "/var/lib/aegis-v2/incidents",
            "/var/lib/aegis-v2/incidents/",
        ] {
            load(
                &t,
                &format!("[quarantine]\nfilesystem = \"overlay\"\n[incidents]\ndir = \"{dir}\"\n"),
            )
            .unwrap();
        }
        load(&t, "[incidents]\ndir = \"/srv/incidents\"\n").unwrap();
    }

    #[test]
    fn box_errors_carry_their_line() {
        let t = Dir::new("box-bad");
        for (body, line, msg) in [
            (
                "[quarantine]\nfilesystem = \"overlay\"\noverlay_max_size_mb = 299\n",
                3,
                "at least 300",
            ),
            (
                "[quarantine]\noverlay_max_size_mb = 299\n\nfilesystem = \"overlay\"\n",
                2,
                "at least 300",
            ),
            ("[quarantine]\nfilesystem = \"tmpfs\"\n", 2, "tmpfs"),
            ("[box]\nmax_incidents = 0\n", 2, "at least 1"),
            ("[box]\n\nmax_tasks = 0\n", 3, "at least 1"),
            ("[box]\nmax_memory_mb = 255\n", 2, "at least 256"),
            ("[box]\nkeep_images = true\nbogus = 1\n", 3, "bogus"),
        ] {
            let e = load(&t, body).unwrap_err();
            assert_eq!(e.line_col.unwrap().0, line, "{body:?}: {e}");
            assert!(e.message.contains(msg), "{body:?}: {e}");
        }
        // Only a box needs the room.
        let c = load(&t, "[quarantine]\noverlay_max_size_mb = 299\n").unwrap();
        assert_eq!(c.quarantine.overlay_max_size_mb, 299);
        load(
            &t,
            "[quarantine]\nfilesystem = \"overlay\"\noverlay_max_size_mb = 300\n",
        )
        .unwrap();
    }

    #[test]
    fn overlay_mode_warns_when_criu_or_the_helper_is_missing() {
        let t = Dir::new("box-warn");
        let host = bare(&t);
        std::fs::write(&host.lsm_file, "lockdown,bpf\n").unwrap();
        std::fs::write(&host.nft[0], "").unwrap();
        let warns = |body: &str| {
            host.box_lookups.set(0);
            let (_, w) = Config::load_on(&t.main(body), &t.dir(), &host).unwrap();
            w.into_iter().map(|w| w.message).collect::<Vec<_>>()
        };
        let enforce = "[general]\nmode = \"enforce\"\n[quarantine]\nfilesystem = \"overlay\"\n";
        let w = warns(enforce);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("criu is not installed"), "{w:?}");
        assert!(w[1].contains("no-unit is missing"), "{w:?}");
        std::fs::write(&host.criu[0], "").unwrap();
        let w = warns(enforce);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("no-unit is missing"), "{w:?}");
        std::fs::write(&host.box_unit, "").unwrap();
        assert!(warns(enforce).is_empty());
        std::fs::remove_file(&host.criu[0]).unwrap();
        std::fs::remove_file(&host.box_unit).unwrap();
        // Audit mode never boxes: accepted, and nothing said.
        assert!(warns("[quarantine]\nfilesystem = \"overlay\"\n").is_empty());
        // Refuse looks at nothing new, enforce or not.
        for body in [
            "[general]\nmode = \"enforce\"\n",
            "[general]\nmode = \"enforce\"\n[quarantine]\nfilesystem = \"refuse\"\n",
        ] {
            assert!(warns(body).is_empty(), "{body}");
            assert_eq!(host.box_lookups.get(), 0, "{body}");
        }
    }

    #[test]
    fn dotfiles_and_directories_are_not_dropins() {
        let t = Dir::new("skip");
        t.dropin(".hidden.toml", "garbage ][");
        std::fs::create_dir(t.dir().join("dir.toml")).unwrap();
        assert!(load(&t, "").is_ok());
    }

    #[test]
    fn zero_counts_rejected() {
        let t = Dir::new("zero");
        for body in [
            "[scoring.scan]\ndistinct_targets = 0\n",
            "[scoring.scan]\nfailed_connects = 0\n",
            "[quarantine]\noverlay_max_size_mb = 0\n",
            "[quarantine]\nauto_expire_seconds = 0\n",
        ] {
            let e = load(&t, body).unwrap_err();
            assert!(e.message.contains("at least 1"), "{e}");
        }
    }

    #[test]
    fn throttle_limits_out_of_range_rejected() {
        let t = Dir::new("throttle");
        for (body, want) in [
            ("cpu_quota_percent = 0", "1 to 100"),
            ("cpu_quota_percent = 101", "1 to 100"),
            ("memory_high_mb = 15", "at least 16"),
        ] {
            let e = load(&t, &format!("[throttle]\n{body}\n")).unwrap_err();
            assert!(e.message.contains(want), "{e}");
        }
        let c = load(
            &t,
            "[throttle]\ncpu_quota_percent = 100\nmemory_high_mb = 16\n",
        )
        .unwrap();
        assert_eq!(
            (c.throttle.cpu_quota_percent, c.throttle.memory_high_mb),
            (100, 16)
        );
    }

    #[test]
    fn shipped_dropin_has_expected_parents_and_no_unconfined() {
        let t = Dir::new("shipped-dropin");
        t.dropin(
            "00-default.toml",
            include_str!("../../packaging/allowlist.d/00-default.toml"),
        );
        let m = t.main("");
        let (c, w) = Config::load_checked(&m, &t.dir()).unwrap();
        assert!(w.is_empty());
        let names: Vec<_> = c
            .allowlist
            .excluded_parent_processes
            .iter()
            .map(|p| p.to_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "/usr/bin/ansible-playbook",
                "/usr/bin/dnf",
                "/usr/bin/rpm",
                "/usr/bin/podman",
                "/usr/bin/cargo",
                "/usr/bin/pip3"
            ]
        );
        assert!(c.allowlist.excluded_selinux_domains.is_empty());
        let paths = |v: &[PathBuf]| {
            v.iter()
                .map(|p| p.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            paths(&c.allowlist.memfd_callers),
            [
                "/usr/bin/podman",
                "/usr/bin/pipewire",
                "/usr/bin/gnome-shell",
                "/usr/bin/runc",
                "/usr/bin/crun",
                "/usr/lib/systemd/systemd",
                "/usr/libexec/cockpit-tls"
            ]
        );
        assert_eq!(
            paths(&c.allowlist.ptrace_tracers),
            ["/usr/bin/gdb", "/usr/bin/strace", "/usr/bin/perf"]
        );
        assert_eq!(paths(&c.allowlist.scan_binaries), ["/usr/bin/nmap"]);

        // Every allowlist key is written down, as for config.toml.
        let table: toml::Table = include_str!("../../packaging/allowlist.d/00-default.toml")
            .parse()
            .unwrap();
        for key in [
            "excluded_parent_processes",
            "excluded_selinux_domains",
            "memfd_callers",
            "ptrace_tracers",
            "scan_binaries",
        ] {
            assert!(
                table["allowlist"].get(key).is_some(),
                "00-default.toml is missing allowlist.{key}"
            );
        }
    }

    #[test]
    fn the_shipped_helper_pin_loads_and_forgives_only_the_helper_by_hash() {
        // The package fills in the hash of the helper it ships.
        let t = Dir::new("helper-pin");
        let helper = PathBuf::from("/usr/libexec/aegis-v2/aegis-box");
        t.dropin(
            "00-default.toml",
            include_str!("../../packaging/allowlist.d/00-default.toml"),
        );
        t.dropin(
            "01-aegis-box.toml",
            &include_str!("../../packaging/allowlist.d/01-aegis-box.toml.in")
                .replace("@AEGIS_BOX_SHA256@", &"5a".repeat(32)),
        );
        let (c, w) = Config::load_checked(&t.main(""), &t.dir()).unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.allowlist.pinned, [(helper.clone(), [0x5a; 32])]);
        assert_eq!(c.allowlist.memfd_callers.last(), Some(&helper));
        assert_eq!(c.allowlist.memfd_callers.len(), 8);
        // Nothing else: no other list gains the helper.
        assert!(!c.allowlist.excluded_parent_processes.contains(&helper));
        assert!(!c.allowlist.ptrace_tracers.contains(&helper));
        assert!(!c.allowlist.scan_binaries.contains(&helper));
    }

    #[test]
    fn modifier_lists_merge_and_refuse_bare_names() {
        let t = Dir::new("modlists");
        t.dropin(
            "00.toml",
            "[allowlist]\nmemfd_callers = [\"/a\"]\nptrace_tracers = [\"/b\"]\nscan_binaries = [\"/c\"]\n",
        );
        t.dropin("10.toml", "[allowlist]\nmemfd_callers = [\"/d\"]\n");
        let c = load(&t, "[allowlist]\nscan_binaries = [\"/e\"]\n").unwrap();
        assert_eq!(
            c.allowlist.memfd_callers,
            [PathBuf::from("/a"), PathBuf::from("/d")]
        );
        assert_eq!(c.allowlist.ptrace_tracers, [PathBuf::from("/b")]);
        assert_eq!(
            c.allowlist.scan_binaries,
            [PathBuf::from("/e"), PathBuf::from("/c")]
        );
        for k in ["memfd_callers", "ptrace_tracers", "scan_binaries"] {
            let e = load(&t, &format!("[allowlist]\n{k} = [\"gdb\"]\n")).unwrap_err();
            assert!(e.message.contains("absolute path"), "{e}");
        }
    }
}
