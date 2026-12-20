use std::collections::VecDeque;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const RATIO_CONFIG_FILE: &str = "ratio-control.conf";
const MAX_RATIO_CONFIG_BYTES: usize = 32 * 1024;
const MAX_ANNOUNCE_LOG_ENTRIES: usize = 100;
const MAX_VIRTUAL_TICK_SECS: f64 = 300.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RatioMode {
    /// Report everything downloaded as uploaded, and everything uploaded as downloaded.
    Swap,
    /// Honest reporting: uploaded = real uploaded, downloaded = real downloaded.
    #[default]
    Normal,
    /// Report 0 downloaded to trackers while reporting real upload.
    GhostLeech,
    /// Scale reported upload/download deltas by configured multipliers.
    Multiplier,
    /// Add simulated upload traffic within a configured KiB/s range up to target ratio.
    VirtualSeed,
}

impl RatioMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Swap => "swap",
            Self::Normal => "normal",
            Self::GhostLeech => "ghost_leech",
            Self::Multiplier => "multiplier",
            Self::VirtualSeed => "virtual_seed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "swap" => Ok(Self::Swap),
            "normal" | "honest" => Ok(Self::Normal),
            "ghost_leech" | "ghost-leech" | "ghost" => Ok(Self::GhostLeech),
            "multiplier" | "mult" => Ok(Self::Multiplier),
            "virtual_seed" | "virtual-seed" | "stealth_seed" | "seed" => Ok(Self::VirtualSeed),
            _ => Err(format!("invalid ratio mode: {value}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LeftMode {
    #[default]
    Real,
    Zero,
    Full,
}

impl LeftMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Real => "real",
            Self::Zero => "zero",
            Self::Full => "full",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "real" => Ok(Self::Real),
            "zero" | "0" | "seeder" => Ok(Self::Zero),
            "full" | "leecher" => Ok(Self::Full),
            _ => Err(format!("invalid left mode: {value}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ClientEmulation {
    #[default]
    Rustorrent,
    QBittorrent5,
    QBittorrent4,
    Transmission4,
    Deluge2,
    UTorrent3,
    RTorrent,
}

impl ClientEmulation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rustorrent => "rustorrent",
            Self::QBittorrent5 => "qbittorrent_5",
            Self::QBittorrent4 => "qbittorrent_4",
            Self::Transmission4 => "transmission_4",
            Self::Deluge2 => "deluge_2",
            Self::UTorrent3 => "utorrent_3",
            Self::RTorrent => "rtorrent",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rustorrent" | "native" => Ok(Self::Rustorrent),
            "qbittorrent_5" | "qbittorrent5" | "qb5" => Ok(Self::QBittorrent5),
            "qbittorrent_4" | "qbittorrent4" | "qb4" => Ok(Self::QBittorrent4),
            "transmission_4" | "transmission4" | "tr4" => Ok(Self::Transmission4),
            "deluge_2" | "deluge2" | "de2" => Ok(Self::Deluge2),
            "utorrent_3" | "utorrent3" | "ut3" => Ok(Self::UTorrent3),
            "rtorrent" | "lt" => Ok(Self::RTorrent),
            _ => Err(format!("invalid client emulation: {value}")),
        }
    }

    pub fn peer_id_prefix(self) -> &'static [u8; 8] {
        match self {
            Self::Rustorrent => b"-RT0001-",
            Self::QBittorrent5 => b"-qB5030-",
            Self::QBittorrent4 => b"-qB4670-",
            Self::Transmission4 => b"-TR4060-",
            Self::Deluge2 => b"-DE2110-",
            Self::UTorrent3 => b"-UT360W-",
            Self::RTorrent => b"-lt0D80-",
        }
    }

    pub fn user_agent(self) -> &'static str {
        match self {
            Self::Rustorrent => "rustorrent/0.1",
            Self::QBittorrent5 => "qBittorrent/5.0.3",
            Self::QBittorrent4 => "qBittorrent/4.6.7",
            Self::Transmission4 => "Transmission/4.0.6",
            Self::Deluge2 => "Deluge/2.1.1",
            Self::UTorrent3 => "uTorrent/3600",
            Self::RTorrent => "rtorrent/0.9.8/0.13.8",
        }
    }
}

pub fn emulate_peer_id(base: [u8; 20], emulation: ClientEmulation) -> [u8; 20] {
    let mut out = base;
    out[..8].copy_from_slice(emulation.peer_id_prefix());
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct RatioControlConfig {
    pub mode: RatioMode,
    pub left_mode: LeftMode,
    pub suppress_completed: bool,
    pub dry_run: bool,
    pub up_multiplier: f64,
    pub down_multiplier: f64,
    pub down_to_up_multiplier: f64,
    pub sim_up_min_kbps: u64,
    pub sim_up_max_kbps: u64,
    pub target_ratio: f64,
    pub require_peers: bool,
    pub client_emulation: ClientEmulation,
}

impl Default for RatioControlConfig {
    fn default() -> Self {
        Self {
            mode: RatioMode::Normal,
            left_mode: LeftMode::Real,
            suppress_completed: false,
            dry_run: true,
            up_multiplier: 1.0,
            down_multiplier: 1.0,
            down_to_up_multiplier: 1.0,
            sim_up_min_kbps: 256,
            sim_up_max_kbps: 2048,
            target_ratio: 0.0,
            require_peers: true,
            client_emulation: ClientEmulation::Rustorrent,
        }
    }
}

impl RatioControlConfig {
    pub fn sanitize(&mut self) {
        self.up_multiplier = clamp_finite(self.up_multiplier, 0.0, 1000.0, 1.0);
        self.down_multiplier = clamp_finite(self.down_multiplier, 0.0, 1000.0, 1.0);
        self.down_to_up_multiplier = clamp_finite(self.down_to_up_multiplier, 0.0, 1000.0, 1.0);
        self.sim_up_min_kbps = self.sim_up_min_kbps.min(1_000_000);
        self.sim_up_max_kbps = self.sim_up_max_kbps.min(1_000_000);
        if self.sim_up_max_kbps < self.sim_up_min_kbps {
            self.sim_up_max_kbps = self.sim_up_min_kbps;
        }
        self.target_ratio = clamp_finite(self.target_ratio, 0.0, 1000.0, 0.0);
    }

    pub fn encode_conf(&self) -> String {
        format!(
            "mode = {}\nleft_mode = {}\nsuppress_completed = {}\ndry_run = {}\nup_multiplier = {:.3}\ndown_multiplier = {:.3}\ndown_to_up_multiplier = {:.3}\nsim_up_min_kbps = {}\nsim_up_max_kbps = {}\ntarget_ratio = {:.3}\nrequire_peers = {}\nclient_emulation = {}\n",
            self.mode.as_str(),
            self.left_mode.as_str(),
            self.suppress_completed,
            self.dry_run,
            self.up_multiplier,
            self.down_multiplier,
            self.down_to_up_multiplier,
            self.sim_up_min_kbps,
            self.sim_up_max_kbps,
            self.target_ratio,
            self.require_peers,
            self.client_emulation.as_str(),
        )
    }

    pub fn parse_conf(text: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!("ratio-control.conf line {} invalid", idx + 1));
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "mode" => cfg.mode = RatioMode::parse(val)?,
                "left_mode" => cfg.left_mode = LeftMode::parse(val)?,
                "suppress_completed" => cfg.suppress_completed = parse_bool_strict(val, &key)?,
                "dry_run" => cfg.dry_run = parse_bool_strict(val, &key)?,
                "up_multiplier" => cfg.up_multiplier = parse_f64_strict(val, &key)?,
                "down_multiplier" => cfg.down_multiplier = parse_f64_strict(val, &key)?,
                "down_to_up_multiplier" => cfg.down_to_up_multiplier = parse_f64_strict(val, &key)?,
                "sim_up_min_kbps" => cfg.sim_up_min_kbps = parse_u64_strict(val, &key)?,
                "sim_up_max_kbps" => cfg.sim_up_max_kbps = parse_u64_strict(val, &key)?,
                "target_ratio" => cfg.target_ratio = parse_f64_strict(val, &key)?,
                "require_peers" => cfg.require_peers = parse_bool_strict(val, &key)?,
                "client_emulation" => cfg.client_emulation = ClientEmulation::parse(val)?,
                _ => {}
            }
        }
        cfg.sanitize();
        Ok(cfg)
    }
}

fn clamp_finite(value: f64, min: f64, max: f64, fallback: f64) -> f64 {
    if value.is_finite() {
        value.clamp(min, max)
    } else {
        fallback
    }
}

fn parse_bool_strict(value: &str, key: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean for {key}: {value}")),
    }
}

fn parse_f64_strict(value: &str, key: &str) -> Result<f64, String> {
    value
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(|| format!("invalid number for {key}: {value}"))
}

fn parse_u64_strict(value: &str, key: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("invalid integer for {key}: {value}"))
}

pub fn load_saved_config(download_dir: &Path) -> Option<RatioControlConfig> {
    let path = download_dir.join(".rustorrent").join(RATIO_CONFIG_FILE);
    let bytes = crate::read_file_limited(&path, MAX_RATIO_CONFIG_BYTES, true).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    RatioControlConfig::parse_conf(text).ok()
}

pub fn save_config(download_dir: &Path, cfg: &RatioControlConfig) -> Result<(), String> {
    let path = download_dir.join(".rustorrent").join(RATIO_CONFIG_FILE);
    crate::write_atomic_file(
        &path,
        cfg.encode_conf().as_bytes(),
        "ratio control config",
        false,
        true,
    )
    .map_err(|err| format!("could not save ratio control config: {err}"))
}

#[derive(Clone, Debug)]
pub struct TorrentRatioLedger {
    pub mode_override: Option<RatioMode>,
    pub last_real_down: u64,
    pub last_real_up: u64,
    pub reported_down: u64,
    pub reported_up: u64,
    pub virtual_up_added: u64,
    frac_down: f64,
    frac_up: f64,
    last_virtual_tick: Option<Instant>,
}

impl TorrentRatioLedger {
    pub fn new(
        last_real_down: u64,
        last_real_up: u64,
        reported_down: u64,
        reported_up: u64,
        virtual_up_added: u64,
        mode_override: Option<RatioMode>,
    ) -> Self {
        Self {
            mode_override,
            last_real_down,
            last_real_up,
            reported_down,
            reported_up,
            virtual_up_added,
            frac_down: 0.0,
            frac_up: 0.0,
            last_virtual_tick: None,
        }
    }

    pub fn effective_mode(&self, global: &RatioControlConfig) -> RatioMode {
        self.mode_override.unwrap_or(global.mode)
    }

    pub fn advance_stats(
        &mut self,
        real_down: u64,
        real_up: u64,
        total_length: u64,
        active_peers: usize,
        known_peers: usize,
        cfg: &RatioControlConfig,
        now: Instant,
    ) -> (u64, u64) {
        self.advance_stats_with_sample(
            real_down,
            real_up,
            total_length,
            active_peers,
            known_peers,
            cfg,
            now,
            crate::system_entropy_u64(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn advance_stats_with_sample(
        &mut self,
        real_down: u64,
        real_up: u64,
        total_length: u64,
        active_peers: usize,
        known_peers: usize,
        cfg: &RatioControlConfig,
        now: Instant,
        entropy: u64,
    ) -> (u64, u64) {
        let delta_down = real_down.saturating_sub(self.last_real_down);
        let delta_up = real_up.saturating_sub(self.last_real_up);
        self.last_real_down = self.last_real_down.max(real_down);
        self.last_real_up = self.last_real_up.max(real_up);

        let mode = self.effective_mode(cfg);
        match mode {
            RatioMode::Swap => {
                self.reported_up = self.reported_up.saturating_add(delta_down);
                self.reported_down = self.reported_down.saturating_add(delta_up);
                self.last_virtual_tick = None;
            }
            RatioMode::Normal => {
                self.reported_up = self.reported_up.saturating_add(delta_up);
                self.reported_down = self.reported_down.saturating_add(delta_down);
                self.last_virtual_tick = None;
            }
            RatioMode::GhostLeech => {
                self.reported_up = self.reported_up.saturating_add(delta_up);
                self.last_virtual_tick = None;
            }
            RatioMode::Multiplier => {
                self.frac_up += (delta_up as f64) * cfg.up_multiplier
                    + (delta_down as f64) * cfg.down_to_up_multiplier;
                self.frac_down += (delta_down as f64) * cfg.down_multiplier;
                let whole_up = self.frac_up.floor();
                let whole_down = self.frac_down.floor();
                if whole_up >= 1.0 && whole_up.is_finite() {
                    let add = whole_up as u64;
                    self.reported_up = self.reported_up.saturating_add(add);
                    self.frac_up -= add as f64;
                }
                if whole_down >= 1.0 && whole_down.is_finite() {
                    let add = whole_down as u64;
                    self.reported_down = self.reported_down.saturating_add(add);
                    self.frac_down -= add as f64;
                }
                self.last_virtual_tick = None;
            }
            RatioMode::VirtualSeed => {
                self.frac_up += (delta_up as f64) * cfg.up_multiplier;
                self.frac_down += (delta_down as f64) * cfg.down_multiplier;
                let whole_up = self.frac_up.floor();
                let whole_down = self.frac_down.floor();
                if whole_up >= 1.0 && whole_up.is_finite() {
                    let add = whole_up as u64;
                    self.reported_up = self.reported_up.saturating_add(add);
                    self.frac_up -= add as f64;
                }
                if whole_down >= 1.0 && whole_down.is_finite() {
                    let add = whole_down as u64;
                    self.reported_down = self.reported_down.saturating_add(add);
                    self.frac_down -= add as f64;
                }

                let prev_tick = self.last_virtual_tick.replace(now);
                if let Some(prev) = prev_tick {
                    let dt = now
                        .saturating_duration_since(prev)
                        .as_secs_f64()
                        .min(MAX_VIRTUAL_TICK_SECS);
                    let peers_ok = !cfg.require_peers || active_peers > 0 || known_peers > 0;
                    if dt > 0.0 && peers_ok && cfg.sim_up_max_kbps > 0 {
                        let min_kbps = cfg.sim_up_min_kbps.min(cfg.sim_up_max_kbps);
                        let span = cfg.sim_up_max_kbps.saturating_sub(min_kbps);
                        let chosen_kbps = if span == 0 {
                            min_kbps
                        } else {
                            min_kbps.saturating_add(entropy % (span + 1))
                        };
                        let mut sim_bytes = ((chosen_kbps as f64) * 1024.0 * dt).round() as u64;
                        if cfg.target_ratio > 0.0 {
                            let denom = if self.reported_down > 0 {
                                self.reported_down
                            } else {
                                total_length.max(1)
                            };
                            let max_up = ((denom as f64) * cfg.target_ratio).floor();
                            if max_up.is_finite() && max_up >= 0.0 {
                                let cap = max_up as u64;
                                sim_bytes = sim_bytes.min(cap.saturating_sub(self.reported_up));
                            }
                        }
                        if sim_bytes > 0 {
                            self.reported_up = self.reported_up.saturating_add(sim_bytes);
                            self.virtual_up_added = self.virtual_up_added.saturating_add(sim_bytes);
                        }
                    }
                }
            }
        }

        (self.reported_up, self.reported_down)
    }
}

#[derive(Clone, Debug)]
pub struct AnnouncePayload {
    pub mode: RatioMode,
    pub wire_uploaded: u64,
    pub wire_downloaded: u64,
    pub wire_left: u64,
    pub wire_event: Option<String>,
    pub simulated_uploaded: u64,
    pub simulated_downloaded: u64,
    #[allow(dead_code)]
    pub simulated_left: u64,
    pub peer_id: [u8; 20],
    pub user_agent: &'static str,
    pub dry_run: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_announce(
    ledger: &mut TorrentRatioLedger,
    cfg: &RatioControlConfig,
    base_peer_id: [u8; 20],
    real_uploaded: u64,
    real_downloaded: u64,
    real_left: u64,
    total_length: u64,
    real_event: Option<&str>,
    active_peers: usize,
    known_peers: usize,
) -> AnnouncePayload {
    let (sim_up, sim_down) = ledger.advance_stats(
        real_downloaded,
        real_uploaded,
        total_length,
        active_peers,
        known_peers,
        cfg,
        Instant::now(),
    );
    let mode = ledger.effective_mode(cfg);
    let sim_left = match cfg.left_mode {
        LeftMode::Real => real_left,
        LeftMode::Zero => 0,
        LeftMode::Full => total_length,
    };
    let sim_event = if cfg.suppress_completed && real_event == Some("completed") {
        None
    } else {
        real_event.map(str::to_string)
    };
    let peer_id = emulate_peer_id(base_peer_id, cfg.client_emulation);
    let user_agent = cfg.client_emulation.user_agent();

    if cfg.dry_run {
        AnnouncePayload {
            mode,
            wire_uploaded: real_uploaded,
            wire_downloaded: real_downloaded,
            wire_left: real_left,
            wire_event: real_event.map(str::to_string),
            simulated_uploaded: sim_up,
            simulated_downloaded: sim_down,
            simulated_left: sim_left,
            peer_id,
            user_agent,
            dry_run: true,
        }
    } else {
        AnnouncePayload {
            mode,
            wire_uploaded: sim_up,
            wire_downloaded: sim_down,
            wire_left: sim_left,
            wire_event: sim_event,
            simulated_uploaded: sim_up,
            simulated_downloaded: sim_down,
            simulated_left: sim_left,
            peer_id,
            user_agent,
            dry_run: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AnnounceLogEntry {
    pub timestamp_secs: u64,
    pub torrent_name: String,
    pub tracker_label: String,
    pub mode: String,
    pub dry_run: bool,
    pub wire_uploaded: u64,
    pub wire_downloaded: u64,
    pub wire_left: u64,
    pub sim_uploaded: u64,
    pub sim_downloaded: u64,
    pub event: String,
    pub client: String,
    pub ok: bool,
    pub detail: String,
}

static ANNOUNCE_LOG: OnceLock<Mutex<VecDeque<AnnounceLogEntry>>> = OnceLock::new();

fn announce_log_store() -> &'static Mutex<VecDeque<AnnounceLogEntry>> {
    ANNOUNCE_LOG.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_ANNOUNCE_LOG_ENTRIES)))
}

pub fn record_announce_log(entry: AnnounceLogEntry) {
    let mut guard = announce_log_store()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    if guard.len() >= MAX_ANNOUNCE_LOG_ENTRIES {
        guard.pop_front();
    }
    guard.push_back(entry);
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn announce_log_json() -> String {
    let entries: Vec<AnnounceLogEntry> = announce_log_store()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
        .rev()
        .cloned()
        .collect();
    let mut out = String::with_capacity(256 + entries.len() * 220);
    out.push_str("{\"entries\":[");
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        let _ = write!(out, "\"ts\":{}", e.timestamp_secs);
        out.push_str(",\"torrent\":");
        push_json_str(&mut out, &e.torrent_name);
        out.push_str(",\"tracker\":");
        push_json_str(&mut out, &e.tracker_label);
        out.push_str(",\"mode\":");
        push_json_str(&mut out, &e.mode);
        let _ = write!(
            out,
            ",\"dry_run\":{},\"wire_up\":{},\"wire_down\":{},\"wire_left\":{},\"sim_up\":{},\"sim_down\":{}",
            e.dry_run,
            e.wire_uploaded,
            e.wire_downloaded,
            e.wire_left,
            e.sim_uploaded,
            e.sim_downloaded
        );
        out.push_str(",\"event\":");
        push_json_str(&mut out, &e.event);
        out.push_str(",\"client\":");
        push_json_str(&mut out, &e.client);
        let _ = write!(out, ",\"ok\":{}", e.ok);
        out.push_str(",\"detail\":");
        push_json_str(&mut out, &e.detail);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn default_config_reports_real_stats() {
        let cfg = RatioControlConfig::default();
        assert_eq!(cfg.mode, RatioMode::Normal);
        assert_eq!(cfg.left_mode, LeftMode::Real);
        assert!(cfg.dry_run);
        assert_eq!(RatioMode::default(), RatioMode::Normal);
    }

    #[test]
    fn swap_mode_reports_downloaded_as_uploaded_and_uploaded_as_downloaded() {
        let cfg = RatioControlConfig { mode: RatioMode::Swap, ..Default::default() };
        let mut ledger = TorrentRatioLedger::new(0, 0, 0, 0, 0, None);
        let t0 = Instant::now();

        let (up1, down1) = ledger.advance_stats_with_sample(10_000, 2_500, 50_000, 2, 10, &cfg, t0, 0);
        assert_eq!(up1, 10_000);
        assert_eq!(down1, 2_500);

        let (up2, down2) =
            ledger.advance_stats_with_sample(30_000, 4_000, 50_000, 2, 10, &cfg, t0, 0);
        assert_eq!(up2, 30_000);
        assert_eq!(down2, 4_000);
    }

    #[test]
    fn switching_modes_never_decreases_reported_counters() {
        let mut cfg = RatioControlConfig { mode: RatioMode::Swap, ..Default::default() };
        let mut ledger = TorrentRatioLedger::new(0, 0, 0, 0, 0, None);
        let t0 = Instant::now();

        let (up1, down1) =
            ledger.advance_stats_with_sample(10_000, 1_000, 50_000, 2, 10, &cfg, t0, 0);
        assert_eq!((up1, down1), (10_000, 1_000));

        cfg.mode = RatioMode::Normal;
        let (up2, down2) =
            ledger.advance_stats_with_sample(15_000, 2_000, 50_000, 2, 10, &cfg, t0, 0);
        assert!(up2 >= up1);
        assert!(down2 >= down1);
        assert_eq!((up2, down2), (11_000, 6_000));

        cfg.mode = RatioMode::GhostLeech;
        let (up3, down3) =
            ledger.advance_stats_with_sample(25_000, 2_500, 50_000, 2, 10, &cfg, t0, 0);
        assert_eq!((up3, down3), (11_500, 6_000));
    }

    #[test]
    fn multiplier_mode_preserves_fractional_bytes() {
        let cfg = RatioControlConfig {
            mode: RatioMode::Multiplier,
            up_multiplier: 1.5,
            down_multiplier: 0.5,
            down_to_up_multiplier: 0.25,
            ..RatioControlConfig::default()
        };
        let mut ledger = TorrentRatioLedger::new(0, 0, 0, 0, 0, None);
        let t0 = Instant::now();

        let (up1, down1) = ledger.advance_stats_with_sample(2, 1, 1000, 1, 1, &cfg, t0, 0);
        // up: 1*1.5 + 2*0.25 = 2.0 -> 2; down: 2*0.5 = 1.0 -> 1
        assert_eq!((up1, down1), (2, 1));

        let (up2, down2) = ledger.advance_stats_with_sample(3, 2, 1000, 1, 1, &cfg, t0, 0);
        // up delta: 1*1.5 + 1*0.25 = 1.75 -> +1 (0.75 carried); down delta: 1*0.5 = 0.5 -> +0 (0.5 carried)
        assert_eq!((up2, down2), (3, 1));

        let (up3, down3) = ledger.advance_stats_with_sample(4, 3, 1000, 1, 1, &cfg, t0, 0);
        // up: 0.75 + 1.75 = 2.5 -> +2; down: 0.5 + 0.5 = 1.0 -> +1
        assert_eq!((up3, down3), (5, 2));
    }

    #[test]
    fn virtual_seed_respects_peer_requirement_and_target_ratio() {
        let cfg = RatioControlConfig {
            mode: RatioMode::VirtualSeed,
            sim_up_min_kbps: 100,
            sim_up_max_kbps: 100,
            target_ratio: 2.0,
            require_peers: true,
            ..RatioControlConfig::default()
        };
        let mut ledger = TorrentRatioLedger::new(100_000, 0, 100_000, 0, 0, None);
        let t0 = Instant::now();

        // First tick sets timestamp baseline.
        let (up0, _) = ledger.advance_stats_with_sample(100_000, 0, 100_000, 1, 1, &cfg, t0, 0);
        assert_eq!(up0, 0);

        // With 0 peers, no virtual upload should be added.
        let t1 = t0 + Duration::from_secs(1);
        let (up1, _) = ledger.advance_stats_with_sample(100_000, 0, 100_000, 0, 0, &cfg, t1, 0);
        assert_eq!(up1, 0);

        // With 1 peer over 1s at 100 KiB/s -> +102_400 bytes.
        let t2 = t1 + Duration::from_secs(1);
        let (up2, _) = ledger.advance_stats_with_sample(100_000, 0, 100_000, 1, 1, &cfg, t2, 0);
        assert_eq!(up2, 102_400);

        // Over 10s -> capped at target_ratio 2.0 * 100_000 = 200_000 bytes.
        let t3 = t2 + Duration::from_secs(10);
        let (up3, _) = ledger.advance_stats_with_sample(100_000, 0, 100_000, 1, 1, &cfg, t3, 0);
        assert_eq!(up3, 200_000);
    }

    #[test]
    fn prepare_announce_handles_dry_run_left_mode_and_client_emulation() {
        let cfg = RatioControlConfig {
            mode: RatioMode::Swap,
            left_mode: LeftMode::Zero,
            suppress_completed: true,
            dry_run: true,
            client_emulation: ClientEmulation::QBittorrent5,
            ..RatioControlConfig::default()
        };
        let mut ledger = TorrentRatioLedger::new(0, 0, 0, 0, 0, None);
        let mut base_peer_id = [0u8; 20];
        base_peer_id[..8].copy_from_slice(b"-RT0001-");
        base_peer_id[8..].copy_from_slice(b"123456789012");

        let payload = prepare_announce(
            &mut ledger,
            &cfg,
            base_peer_id,
            500,
            2_000,
            8_000,
            10_000,
            Some("completed"),
            3,
            10,
        );
        assert_eq!(&payload.peer_id[..8], b"-qB5030-");
        assert_eq!(&payload.peer_id[8..], b"123456789012");
        assert_eq!(payload.user_agent, "qBittorrent/5.0.3");
        // Dry-run sends real counters over wire while recording simulated counters.
        assert_eq!(payload.wire_uploaded, 500);
        assert_eq!(payload.wire_downloaded, 2_000);
        assert_eq!(payload.wire_left, 8_000);
        assert_eq!(payload.wire_event.as_deref(), Some("completed"));
        assert_eq!(payload.simulated_uploaded, 2_000);
        assert_eq!(payload.simulated_downloaded, 500);
        assert_eq!(payload.simulated_left, 0);
    }

    #[test]
    fn config_roundtrip_preserves_all_fields() {
        let mut cfg = RatioControlConfig {
            mode: RatioMode::Multiplier,
            left_mode: LeftMode::Full,
            suppress_completed: true,
            dry_run: true,
            up_multiplier: 2.5,
            down_multiplier: 0.25,
            down_to_up_multiplier: 1.25,
            sim_up_min_kbps: 100,
            sim_up_max_kbps: 500,
            target_ratio: 3.5,
            require_peers: false,
            client_emulation: ClientEmulation::Transmission4,
        };
        cfg.sanitize();
        let encoded = cfg.encode_conf();
        let decoded = RatioControlConfig::parse_conf(&encoded).unwrap();
        assert_eq!(cfg, decoded);
    }
}
