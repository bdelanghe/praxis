//! Node facts, execution reports, and the fixed rules that assess whether a run landed on the right
//! node (RECOMMEND-2026-11-07-fleet-design-oxide.md section 3). The chooser and node limits are in `place`;
//! no assessment moves a job. Everything that reads the machine is a pure parser with fixtures, plus
//! a thin collector that runs one absolute-path tool or reads one file; a collector that cannot run
//! yields `None`, never a made-up number.
//!
//! Thresholds are PLACEHOLDERS to calibrate from real reports (the RECOMMEND says so); change the
//! constants, not the rule shapes.
use crate::model::Requires;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::process::{Command, Stdio};

// ---- thresholds (placeholders) ---------------------------------------------------------------------------------
/// macOS: 100 - "memory free percentage"; Linux: PSI `some avg10`. At or above this the node is too small.
pub const PRESSURE_HIGH: f64 = 50.0;
/// peak RSS above this share of the node's memory.
pub const RSS_SHARE_HIGH: f64 = 0.9;
/// network transfer above this share of wall time.
pub const TRANSFER_SHARE_HIGH: f64 = 0.5;
/// cpu_s / wall_s below this is "waiting, not computing".
pub const CPU_SHARE_LOW: f64 = 0.2;
/// peak RSS below this share of node memory, on a paid node, is oversized.
pub const RSS_SHARE_OVERSIZED: f64 = 0.1;
/// runs shorter than this are too short to call io-bound.
pub const MIN_WALL_FOR_IO_BOUND_S: f64 = 5.0;

// ---- facts -----------------------------------------------------------------------------------------------------
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Node {
    pub id: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub mem_gb: u32,
    pub tags: Vec<String>,
    pub has_gui_session: bool,
    pub capabilities: Vec<String>,
    pub last_seen: String,
    pub online: bool,
    /// What kind of machine it is (phobos, planar, exe); its limits come from the kind (see `place`). None on facts
    /// from before kinds, and on a node that declared none: it has no limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<crate::place::NodeKind>,
}

impl Node {
    /// Does this node meet a manifest's requirements? Err lists every unmet one. `place::fits` adds the node's limits.
    pub fn satisfies(&self, r: &Requires) -> Result<(), Vec<String>> {
        let mut bad = vec![];
        if let Some(os) = &r.os {
            if *os != self.os {
                bad.push(format!("needs os {os}, node is {}", self.os));
            }
        }
        if let Some(a) = &r.arch {
            if *a != self.arch {
                bad.push(format!("needs arch {a}, node is {}", self.arch));
            }
        }
        if let Some(m) = r.min_mem_gb {
            if self.mem_gb < m {
                bad.push(format!("needs {m} GB, node has {}", self.mem_gb));
            }
        }
        if r.gui_session && !self.has_gui_session {
            bad.push("needs a GUI session, node has none".into());
        }
        for c in &r.capabilities {
            if !self.capabilities.contains(c) {
                bad.push(format!("needs capability {c}"));
            }
        }
        if !self.online {
            bad.push("node is offline".into());
        }
        if bad.is_empty() { Ok(()) } else { Err(bad) }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Assessment {
    Fit,
    OversizedNode,
    UndersizedNode,
    NetworkBound,
    IoBound,
    Unknown,
}

impl Assessment {
    pub fn as_str(self) -> &'static str {
        match self {
            Assessment::Fit => "fit",
            Assessment::OversizedNode => "oversized-node",
            Assessment::UndersizedNode => "undersized-node",
            Assessment::NetworkBound => "network-bound",
            Assessment::IoBound => "io-bound",
            Assessment::Unknown => "unknown",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ExecutionReport {
    pub run: String,
    pub node: String,
    pub placement_reason: String,
    pub queue_wait_s: Option<f64>,
    pub start_to_first_output_s: Option<f64>,
    pub wall_s: f64,
    pub cpu_s: Option<f64>,
    pub peak_rss_mb: Option<u64>,
    pub mem_limit_mb: Option<u64>,
    pub mem_pressure_max: Option<f64>,
    pub swap_out_mb: Option<f64>,
    pub disk_free_min_gb: Option<f64>,
    pub thermal_throttled: Option<bool>,
    pub on_battery: Option<bool>,
    pub events_per_s: Option<f64>,
    pub longest_silent_gap_s: f64,
    pub bytes_in: Option<u64>,
    pub bytes_out: Option<u64>,
    pub transfer_s: Option<f64>,
    pub rtt_ms_p50: Option<f64>,
    pub loss_pct: Option<f64>,
    /// True when the resource fields were measured on the machine the job ran on.
    pub sampled: bool,
    pub assessment: Assessment,
    pub assessment_reason: String,
}

/// The fixed rule table. `paid` is whether the node costs money (nothing is paid yet). Order matters.
pub fn assess(r: &ExecutionReport, paid: bool) -> (Assessment, String) {
    let rss_share = match (r.peak_rss_mb, r.mem_limit_mb) {
        (Some(p), Some(l)) if l > 0 => Some(p as f64 / l as f64),
        _ => None,
    };
    let cpu_share = match r.cpu_s {
        Some(c) if r.wall_s > 0.0 => Some(c / r.wall_s),
        _ => None,
    };
    let transfer_share = match r.transfer_s {
        Some(t) if r.wall_s > 0.0 => Some(t / r.wall_s),
        _ => None,
    };
    if let Some(p) = r.mem_pressure_max {
        if p >= PRESSURE_HIGH {
            return (Assessment::UndersizedNode, format!("memory pressure reached {p:.0} (limit {PRESSURE_HIGH:.0})"));
        }
    }
    if let Some(s) = r.swap_out_mb {
        if s > 0.0 {
            return (Assessment::UndersizedNode, format!("{s:.1} MB swapped out during the run"));
        }
    }
    if let Some(s) = rss_share {
        if s > RSS_SHARE_HIGH {
            return (Assessment::UndersizedNode, format!("peak memory was {:.0}% of the node's", s * 100.0));
        }
    }
    if let Some(t) = transfer_share {
        if t > TRANSFER_SHARE_HIGH {
            return (Assessment::NetworkBound, format!("{:.0}% of the wall time was transfer", t * 100.0));
        }
    }
    if !r.sampled || (cpu_share.is_none() && rss_share.is_none()) {
        return (Assessment::Unknown, "resources were not measured on the node that ran the job".into());
    }
    if paid {
        if let (Some(s), Some(c)) = (rss_share, cpu_share) {
            if s < RSS_SHARE_OVERSIZED && c < CPU_SHARE_LOW {
                return (Assessment::OversizedNode, format!("peak memory {:.0}% and cpu {:.0}% of wall on a paid node", s * 100.0, c * 100.0));
            }
        }
    }
    if let Some(c) = cpu_share {
        let no_network = r.transfer_s.map_or(true, |t| t == 0.0);
        if c < CPU_SHARE_LOW && no_network && r.wall_s >= MIN_WALL_FOR_IO_BOUND_S {
            return (Assessment::IoBound, format!("cpu was {:.0}% of {:.0}s wall with no network transfer", c * 100.0, r.wall_s));
        }
    }
    (Assessment::Fit, "no stress, stall or transfer signal".into())
}

// ---- parsers (pure; fixtures in the tests) -----------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq)]
pub struct VmStat {
    pub page_size: u64,
    pub swapouts: u64,
}

/// `vm_stat`: "Mach Virtual Memory Statistics: (page size of 16384 bytes)" ... "Swapouts:  123."
pub fn parse_vm_stat(s: &str) -> Option<VmStat> {
    let page_size = s.lines().next()?.split("page size of ").nth(1)?.split_whitespace().next()?.parse().ok()?;
    let swapouts = s.lines().find_map(|l| l.strip_prefix("Swapouts:")).and_then(|v| v.trim().trim_end_matches('.').parse::<u64>().ok())?;
    Some(VmStat { page_size, swapouts })
}

/// `memory_pressure`: "System-wide memory free percentage: 63%". Returns pressure = 100 - free.
pub fn parse_memory_pressure(s: &str) -> Option<f64> {
    let free = s.lines().find(|l| l.contains("free percentage:"))?.split(':').nth(1)?.trim().trim_end_matches('%').parse::<f64>().ok()?;
    Some(100.0 - free)
}

/// `/proc/pressure/memory`: "some avg10=1.23 avg60=0.50 avg300=0.10 total=12345".
pub fn parse_psi(s: &str) -> Option<f64> {
    s.lines().find(|l| l.starts_with("some "))?.split_whitespace().find_map(|t| t.strip_prefix("avg10="))?.parse().ok()
}

/// `/proc/meminfo` -> (MemTotal kB, swap used kB).
pub fn parse_meminfo(s: &str) -> Option<(u64, u64)> {
    let kb = |key: &str| s.lines().find_map(|l| l.strip_prefix(key)).and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok());
    Some((kb("MemTotal:")?, kb("SwapTotal:")?.saturating_sub(kb("SwapFree:")?)))
}

/// `pmset -g batt`.
pub fn parse_pmset_batt(s: &str) -> Option<bool> {
    if s.contains("Battery Power") {
        Some(true)
    } else if s.contains("AC Power") {
        Some(false)
    } else {
        None
    }
}

/// `pmset -g therm`: throttled when CPU_Speed_Limit is below 100.
pub fn parse_pmset_therm(s: &str) -> Option<bool> {
    if let Some(l) = s.lines().find(|l| l.contains("CPU_Speed_Limit")) {
        return l.split('=').nth(1)?.trim().parse::<u32>().ok().map(|n| n < 100);
    }
    if s.contains("No thermal warning") || s.contains("No CPU power status") { Some(false) } else { None }
}

/// `df -k /`: available GB.
pub fn parse_df_k(s: &str) -> Option<f64> {
    let f: Vec<&str> = s.lines().nth(1)?.split_whitespace().collect();
    Some(f.get(3)?.parse::<f64>().ok()? / 1024.0 / 1024.0)
}

fn parse_cputime(t: &str) -> Option<f64> {
    let (days, rest) = match t.split_once('-') {
        Some((d, r)) => (d.parse::<f64>().ok()?, r),
        None => (0.0, t),
    };
    let mut secs = 0.0;
    for part in rest.split(':') {
        secs = secs * 60.0 + part.parse::<f64>().ok()?;
    }
    Some(days * 86400.0 + secs)
}

/// `ps -A -o pid=,ppid=,rss=,time=`: total RSS (kB) and CPU seconds of `root` and all its descendants.
pub fn parse_ps_tree(s: &str, root: u32) -> (u64, f64) {
    let mut rows: BTreeMap<u32, (u32, u64, f64)> = BTreeMap::new();
    for l in s.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if let [pid, ppid, rss, time] = f[..] {
            if let (Ok(pid), Ok(ppid), Ok(rss), Some(t)) = (pid.parse::<u32>(), ppid.parse::<u32>(), rss.parse::<u64>(), parse_cputime(time)) {
                rows.insert(pid, (ppid, rss, t));
            }
        }
    }
    let (mut rss, mut cpu) = (0u64, 0.0f64);
    let mut queue = VecDeque::from([root]);
    let mut seen = vec![];
    while let Some(p) = queue.pop_front() {
        if seen.contains(&p) {
            continue;
        }
        seen.push(p);
        if let Some((_, r, t)) = rows.get(&p) {
            rss += r;
            cpu += t;
        }
        queue.extend(rows.iter().filter(|(_, v)| v.0 == p).map(|(k, _)| *k));
    }
    (rss, cpu)
}

// ---- collectors (thin; None when the tool or file is not there) ----------------------------------------------------
fn out(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog).args(args).env_clear().stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).to_string())
}

#[derive(Default, Clone, Debug)]
pub struct SystemSample {
    pub mem_pressure: Option<f64>,
    /// bytes swapped out since boot (macOS) or bytes of swap in use (Linux); compare two samples.
    pub swap_bytes: Option<u64>,
    pub disk_free_gb: Option<f64>,
    pub thermal_throttled: Option<bool>,
    pub on_battery: Option<bool>,
}

pub fn system_sample() -> SystemSample {
    if cfg!(target_os = "macos") {
        let vm = out("/usr/bin/vm_stat", &[]).and_then(|s| parse_vm_stat(&s));
        SystemSample {
            mem_pressure: out("/usr/bin/memory_pressure", &[]).and_then(|s| parse_memory_pressure(&s)),
            swap_bytes: vm.map(|v| v.swapouts * v.page_size),
            disk_free_gb: out("/bin/df", &["-k", "/"]).and_then(|s| parse_df_k(&s)),
            thermal_throttled: out("/usr/bin/pmset", &["-g", "therm"]).and_then(|s| parse_pmset_therm(&s)),
            on_battery: out("/usr/bin/pmset", &["-g", "batt"]).and_then(|s| parse_pmset_batt(&s)),
        }
    } else {
        let mi = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| parse_meminfo(&s));
        SystemSample {
            mem_pressure: std::fs::read_to_string("/proc/pressure/memory").ok().and_then(|s| parse_psi(&s)),
            swap_bytes: mi.map(|(_, swap_kb)| swap_kb * 1024),
            disk_free_gb: out("/bin/df", &["-k", "/"]).and_then(|s| parse_df_k(&s)),
            thermal_throttled: None,
            on_battery: None,
        }
    }
}

/// Total memory of this machine, MB.
pub fn mem_total_mb() -> Option<u64> {
    if cfg!(target_os = "macos") {
        out("/usr/sbin/sysctl", &["-n", "hw.memsize"]).and_then(|s| s.trim().parse::<u64>().ok()).map(|b| b / 1024 / 1024)
    } else {
        std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| parse_meminfo(&s)).map(|(kb, _)| kb / 1024)
    }
}

/// RSS (kB) and CPU seconds of `pid` and its descendants right now.
pub fn process_tree_usage(pid: u32) -> Option<(u64, f64)> {
    let s = out("/bin/ps", &["-A", "-o", "pid=,ppid=,rss=,time="])?;
    let (rss, cpu) = parse_ps_tree(&s, pid);
    (rss > 0).then_some((rss, cpu))
}

/// Folds samples taken during a run. Pure, so the arithmetic is tested without a machine.
#[derive(Default, Debug)]
pub struct Accumulator {
    pub first: Option<SystemSample>,
    pub last: Option<SystemSample>,
    pub pressure_max: Option<f64>,
    pub disk_min: Option<f64>,
    pub throttled: Option<bool>,
    pub battery: Option<bool>,
    pub rss_kb_max: Option<u64>,
    pub cpu_s: Option<f64>,
}

fn max_opt(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

impl Accumulator {
    pub fn system(&mut self, s: SystemSample) {
        self.pressure_max = max_opt(self.pressure_max, s.mem_pressure);
        self.disk_min = match (self.disk_min, s.disk_free_gb) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, None) => a,
            (None, b) => b,
        };
        if let Some(t) = s.thermal_throttled {
            self.throttled = Some(self.throttled.unwrap_or(false) || t);
        }
        if let Some(b) = s.on_battery {
            self.battery = Some(self.battery.unwrap_or(false) || b);
        }
        if self.first.is_none() {
            self.first = Some(s.clone());
        }
        self.last = Some(s);
    }
    pub fn process(&mut self, rss_kb: u64, cpu_s: f64) {
        self.rss_kb_max = Some(self.rss_kb_max.map_or(rss_kb, |m| m.max(rss_kb)));
        self.cpu_s = Some(self.cpu_s.map_or(cpu_s, |c| c.max(cpu_s)));
    }
    /// MB swapped out between the first and last system sample, if both measured it.
    pub fn swap_out_mb(&self) -> Option<f64> {
        let (a, b) = (self.first.as_ref()?.swap_bytes?, self.last.as_ref()?.swap_bytes?);
        Some(b.saturating_sub(a) as f64 / 1024.0 / 1024.0)
    }
}

/// What the run loop measured itself, independent of any sampling tool.
#[derive(Clone, Debug, Default)]
pub struct Timing {
    pub wall_s: f64,
    pub queue_wait_s: Option<f64>,
    pub start_to_first_output_s: Option<f64>,
    pub longest_silent_gap_s: f64,
    pub lines: u64,
}

/// Assembles the report for one run. `acc` is None when the resources were not measured on the job's own
/// host (vm/remote: the launcher's `ps` would measure ssh, not the job), so those fields stay None and the
/// assessment is `unknown` until a node-side wrapper reports them. `node` and `placement_reason` are
/// filled in by the caller, which knows them.
pub fn build_report(run: &str, t: &Timing, acc: Option<&Accumulator>, mem_limit_mb: Option<u64>) -> ExecutionReport {
    let mut r = ExecutionReport {
        run: run.into(),
        node: String::new(),
        placement_reason: String::new(),
        queue_wait_s: t.queue_wait_s,
        start_to_first_output_s: t.start_to_first_output_s,
        wall_s: t.wall_s,
        cpu_s: acc.and_then(|a| a.cpu_s),
        peak_rss_mb: acc.and_then(|a| a.rss_kb_max).map(|kb| kb / 1024),
        mem_limit_mb: if acc.is_some() { mem_limit_mb } else { None },
        mem_pressure_max: acc.and_then(|a| a.pressure_max),
        swap_out_mb: acc.and_then(|a| a.swap_out_mb()),
        disk_free_min_gb: acc.and_then(|a| a.disk_min),
        thermal_throttled: acc.and_then(|a| a.throttled),
        on_battery: acc.and_then(|a| a.battery),
        events_per_s: (t.wall_s > 0.0).then(|| t.lines as f64 / t.wall_s),
        longest_silent_gap_s: t.longest_silent_gap_s,
        bytes_in: None,
        bytes_out: None,
        transfer_s: None,
        rtt_ms_p50: None,
        loss_pct: None,
        sampled: acc.is_some(),
        assessment: Assessment::Unknown,
        assessment_reason: String::new(),
    };
    let (a, why) = assess(&r, false);
    r.assessment = a;
    r.assessment_reason = why;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_report_maps_samples_and_assesses() {
        let mut acc = Accumulator::default();
        acc.system(SystemSample { mem_pressure: Some(20.0), swap_bytes: Some(0), disk_free_gb: Some(30.0), thermal_throttled: Some(false), on_battery: Some(false) });
        acc.system(SystemSample { mem_pressure: Some(25.0), swap_bytes: Some(0), disk_free_gb: Some(29.0), thermal_throttled: Some(false), on_battery: Some(false) });
        acc.process(2_048_000, 50.0);
        let t = Timing { wall_s: 60.0, queue_wait_s: Some(2.0), start_to_first_output_s: Some(0.5), longest_silent_gap_s: 12.0, lines: 120 };
        let r = build_report("run1", &t, Some(&acc), Some(16_000));
        assert_eq!((r.peak_rss_mb, r.cpu_s, r.mem_limit_mb, r.mem_pressure_max, r.disk_free_min_gb), (Some(2000), Some(50.0), Some(16_000), Some(25.0), Some(29.0)));
        assert_eq!((r.swap_out_mb, r.events_per_s, r.longest_silent_gap_s, r.sampled), (Some(0.0), Some(2.0), 12.0, true));
        assert_eq!(r.assessment, Assessment::Fit, "{}", r.assessment_reason);
        // not measured on the job's host: resource fields stay empty and the assessment says unknown
        let u = build_report("run2", &t, None, Some(16_000));
        assert_eq!((u.cpu_s, u.peak_rss_mb, u.mem_limit_mb, u.sampled, u.assessment), (None, None, None, false, Assessment::Unknown));
        assert_eq!(u.wall_s, 60.0, "timing is still recorded");
        // a run that stressed memory is flagged
        let mut hot = Accumulator::default();
        hot.system(SystemSample { mem_pressure: Some(80.0), ..Default::default() });
        assert_eq!(build_report("run3", &t, Some(&hot), None).assessment, Assessment::UndersizedNode);
    }

    const VM_STAT: &str = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               12345.\nPageouts:                                     0.\nSwapins:                                      7.\nSwapouts:                                   640.\n";
    const MEMORY_PRESSURE: &str = "The system has 17179869184 (1048576 pages with a page size of 16384).\n\nSystem-wide memory free percentage: 63%\n";
    const PSI: &str = "some avg10=12.50 avg60=3.00 avg300=1.00 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
    const MEMINFO: &str = "MemTotal:       16384000 kB\nMemFree:         1000000 kB\nSwapTotal:       2097152 kB\nSwapFree:        2000000 kB\n";
    const PS: &str = "    1     0   1000 0:01.00\n  100     1   2000 0:02.50\n  200   100   3000 1:00.25\n  300   200   4000 1:02:03\n  400     1   9999 9:99.00\n  500   300      0 0:00.00\n";

    #[test]
    fn parsers_read_real_tool_output() {
        assert_eq!(parse_vm_stat(VM_STAT), Some(VmStat { page_size: 16384, swapouts: 640 }));
        assert_eq!(parse_vm_stat("garbage"), None);
        assert_eq!(parse_memory_pressure(MEMORY_PRESSURE), Some(37.0));
        assert_eq!(parse_memory_pressure("nothing"), None);
        assert_eq!(parse_psi(PSI), Some(12.5));
        assert_eq!(parse_meminfo(MEMINFO), Some((16_384_000, 97_152)));
        assert_eq!(parse_pmset_batt("Now drawing from 'Battery Power'\n -InternalBattery-0 80%"), Some(true));
        assert_eq!(parse_pmset_batt("Now drawing from 'AC Power'"), Some(false));
        assert_eq!(parse_pmset_batt("?"), None);
        assert_eq!(parse_pmset_therm("CPU_Scheduler_Limit \t= 100\nCPU_Available_CPUs \t= 8\nCPU_Speed_Limit \t= 80\n"), Some(true));
        assert_eq!(parse_pmset_therm("CPU_Speed_Limit \t= 100\n"), Some(false));
        assert_eq!(parse_pmset_therm("Note: No thermal warning level has been recorded"), Some(false));
        let df = "Filesystem   1024-blocks      Used Available Capacity iused ifree %iused  Mounted on\n/dev/disk3s1s1   971350180  15000000 104857600    13%  500000 1000000    1%   /\n";
        assert_eq!(parse_df_k(df), Some(100.0));
    }

    #[test]
    fn ps_tree_sums_the_root_and_its_descendants_only() {
        let (rss, cpu) = parse_ps_tree(PS, 100);
        assert_eq!(rss, 2000 + 3000 + 4000, "100, its child 200, grandchild 300 and 500 (rss 0)");
        assert!((cpu - (2.5 + 60.25 + 3723.0)).abs() < 1e-9, "{cpu}");
        assert_eq!(parse_ps_tree(PS, 4242), (0, 0.0), "an unknown pid is zero, not a panic");
        assert_eq!(parse_cputime("1-00:00:01"), Some(86401.0));
    }

    #[test]
    fn accumulator_takes_maxima_minima_and_the_swap_delta() {
        let mut a = Accumulator::default();
        a.system(SystemSample { mem_pressure: Some(20.0), swap_bytes: Some(100 * 1024 * 1024), disk_free_gb: Some(50.0), thermal_throttled: Some(false), on_battery: Some(false) });
        a.system(SystemSample { mem_pressure: Some(35.0), swap_bytes: None, disk_free_gb: Some(40.0), thermal_throttled: Some(true), on_battery: Some(false) });
        a.system(SystemSample { mem_pressure: Some(10.0), swap_bytes: Some(110 * 1024 * 1024), disk_free_gb: Some(45.0), thermal_throttled: Some(false), on_battery: Some(true) });
        assert_eq!(a.pressure_max, Some(35.0));
        assert_eq!(a.disk_min, Some(40.0));
        assert_eq!((a.throttled, a.battery), (Some(true), Some(true)), "once seen, stays seen");
        assert_eq!(a.swap_out_mb(), Some(10.0));
        a.process(1000, 1.0);
        a.process(500, 3.0);
        assert_eq!((a.rss_kb_max, a.cpu_s), (Some(1000), Some(3.0)));
        assert_eq!(Accumulator::default().swap_out_mb(), None);
    }

    fn base() -> ExecutionReport {
        ExecutionReport { run: "r".into(), node: "n".into(), placement_reason: "t".into(), queue_wait_s: None, start_to_first_output_s: None, wall_s: 60.0, cpu_s: Some(50.0), peak_rss_mb: Some(2000), mem_limit_mb: Some(16000), mem_pressure_max: Some(10.0), swap_out_mb: Some(0.0), disk_free_min_gb: None, thermal_throttled: None, on_battery: None, events_per_s: None, longest_silent_gap_s: 1.0, bytes_in: None, bytes_out: None, transfer_s: None, rtt_ms_p50: None, loss_pct: None, sampled: true, assessment: Assessment::Unknown, assessment_reason: String::new() }
    }

    #[test]
    fn the_assessment_rule_table() {
        fn case(name: &str, paid: bool, want: Assessment, edit: impl FnOnce(&mut ExecutionReport)) {
            let mut r = base();
            edit(&mut r);
            let (got, why) = assess(&r, paid);
            assert_eq!(got, want, "{name}: {why}");
            assert!(!why.is_empty(), "{name}: every assessment says why");
        }
        fn unmeasured(r: &mut ExecutionReport) {
            r.sampled = false;
            r.cpu_s = None;
            r.peak_rss_mb = None;
            r.mem_pressure_max = None;
            r.swap_out_mb = None;
        }
        use Assessment::*;
        case("busy but healthy", false, Fit, |_| {});
        case("pressure at the limit", false, UndersizedNode, |r| r.mem_pressure_max = Some(50.0));
        case("pressure just under", false, Fit, |r| r.mem_pressure_max = Some(49.9));
        case("any swap-out", false, UndersizedNode, |r| r.swap_out_mb = Some(0.5));
        case("rss over 90%", false, UndersizedNode, |r| r.peak_rss_mb = Some(15000));
        case("rss at exactly 90%", false, Fit, |r| r.peak_rss_mb = Some(14400));
        case("transfer dominates", false, NetworkBound, |r| r.transfer_s = Some(40.0));
        case("transfer is minor", false, Fit, |r| r.transfer_s = Some(5.0));
        case("undersized beats network-bound", false, UndersizedNode, |r| {
            r.swap_out_mb = Some(1.0);
            r.transfer_s = Some(50.0);
        });
        case("idle cpu, long, no network", false, IoBound, |r| r.cpu_s = Some(3.0));
        case("idle cpu but too short to judge", false, Fit, |r| {
            r.cpu_s = Some(0.1);
            r.wall_s = 4.0;
        });
        case("idle cpu with some transfer is not io-bound", false, Fit, |r| {
            r.cpu_s = Some(3.0);
            r.transfer_s = Some(10.0);
        });
        case("paid node barely used", true, OversizedNode, |r| {
            r.cpu_s = Some(3.0);
            r.peak_rss_mb = Some(500);
        });
        case("unpaid node barely used is not oversized", false, IoBound, |r| {
            r.cpu_s = Some(3.0);
            r.peak_rss_mb = Some(500);
        });
        case("paid, small but busy", true, Fit, |r| r.peak_rss_mb = Some(500));
        case("not measured on the job's host", false, Unknown, unmeasured);
        case("not measured but the transfer is known", false, NetworkBound, |r| {
            unmeasured(r);
            r.transfer_s = Some(50.0);
        });
    }

    #[test]
    fn a_node_says_exactly_which_requirements_it_misses() {
        let n = Node { id: "intel-mbp".into(), os: "macos".into(), os_version: "13.6".into(), arch: "x86_64".into(), mem_gb: 16, tags: vec!["tag:mac-node".into()], has_gui_session: false, capabilities: vec!["signing".into()], last_seen: "t".into(), online: true, kind: None };
        let none = Requires::default();
        assert_eq!(n.satisfies(&none), Ok(()));
        let r = Requires { os: Some("macos".into()), arch: Some("aarch64".into()), min_mem_gb: Some(32), gui_session: true, capabilities: vec!["signing".into(), "metal".into()], max_cost: 0, work: vec![] };
        let bad = n.satisfies(&r).unwrap_err();
        assert_eq!(bad.len(), 4, "{bad:?}");
        assert!(bad.iter().any(|b| b.contains("aarch64")) && bad.iter().any(|b| b.contains("32 GB")) && bad.iter().any(|b| b.contains("GUI")) && bad.iter().any(|b| b.contains("metal")));
        let mut off = n.clone();
        off.online = false;
        assert!(off.satisfies(&none).unwrap_err()[0].contains("offline"));
    }
}
