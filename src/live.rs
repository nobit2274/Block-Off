// Live view of which programs use the network.
//
// Traffic speed: an ETW (Event Tracing for Windows) session with the kernel's
// TCP/IP events. Windows reports each send and receive with the process ID and
// byte count. Reading these events needs administrator rights.
//
// Connections: the same TCP table that "netstat -ano" reads.
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, GetNameInfoW, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, WSADATA, WSAStartup, socklen_t,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_FLAG_NETWORK_TCPIP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    EVENT_TRACE_SYSTEM_LOGGER_MODE, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, PWSTR};

use crate::catalog::{self, Item};
use crate::fw::{RuleSpec, SpecKind};
use crate::{log, util};

#[derive(Clone, Debug)]
pub struct LiveRow {
    pub key: String,
    pub name: String,
    pub path: String,
    /// None when Block-Off can't tell which program it is.
    pub item: Option<Item>,
    /// Bytes per second over the last sample.
    pub rate_down: u64,
    pub rate_up: u64,
    /// Bytes since Block-Off opened.
    pub total_down: u64,
    pub total_up: u64,
    pub connections: u32,
    pub remotes: String,
    pub last_active: Instant,
}

const SESSION_NAME: &str = "Block-Off Live Traffic";
const SESSION_GUID: GUID = GUID::from_u128(0x6d2f2b8e_3f43_4c6a_9a3e_6b1f0d3c7a51);
const TCPIP_GUID: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
const UDPIP_GUID: GUID = GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80);
const KEEP_IDLE_ROWS: Duration = Duration::from_secs(120);

/// Bytes per process since the last sample: pid -> [down, up].
static COUNTERS: LazyLock<Mutex<HashMap<u32, [u64; 2]>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub struct LiveMonitor {
    pub traffic_on: Arc<AtomicBool>,
    pub traffic_error: Option<String>,
    stop: Arc<AtomicBool>,
    session: Option<(CONTROLTRACE_HANDLE, String)>,
    trace: Option<PROCESSTRACE_HANDLE>,
    sampler: Option<JoinHandle<()>>,
}

type Callback = Box<dyn Fn(Vec<LiveRow>) + Send + 'static>;

impl LiveMonitor {
    pub fn start(on_update: Callback) -> LiveMonitor {
        let mut m = LiveMonitor {
            traffic_on: Arc::new(AtomicBool::new(false)),
            traffic_error: None,
            stop: Arc::new(AtomicBool::new(false)),
            session: None,
            trace: None,
            sampler: None,
        };
        if let Err(e) = m.start_etw() {
            m.traffic_error = Some(e);
        }
        if let Some(e) = &m.traffic_error {
            log::error("Live monitor: speeds unavailable", e);
        }
        let stop = m.stop.clone();
        m.sampler =
            std::thread::Builder::new().name("live sampler".into()).spawn(move || sampler_loop(stop, on_update)).ok();
        m
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.stop_etw();
        if let Some(h) = self.sampler.take() {
            let _ = h.join();
        }
    }

    fn start_etw(&mut self) -> Result<(), String> {
        unsafe {
            // Stop a session left behind if Block-Off closed without cleaning up.
            let mut stop_props = PropsBuf::new(SESSION_GUID, 0);
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                &windows::core::HSTRING::from(SESSION_NAME),
                stop_props.ptr(),
                EVENT_TRACE_CONTROL_STOP,
            );
            // Same for a session from the days when Block-Off was called NetSwitch.
            let mut old_props = PropsBuf::new(SESSION_GUID, 0);
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                &windows::core::HSTRING::from("NetSwitch Live Traffic"),
                old_props.ptr(),
                EVENT_TRACE_CONTROL_STOP,
            );

            // A private kernel session (EVENT_TRACE_SYSTEM_LOGGER_MODE, Windows 8 and
            // later). Block-Off doesn't fall back to the shared "NT Kernel Logger":
            // after a crash it couldn't tell its own leftover logger from another
            // tool's, and stopping the wrong one would break that tool.
            let name = SESSION_NAME.to_string();
            let mut handle = CONTROLTRACE_HANDLE::default();
            let mut props = PropsBuf::new(SESSION_GUID, EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE);
            let err = StartTraceW(&mut handle, &windows::core::HSTRING::from(name.as_str()), props.ptr());
            if err.0 != 0 {
                return Err(format!("Windows didn't start traffic tracing (error {})", err.0));
            }
            self.session = Some((handle, name.clone()));

            let mut wname = util::wide(&name);
            let mut logfile: EVENT_TRACE_LOGFILEW = std::mem::zeroed();
            logfile.LoggerName = PWSTR(wname.as_mut_ptr());
            logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(on_event);
            let trace = OpenTraceW(&mut logfile);
            if trace.Value == u64::MAX {
                let code = windows::Win32::Foundation::GetLastError().0;
                self.stop_etw();
                return Err(format!("Windows didn't open the traffic trace (error {code})"));
            }
            self.trace = Some(trace);

            let on = self.traffic_on.clone();
            let stop = self.stop.clone();
            on.store(true, Ordering::SeqCst);
            let _ = std::thread::Builder::new().name("etw".into()).spawn(move || {
                let rc = ProcessTrace(&[trace], None, None);
                if rc.0 != 0 && !stop.load(Ordering::SeqCst) {
                    on.store(false, Ordering::SeqCst);
                    log::error(
                        "Live monitor: traffic tracing stopped",
                        &format!("ProcessTrace returned Windows error {}", rc.0),
                    );
                }
            });
        }
        Ok(())
    }

    fn stop_etw(&mut self) {
        self.traffic_on.store(false, Ordering::SeqCst);
        unsafe {
            if let Some((h, name)) = self.session.take() {
                let mut p = PropsBuf::new(SESSION_GUID, 0);
                let _ =
                    ControlTraceW(h, &windows::core::HSTRING::from(name.as_str()), p.ptr(), EVENT_TRACE_CONTROL_STOP);
            }
            if let Some(t) = self.trace.take() {
                let _ = CloseTrace(t);
            }
        }
    }
}

impl Drop for LiveMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// EVENT_TRACE_PROPERTIES followed by room for the session name, 8-byte aligned.
struct PropsBuf(Vec<u64>);

impl PropsBuf {
    fn new(guid: GUID, mode: u32) -> PropsBuf {
        let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let total = size + 2048;
        let mut buf = vec![0u64; total.div_ceil(8)];
        unsafe {
            let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*p).Wnode.BufferSize = total as u32;
            (*p).Wnode.Guid = guid;
            (*p).Wnode.ClientContext = 1;
            (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*p).BufferSize = 64;
            (*p).FlushTimer = 1;
            (*p).LogFileMode = mode;
            (*p).EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
            (*p).LoggerNameOffset = size as u32;
        }
        PropsBuf(buf)
    }

    fn ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.0.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
    }
}

/// Windows calls this for each traced event. Keep it fast.
unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
    let Some(rec) = (unsafe { rec.as_ref() }) else { return };
    let h = &rec.EventHeader;
    if h.ProviderId != TCPIP_GUID && h.ProviderId != UDPIP_GUID {
        return;
    }
    let len = rec.UserDataLength as usize;
    if rec.UserData.is_null() {
        return;
    }
    let data = unsafe { std::slice::from_raw_parts(rec.UserData as *const u8, len) };
    let Some((pid, size, send)) = parse_traffic(h.EventDescriptor.Opcode, data) else { return };
    if let Ok(mut c) = COUNTERS.lock() {
        let e = c.entry(pid).or_insert([0, 0]);
        e[if send { 1 } else { 0 }] += size;
    }
}

/// Reads one TcpIp/UdpIp event: (process ID, bytes, true for a send). None for
/// other events, short data, and traffic between this PC and itself.
fn parse_traffic(opcode: u8, data: &[u8]) -> Option<(u32, u64, bool)> {
    // Opcodes from the kernel's TcpIp/UdpIp event classes: 10 send, 11 receive,
    // 26 send over IPv6, 27 receive over IPv6.
    let (send, v6) = match opcode {
        10 => (true, false),
        11 => (false, false),
        26 => (true, true),
        27 => (false, true),
        _ => return None,
    };
    let len = data.len();
    if len < 8 {
        return None;
    }
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
    // Skip this PC talking to itself.
    if !v6 && len >= 16 && (data[8] == 127 || data[12] == 127) {
        return None;
    }
    if v6 && len >= 40 && (is_v6_loopback(&data[8..24]) || is_v6_loopback(&data[24..40])) {
        return None;
    }
    Some((pid, size, send))
}

fn is_v6_loopback(b: &[u8]) -> bool {
    b[..15].iter().all(|&x| x == 0) && b[15] == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_event(pid: u32, size: u32, dst: [u8; 4], src: [u8; 4]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&pid.to_le_bytes());
        d.extend_from_slice(&size.to_le_bytes());
        d.extend_from_slice(&dst);
        d.extend_from_slice(&src);
        d
    }

    #[test]
    fn parses_ipv4_send_and_receive() {
        let d = v4_event(1234, 1500, [8, 8, 8, 8], [192, 168, 1, 2]);
        assert_eq!(parse_traffic(10, &d), Some((1234, 1500, true)));
        assert_eq!(parse_traffic(11, &d), Some((1234, 1500, false)));
    }

    #[test]
    fn skips_loopback_short_data_and_other_events() {
        assert_eq!(parse_traffic(10, &v4_event(1, 10, [127, 0, 0, 1], [192, 168, 1, 2])), None);
        assert_eq!(parse_traffic(10, &v4_event(1, 10, [8, 8, 8, 8], [127, 0, 0, 1])), None);
        assert_eq!(parse_traffic(10, &[0u8; 7]), None);
        assert_eq!(parse_traffic(12, &v4_event(1, 10, [8, 8, 8, 8], [1, 1, 1, 1])), None);
    }

    #[test]
    fn ipv6_loopback() {
        let mut lo = [0u8; 16];
        lo[15] = 1;
        assert!(is_v6_loopback(&lo));
        assert!(!is_v6_loopback(&[0u8; 16]));
        let mut d = vec![0u8; 40];
        d[0] = 7;
        d[4] = 100;
        d[8..24].copy_from_slice(&lo);
        assert_eq!(parse_traffic(26, &d), None);
        d[8..24].copy_from_slice(&[0x20, 1, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88]);
        assert_eq!(parse_traffic(27, &d), Some((7, 100, false)));
    }
}

// ---------------- connections ----------------

#[derive(Default)]
struct ConnInfo {
    count: u32,
    remotes: HashSet<IpAddr>,
}

fn read_tcp(v6: bool, into: &mut HashMap<u32, ConnInfo>) {
    let af = if v6 { AF_INET6.0 as u32 } else { AF_INET.0 as u32 };
    unsafe {
        let mut size = 0u32;
        GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
        for _ in 0..3 {
            if size == 0 {
                return;
            }
            let mut buf = vec![0u64; (size as usize).div_ceil(8) + 1];
            let r =
                GetExtendedTcpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
            if r == 122 {
                continue; // the table grew, try again
            }
            if r != 0 {
                return;
            }
            let mut add = |state: u32, remote: IpAddr, pid: u32| {
                if state != 5 {
                    return; // established connections only
                }
                let remote = match remote {
                    IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(a)),
                    a => a,
                };
                if remote.is_loopback() || remote.is_unspecified() {
                    return;
                }
                let ci = into.entry(pid).or_default();
                ci.count += 1;
                ci.remotes.insert(remote);
            };
            if v6 {
                let t = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                let n = (*t).dwNumEntries as usize;
                let rows = std::ptr::addr_of!((*t).table) as *const MIB_TCP6ROW_OWNER_PID;
                for r in std::slice::from_raw_parts(rows, n) {
                    add(r.dwState, IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)), r.dwOwningPid);
                }
            } else {
                let t = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                let n = (*t).dwNumEntries as usize;
                let rows = std::ptr::addr_of!((*t).table) as *const MIB_TCPROW_OWNER_PID;
                for r in std::slice::from_raw_parts(rows, n) {
                    add(r.dwState, IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_le_bytes())), r.dwOwningPid);
                }
            }
            return;
        }
    }
}

// ---------------- host names ----------------

static HOST_NAMES: LazyLock<Mutex<HashMap<IpAddr, Option<String>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static PENDING: AtomicUsize = AtomicUsize::new(0);
const MAX_HOST_NAMES: usize = 4000;
static WSA: LazyLock<()> = LazyLock::new(|| unsafe {
    let mut d = WSADATA::default();
    let _ = WSAStartup(0x0202, &mut d);
});

/// Server name for an address, looked up in the background. Shows the address until
/// the name arrives.
fn host_name(ip: IpAddr) -> String {
    {
        let mut names = HOST_NAMES.lock().unwrap_or_else(|p| p.into_inner());
        match names.get(&ip) {
            Some(Some(n)) => return n.clone(),
            Some(None) => return ip.to_string(),
            None => {}
        }
        if PENDING.load(Ordering::SeqCst) >= 8 {
            return ip.to_string();
        }
        // Keep the cache from growing for as long as Block-Off stays open.
        // Names still in use get looked up again.
        if names.len() >= MAX_HOST_NAMES {
            names.clear();
        }
        names.insert(ip, None);
        PENDING.fetch_add(1, Ordering::SeqCst);
    }
    let _ = std::thread::Builder::new().name("dns".into()).spawn(move || {
        let name = reverse_lookup(ip).unwrap_or_else(|| ip.to_string());
        HOST_NAMES.lock().unwrap_or_else(|p| p.into_inner()).insert(ip, Some(name));
        PENDING.fetch_sub(1, Ordering::SeqCst);
    });
    ip.to_string()
}

fn reverse_lookup(ip: IpAddr) -> Option<String> {
    LazyLock::force(&WSA);
    let mut host = vec![0u16; 1025];
    unsafe {
        let r = match ip {
            IpAddr::V4(a) => {
                let mut sa = SOCKADDR_IN { sin_family: AF_INET, ..Default::default() };
                sa.sin_addr.S_un.S_addr = u32::from_le_bytes(a.octets());
                GetNameInfoW(
                    &sa as *const _ as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
            IpAddr::V6(a) => {
                let mut sa = SOCKADDR_IN6 { sin6_family: AF_INET6, ..Default::default() };
                sa.sin6_addr.u.Byte = a.octets();
                GetNameInfoW(
                    &sa as *const _ as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        };
        if r != 0 {
            return None;
        }
    }
    let s = util::from_wide(&host);
    if s.is_empty() { None } else { Some(s) }
}

// ---------------- sampling ----------------

struct Sampler {
    rows: HashMap<String, LiveRow>,
    pid_paths: HashMap<u32, String>,
    friendly: HashMap<String, String>,
    pid_services: HashMap<u32, Vec<String>>,
    services_loaded: Option<Instant>,
    paths_cleared: Instant,
}

fn sampler_loop(stop: Arc<AtomicBool>, on_update: Callback) {
    let mut s = Sampler {
        rows: HashMap::new(),
        pid_paths: HashMap::new(),
        friendly: HashMap::new(),
        pid_services: HashMap::new(),
        services_loaded: None,
        paths_cleared: Instant::now(),
    };
    let mut last = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1000));
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let secs = last.elapsed().as_secs_f64().max(0.2);
        last = Instant::now();
        // A bug here must not stop the live view for good: log it and try again next second.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.sample(secs)));
        match result {
            Ok(snapshot) => on_update(snapshot),
            Err(_) => log::error_once("Live monitor: reading traffic and connections", "see the crash entry above"),
        }
    }
}

impl Sampler {
    fn sample(&mut self, secs: f64) -> Vec<LiveRow> {
        let cur: HashMap<u32, [u64; 2]> = {
            let mut c = COUNTERS.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *c)
        };
        let mut conns = HashMap::new();
        read_tcp(false, &mut conns);
        read_tcp(true, &mut conns);

        let now = Instant::now();
        if self.services_loaded.map(|t| now - t > Duration::from_secs(15)).unwrap_or(true) {
            let mut map: HashMap<u32, Vec<String>> = HashMap::new();
            for svc in catalog::enum_services() {
                if svc.pid != 0 {
                    map.entry(svc.pid).or_default().push(svc.name);
                }
            }
            self.pid_services = map;
            self.services_loaded = Some(now);
        }
        if now - self.paths_cleared > Duration::from_secs(30) {
            self.pid_paths.clear();
            self.paths_cleared = now;
        }

        for r in self.rows.values_mut() {
            r.rate_down = 0;
            r.rate_up = 0;
            r.connections = 0;
            r.remotes.clear();
        }
        let mut remotes_by_key: HashMap<String, HashSet<IpAddr>> = HashMap::new();
        let mut pids: HashSet<u32> = cur.keys().copied().collect();
        pids.extend(conns.keys().copied());
        for pid in pids {
            if pid == 0 {
                continue;
            }
            let key = self.row_for(pid);
            let row = self.rows.get_mut(&key).expect("row exists");
            if let Some(c) = cur.get(&pid) {
                row.rate_down += (c[0] as f64 / secs) as u64;
                row.rate_up += (c[1] as f64 / secs) as u64;
                row.total_down += c[0];
                row.total_up += c[1];
                if c[0] + c[1] > 0 {
                    row.last_active = now;
                }
            }
            if let Some(ci) = conns.get(&pid) {
                row.connections += ci.count;
                row.last_active = now;
                remotes_by_key.entry(key).or_default().extend(ci.remotes.iter().copied());
            }
        }
        for (key, ips) in remotes_by_key {
            let mut names: Vec<String> = ips.into_iter().map(host_name).collect::<HashSet<_>>().into_iter().collect();
            names.sort();
            let mut text = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            if names.len() > 3 {
                text.push_str(&format!(" and {} more", names.len() - 3));
            }
            if let Some(r) = self.rows.get_mut(&key) {
                r.remotes = text;
            }
        }
        self.rows.retain(|_, r| now - r.last_active <= KEEP_IDLE_ROWS);
        self.rows.values().cloned().collect()
    }

    fn path_for(&mut self, pid: u32) -> Option<String> {
        if let Some(p) = self.pid_paths.get(&pid) {
            return Some(p.clone());
        }
        let p = util::process_path(pid)?;
        self.pid_paths.insert(pid, p.clone());
        Some(p)
    }

    fn friendly_for(&mut self, path: &str) -> String {
        if let Some(n) = self.friendly.get(path) {
            return n.clone();
        }
        let n = if path == "System" { "Windows kernel (System)".to_string() } else { util::friendly_exe_name(path) };
        self.friendly.insert(path.to_string(), n.clone());
        n
    }

    /// Finds or creates the row for a process and returns its key.
    fn row_for(&mut self, pid: u32) -> String {
        let path = self.path_for(pid);
        let mut services: Option<Vec<String>> = None;
        let key = match &path {
            None => format!("pid:{pid}"),
            Some(p) if util::eq_ic(util::file_name(p), "svchost.exe") => {
                services = self.pid_services.get(&pid).cloned();
                format!("svchost:{pid}")
            }
            Some(p) => p.to_lowercase(),
        };
        if let Some(row) = self.rows.get(&key) {
            let stale = match (&services, &row.item) {
                (Some(s), Some(it)) => it.specs.len() != s.len(),
                _ => false,
            };
            if stale {
                let it = self.make_item(path.as_deref().unwrap_or(""), services.as_deref());
                let row = self.rows.get_mut(&key).expect("row exists");
                row.name = it.name.clone();
                row.item = Some(it);
            }
            return key;
        }
        let (name, item) = match &path {
            None => match util::process_exe_name(pid) {
                Some(exe) => (format!("{exe} (process {pid}, Windows hides its file)"), None),
                None => (format!("Process {pid} (it closed before Block-Off could read its name)"), None),
            },
            Some(p) => {
                let it = self.make_item(p, services.as_deref());
                (it.name.clone(), Some(it))
            }
        };
        self.rows.insert(
            key.clone(),
            LiveRow {
                key: key.clone(),
                name,
                path: path.unwrap_or_default(),
                item,
                rate_down: 0,
                rate_up: 0,
                total_down: 0,
                total_up: 0,
                connections: 0,
                remotes: String::new(),
                last_active: Instant::now(),
            },
        );
        key
    }

    fn make_item(&mut self, path: &str, services: Option<&[String]>) -> Item {
        match services {
            Some(svcs) if !svcs.is_empty() => {
                let mut it = Item::new(format!("Windows services: {}", svcs.join(", ")), path);
                for s in svcs {
                    it.specs.push(RuleSpec::new(SpecKind::Service, s));
                    if it.warning.is_none() {
                        it.warning = catalog::warning_for_service(s);
                    }
                }
                it
            }
            _ => {
                let mut it = Item::new(self.friendly_for(path), path);
                it.specs.push(RuleSpec::new(SpecKind::Program, path));
                it.warning = catalog::warning_for_exe(path);
                it
            }
        }
    }
}
