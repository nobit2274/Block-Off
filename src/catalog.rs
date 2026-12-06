// Builds the lists the window shows: apps, Store apps, Windows features,
// Windows services and Windows programs.
use std::collections::{HashMap, HashSet};
use std::path::Path;

use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, GetLastError};
use windows::Win32::Storage::FileSystem::WIN32_FIND_DATAW;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_RUNNING, SERVICE_STATE_ALL, SERVICE_WIN32,
};
use windows::Win32::UI::Shell::{IShellLinkW, SHLoadIndirectString, ShellLink};
use windows::core::{Interface, PCWSTR};

use crate::fw::{RuleSpec, SpecKind};
use crate::util::{self, RegKey};

#[derive(Clone, Debug)]
pub struct Item {
    pub name: String,
    pub detail: String,
    pub note: String,
    /// Set for items that can break networking, security or updates.
    pub warning: Option<&'static str>,
    pub specs: Vec<RuleSpec>,
}

impl Item {
    pub fn new(name: impl Into<String>, detail: impl Into<String>) -> Item {
        Item { name: name.into(), detail: detail.into(), note: String::new(), warning: None, specs: Vec::new() }
    }

    pub fn blocked_count(&self, blocked: &HashSet<String>) -> usize {
        self.specs.iter().filter(|s| blocked.contains(&s.key_lc())).count()
    }
}

pub mod warnings {
    pub const NET: &str = "Windows needs this to join networks and look up web addresses. Block it and your whole PC can lose its internet connection.";
    pub const SECURITY: &str = "Microsoft Defender and SmartScreen use this to fetch new virus definitions and check your downloads. Block it and your PC gets less protection.";
    pub const UPDATES: &str =
        "Windows Update downloads security fixes through this. If you block it, your PC stops getting them.";
    pub const TIME: &str = "Windows sets your clock through this. Once the clock drifts too far, you can't open secure websites or sign in to your accounts.";
    pub const SVCHOST: &str = "svchost.exe runs dozens of Windows services at once, including the ones that connect you to the internet. Blocking it cuts off most of Windows, so block single services on the Windows services tab.";
    pub const KERNEL: &str = "This is the Windows kernel. It handles file sharing and network printers, and finds other PCs on your network.";
    pub const CORE: &str = "This is a core Windows process. Blocking it can break sign-in and security checks.";
    pub const SIGNIN: &str = "Windows signs you in to your Microsoft, work or school account through this. Block it and sign-in, PIN setup and apps that use your account can stop working.";
    pub const VPN: &str =
        "Windows sets up VPN and IPsec connections through this. Block it and your VPN can stop connecting.";
    pub const LICENSING: &str = "Windows and Store apps check their licences through this. Block it and Windows can say it isn't activated, or Store apps can refuse to open.";
}

const CRITICAL_SERVICES: &[(&str, &str)] = &[
    ("Dnscache", warnings::NET),
    ("Dhcp", warnings::NET),
    ("NlaSvc", warnings::NET),
    ("netprofm", warnings::NET),
    ("nsi", warnings::NET),
    ("Wcmsvc", warnings::NET),
    ("WlanSvc", warnings::NET),
    ("dot3svc", warnings::NET),
    ("WwanSvc", warnings::NET),
    ("iphlpsvc", warnings::NET),
    ("Netman", warnings::NET),
    ("RasMan", warnings::NET),
    ("BFE", warnings::NET),
    ("mpssvc", warnings::NET),
    ("WinHttpAutoProxySvc", warnings::NET),
    ("NcbService", warnings::NET),
    ("LanmanWorkstation", warnings::NET),
    ("WinDefend", warnings::SECURITY),
    ("WdNisSvc", warnings::SECURITY),
    ("Sense", warnings::SECURITY),
    ("SecurityHealthService", warnings::SECURITY),
    ("wscsvc", warnings::SECURITY),
    ("MDCoreSvc", warnings::SECURITY),
    ("wuauserv", warnings::UPDATES),
    ("UsoSvc", warnings::UPDATES),
    ("WaaSMedicSvc", warnings::UPDATES),
    ("BITS", warnings::UPDATES),
    ("TrustedInstaller", warnings::UPDATES),
    ("DoSvc", warnings::UPDATES),
    ("CryptSvc", warnings::UPDATES),
    ("W32Time", warnings::TIME),
    ("webthreatdefsvc", warnings::SECURITY),
    ("wlidsvc", warnings::SIGNIN),
    ("TokenBroker", warnings::SIGNIN),
    ("Netlogon", warnings::SIGNIN),
    ("NgcSvc", warnings::SIGNIN),
    ("IKEEXT", warnings::VPN),
    ("PolicyAgent", warnings::VPN),
    ("sppsvc", warnings::LICENSING),
    ("ClipSVC", warnings::LICENSING),
];

const CRITICAL_EXES: &[(&str, &str)] = &[
    ("svchost.exe", warnings::SVCHOST),
    ("lsass.exe", warnings::CORE),
    ("services.exe", warnings::CORE),
    ("wininit.exe", warnings::CORE),
    ("csrss.exe", warnings::CORE),
    ("winlogon.exe", warnings::CORE),
    ("MpCmdRun.exe", warnings::SECURITY),
    ("MsMpEng.exe", warnings::SECURITY),
    ("NisSrv.exe", warnings::SECURITY),
    ("MpDefenderCoreService.exe", warnings::SECURITY),
    ("smartscreen.exe", warnings::SECURITY),
    ("SecurityHealthService.exe", warnings::SECURITY),
    ("MoUsoCoreWorker.exe", warnings::UPDATES),
    ("TiWorker.exe", warnings::UPDATES),
    ("WaaSMedicAgent.exe", warnings::UPDATES),
];

const FRAMEWORK_PACKAGE_HINTS: &[&str] =
    &["vclibs", "net.native", "ui.xaml", "windowsappruntime", "winappruntime", "services.store.engagement", "directx"];

pub fn warning_for_exe(path: &str) -> Option<&'static str> {
    if util::eq_ic(path, "System") {
        return Some(warnings::KERNEL);
    }
    let f = util::file_name(path);
    CRITICAL_EXES.iter().find(|(n, _)| util::eq_ic(n, f)).map(|(_, w)| *w)
}

pub fn warning_for_service(name: &str) -> Option<&'static str> {
    CRITICAL_SERVICES.iter().find(|(n, _)| util::eq_ic(n, name)).map(|(_, w)| *w)
}

fn sort_by_name(items: &mut [Item]) {
    items.sort_by_cached_key(|i| i.name.to_lowercase());
}

fn is_under_windows(path: &str) -> bool {
    path == "System" || path.to_lowercase().starts_with(&(util::windows_dir().to_lowercase() + "\\"))
}

// ---------------- Apps (Start menu shortcuts + running programs outside Windows) ----------------

/// Returns the Apps list and fills `windows_programs` with running programs from the Windows folder.
pub fn load_apps(windows_programs: &mut Vec<Item>) -> Vec<Item> {
    let mut by_key: HashMap<String, Item> = HashMap::new();
    let mut order: Vec<String> = Vec::new();

    for (name, target) in start_menu_apps() {
        let spec = RuleSpec::new(SpecKind::Program, &target);
        if is_under_windows(&spec.value) || by_key.contains_key(&spec.key_lc()) {
            continue;
        }
        let mut it = Item::new(name, spec.value.clone());
        it.note = "Installed".into();
        it.warning = warning_for_exe(&spec.value);
        order.push(spec.key_lc());
        it.specs.push(spec.clone());
        by_key.insert(spec.key_lc(), it);
    }

    let mut win_by_key: HashMap<String, Item> = HashMap::new();
    for path in running_exe_paths() {
        let spec = RuleSpec::new(SpecKind::Program, &path);
        let under = is_under_windows(&spec.value);
        let target = if under { &mut win_by_key } else { &mut by_key };
        if let Some(existing) = target.get_mut(&spec.key_lc()) {
            if !existing.note.contains("unning") {
                existing.note =
                    if existing.note.is_empty() { "Running".into() } else { format!("{}, running", existing.note) };
            }
            continue;
        }
        let mut it = Item::new(util::friendly_exe_name(&spec.value), spec.value.clone());
        it.note = "Running".into();
        it.warning = warning_for_exe(&spec.value);
        it.specs.push(spec.clone());
        target.insert(spec.key_lc(), it);
    }

    let mut kernel = Item::new("Windows kernel (System)", "System");
    kernel.note = "Always running".into();
    kernel.warning = Some(warnings::KERNEL);
    kernel.specs.push(RuleSpec::new(SpecKind::Program, "System"));
    win_by_key.insert(kernel.specs[0].key_lc(), kernel);

    let mut win: Vec<Item> = win_by_key.into_values().collect();
    sort_by_name(&mut win);
    windows_programs.extend(win);

    let mut apps: Vec<Item> = by_key.into_values().collect();
    sort_by_name(&mut apps);
    apps
}

fn start_menu_apps() -> Vec<(String, String)> {
    let mut result = Vec::new();
    let roots = [
        format!(r"{}\Microsoft\Windows\Start Menu\Programs", util::env("ProgramData")),
        format!(r"{}\Microsoft\Windows\Start Menu\Programs", util::env("APPDATA")),
        format!(r"{}\Desktop", util::env("USERPROFILE")),
        format!(r"{}\Desktop", util::env("PUBLIC")),
    ];
    let link: IShellLinkW = match unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) } {
        Ok(l) => l,
        Err(_) => return result,
    };
    let Ok(file): Result<IPersistFile, _> = link.cast() else { return result };

    let mut stack: Vec<std::path::PathBuf> = roots.iter().map(Into::into).collect();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            // file_type() doesn't follow junctions or links to folders, so a
            // folder link that points back up the tree can't make this loop forever.
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            if !p.extension().map(|x| x.eq_ignore_ascii_case("lnk")).unwrap_or(false) {
                continue;
            }
            let name = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if name.to_lowercase().contains("uninstall") {
                continue;
            }
            let wp = util::wide(&p.display().to_string());
            unsafe {
                if file.Load(PCWSTR(wp.as_ptr()), STGM_READ).is_err() {
                    continue;
                }
                let mut buf = vec![0u16; 1024];
                let mut fd = WIN32_FIND_DATAW::default();
                if link.GetPath(&mut buf, &mut fd, 0).is_err() {
                    continue;
                }
                let target = util::from_wide(&buf);
                if !target.to_lowercase().ends_with(".exe") {
                    continue;
                }
                if util::file_name(&target).to_lowercase().starts_with("unins") || !Path::new(&target).exists() {
                    continue;
                }
                result.push((name, target));
            }
        }
    }
    result
}

pub fn running_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return pids };
        let mut pe = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                pids.push(pe.th32ProcessID);
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    pids
}

fn running_exe_paths() -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for pid in running_pids() {
        if pid <= 4 {
            continue;
        }
        if let Some(p) = util::process_path(pid)
            && seen.insert(p.to_lowercase())
        {
            out.push(p);
        }
    }
    out
}

// ---------------- Store apps (package SIDs) ----------------

#[derive(Clone, Debug)]
pub struct PackageInfo {
    pub sid: String,
    /// Package family name, lower case.
    pub moniker: String,
    pub name: String,
}

fn load_indirect(src: &str) -> Option<String> {
    let w = util::wide(src);
    let mut buf = vec![0u16; 1024];
    unsafe { SHLoadIndirectString(PCWSTR(w.as_ptr()), &mut buf, None).ok()? };
    let s = util::from_wide(&buf);
    if s.is_empty() { None } else { Some(s) }
}

pub fn load_packages() -> Vec<PackageInfo> {
    const MAP: &str =
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";
    const REPO: &str =
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    let full_names = RegKey::open(HKEY_CURRENT_USER, REPO).map(|k| k.subkey_names()).unwrap_or_default();
    let mut result = Vec::new();
    let Some(map) = RegKey::open(HKEY_CURRENT_USER, MAP) else { return result };
    for sid in map.subkey_names() {
        let Some(k) = map.subkey(&sid) else { continue };
        let moniker = k.string("Moniker").unwrap_or_default();
        if moniker.is_empty() {
            continue;
        }
        let display = k.string("DisplayName").unwrap_or_default();
        let name = resolve_package_name(&moniker, &display, &full_names);
        result.push(PackageInfo { sid, moniker: moniker.to_lowercase(), name });
    }
    result
}

fn resolve_package_name(moniker: &str, display: &str, full_names: &[String]) -> String {
    let is_res = display.to_lowercase().starts_with("ms-resource:");
    if display.starts_with('@') {
        if let Some(s) = load_indirect(display) {
            return s;
        }
    } else if !display.is_empty() && !is_res {
        return display.to_string();
    }
    let (pkg_name, publisher) = match moniker.rfind('_') {
        Some(i) => (&moniker[..i], &moniker[i + 1..]),
        None => (moniker, ""),
    };
    if is_res {
        let prefix = format!("{}_", pkg_name.to_lowercase());
        let suffix = format!("_{}", publisher.to_lowercase());
        let main_suffix = format!("__{}", publisher.to_lowercase());
        let mut candidates: Vec<&String> = full_names
            .iter()
            .filter(|f| {
                let l = f.to_lowercase();
                l.starts_with(&prefix) && l.ends_with(&suffix)
            })
            .collect();
        candidates.sort_by_key(|f| if f.to_lowercase().ends_with(&main_suffix) { 0 } else { 1 });
        if let Some(full) = candidates.first() {
            let real_name = full.split('_').next().unwrap_or(pkg_name);
            let rest = &display["ms-resource:".len()..];
            let mut uris = Vec::new();
            if rest.starts_with("//") {
                uris.push(format!("ms-resource:{rest}"));
            } else {
                let r = rest.trim_start_matches('/');
                uris.push(format!("ms-resource://{real_name}/{r}"));
                uris.push(format!("ms-resource://{real_name}/Resources/{r}"));
            }
            for u in uris {
                if let Some(s) = load_indirect(&format!("@{{{full}?{u}}}")) {
                    return s;
                }
            }
        }
    }
    pkg_name.to_string()
}

pub fn store_app_items(packages: &[PackageInfo]) -> Vec<Item> {
    let mut list: Vec<Item> = packages
        .iter()
        .filter(|p| !FRAMEWORK_PACKAGE_HINTS.iter().any(|h| p.moniker.contains(h)))
        .map(|p| {
            let mut it = Item::new(p.name.clone(), p.moniker.clone());
            it.specs.push(RuleSpec::new(SpecKind::Package, &p.sid));
            it
        })
        .collect();
    sort_by_name(&mut list);
    list
}

// ---------------- Windows services ----------------

#[derive(Clone, Debug)]
pub struct ServiceInfo {
    pub name: String,
    pub display: String,
    pub running: bool,
    pub pid: u32,
}

/// Every Win32 service with its display name, state and process ID.
pub fn enum_services() -> Vec<ServiceInfo> {
    let mut out = Vec::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else {
            return out;
        };
        // u64 storage keeps the buffer 8-byte aligned for the structs (and their
        // pointers) Windows writes into it.
        let mut buf: Vec<u64> = vec![0; 256 * 1024 / 8];
        let mut resume = 0u32;
        // Windows hands out the list in parts. The cap stops a runaway loop if it
        // keeps saying "more data" without giving any.
        for _ in 0..64 {
            let mut needed = 0u32;
            let mut count = 0u32;
            let bytes = std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, buf.len() * 8);
            let r = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(bytes),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            );
            let more = r.is_err() && GetLastError() == ERROR_MORE_DATA;
            if r.is_err() && !more {
                break;
            }
            let items = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
            for s in items {
                out.push(ServiceInfo {
                    name: util::from_pwstr(s.lpServiceName),
                    display: util::from_pwstr(s.lpDisplayName),
                    running: s.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING,
                    pid: s.ServiceStatusProcess.dwProcessId,
                });
            }
            if !more {
                break;
            }
            if needed as usize > buf.len() * 8 {
                buf.resize((needed as usize).div_ceil(8), 0);
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    out
}

pub fn load_services(installed: &mut HashSet<String>) -> Vec<Item> {
    let services = RegKey::open(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services");
    let mut list = Vec::new();
    for s in enum_services() {
        installed.insert(s.name.to_lowercase());
        let key = services.as_ref().and_then(|k| k.subkey(&s.name));
        let image = key.as_ref().and_then(|k| k.string("ImagePath")).map(|p| util::expand_env(&p)).unwrap_or_default();
        let sid_type = key.as_ref().and_then(|k| k.dword("ServiceSidType")).unwrap_or(0);
        let host = if image.to_lowercase().contains("svchost.exe") {
            "Shared Windows service host (svchost)".to_string()
        } else {
            image.trim().to_string()
        };
        let mut it = Item::new(s.display.clone(), format!("{}  |  {}", s.name, host));
        it.note = if s.running { "Running".into() } else { "Stopped".into() };
        if sid_type == 0 {
            it.note.push_str(". Windows can't single out this service's traffic, so a block may do nothing");
        }
        it.warning = warning_for_service(&s.name);
        it.specs.push(RuleSpec::new(SpecKind::Service, &s.name));
        list.push(it);
    }
    sort_by_name(&mut list);
    list
}

// ---------------- Windows features (curated groups) ----------------

struct FeatureDef {
    name: &'static str,
    detail: &'static str,
    warning: Option<&'static str>,
    services: &'static [&'static str],
    exes: Vec<String>,
    packages: &'static [&'static str],
}

fn feature_defs() -> Vec<FeatureDef> {
    let win = util::windows_dir();
    let sys = format!(r"{win}\System32");
    let pf86 = util::env("ProgramFiles(x86)");
    vec![
        FeatureDef {
            name: "Windows Update",
            detail: "Downloads Windows updates and security fixes",
            warning: Some(warnings::UPDATES),
            services: &["wuauserv", "UsoSvc", "WaaSMedicSvc", "BITS", "DoSvc"],
            exes: vec![
                format!(r"{sys}\MoUsoCoreWorker.exe"),
                format!(r"{sys}\usoclient.exe"),
                format!(r"{sys}\WaaSMedicAgent.exe"),
            ],
            packages: &[],
        },
        FeatureDef {
            name: "Delivery Optimization",
            detail: "Shares update downloads with other PCs",
            warning: Some(warnings::UPDATES),
            services: &["DoSvc"],
            exes: vec![],
            packages: &[],
        },
        FeatureDef {
            name: "Microsoft Store",
            detail: "The Store app and its app installer service",
            warning: None,
            services: &["InstallService"],
            exes: vec![],
            packages: &["microsoft.windowsstore_8wekyb3d8bbwe"],
        },
        FeatureDef {
            name: "Telemetry and diagnostic data",
            detail: "Sends usage and diagnostic data to Microsoft",
            warning: None,
            services: &["DiagTrack", "dmwappushservice"],
            exes: vec![format!(r"{sys}\CompatTelRunner.exe"), format!(r"{sys}\DeviceCensus.exe")],
            packages: &[],
        },
        FeatureDef {
            name: "Error reporting",
            detail: "Sends crash reports to Microsoft",
            warning: None,
            services: &["WerSvc"],
            exes: vec![format!(r"{sys}\WerFault.exe"), format!(r"{sys}\wermgr.exe")],
            packages: &[],
        },
        FeatureDef {
            name: "Web results in Start search",
            detail: "Search box on the taskbar and in Start",
            warning: None,
            services: &[],
            exes: vec![format!(r"{win}\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe")],
            packages: &[],
        },
        FeatureDef {
            name: "Widgets and news",
            detail: "Weather and news board on the taskbar",
            warning: None,
            services: &[],
            exes: vec![],
            packages: &["microsoftwindows.client.webexperience_cw5n1h2txyewy"],
        },
        FeatureDef {
            name: "Windows Spotlight and suggestions",
            detail: "Lock screen pictures, tips and suggested apps",
            warning: None,
            services: &[],
            exes: vec![],
            packages: &["microsoft.windows.contentdeliverymanager_cw5n1h2txyewy"],
        },
        FeatureDef {
            name: "Copilot",
            detail: "The Copilot app",
            warning: None,
            services: &[],
            exes: vec![],
            packages: &["microsoft.copilot_8wekyb3d8bbwe"],
        },
        FeatureDef {
            name: "Microsoft Defender and SmartScreen",
            detail: "Virus definitions, cloud protection and download checks",
            warning: Some(warnings::SECURITY),
            services: &["WinDefend", "WdNisSvc", "Sense", "MDCoreSvc"],
            exes: vec![format!(r"{sys}\smartscreen.exe")],
            packages: &[],
        },
        FeatureDef {
            name: "Clock sync",
            detail: "Keeps the PC clock right",
            warning: Some(warnings::TIME),
            services: &["W32Time"],
            exes: vec![],
            packages: &[],
        },
        FeatureDef {
            name: "Location and maps",
            detail: "Location lookups and offline map downloads",
            warning: None,
            services: &["lfsvc", "MapsBroker"],
            exes: vec![],
            packages: &[],
        },
        FeatureDef {
            name: "Xbox services",
            detail: "Xbox sign-in, game saves and networking",
            warning: None,
            services: &["XblAuthManager", "XblGameSave", "XboxNetApiSvc", "XboxGipSvc"],
            exes: vec![],
            packages: &[],
        },
        FeatureDef {
            name: "Microsoft Edge updater",
            detail: "Keeps Edge up to date in the background",
            warning: None,
            services: &["edgeupdate", "edgeupdatem"],
            exes: vec![format!(r"{pf86}\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe")],
            packages: &[],
        },
    ]
}

pub fn load_features(installed: &HashSet<String>, packages: &[PackageInfo]) -> Vec<Item> {
    let by_moniker: HashMap<&str, &str> = packages.iter().map(|p| (p.moniker.as_str(), p.sid.as_str())).collect();
    let mut list = Vec::new();
    for d in feature_defs() {
        let mut it = Item::new(d.name, d.detail);
        it.warning = d.warning;
        let mut parts = Vec::new();
        for s in d.services {
            if installed.contains(&s.to_lowercase()) {
                it.specs.push(RuleSpec::new(SpecKind::Service, s));
                parts.push(s.to_string());
            }
        }
        for e in &d.exes {
            if Path::new(e).exists() {
                it.specs.push(RuleSpec::new(SpecKind::Program, e));
                parts.push(util::file_name(e).to_string());
            }
        }
        for m in d.packages {
            if let Some(sid) = by_moniker.get(m) {
                it.specs.push(RuleSpec::new(SpecKind::Package, sid));
                parts.push(m.rsplit_once('_').map(|x| x.0).unwrap_or(m).to_string());
            }
        }
        if it.specs.is_empty() {
            continue;
        }
        it.note = format!("Covers: {}", parts.join(", "));
        list.push(it);
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_ignore_case() {
        assert_eq!(warning_for_service("dnscache"), Some(warnings::NET));
        assert_eq!(warning_for_service("TOKENBROKER"), Some(warnings::SIGNIN));
        assert_eq!(warning_for_service("Spooler"), None);
        assert_eq!(warning_for_exe(r"C:\Windows\System32\SVCHOST.EXE"), Some(warnings::SVCHOST));
        assert_eq!(warning_for_exe("system"), Some(warnings::KERNEL));
        assert_eq!(warning_for_exe(r"C:\Apps\game.exe"), None);
    }

    #[test]
    fn no_duplicate_warning_entries() {
        let mut seen = HashSet::new();
        for (n, _) in CRITICAL_SERVICES.iter().chain(CRITICAL_EXES) {
            assert!(seen.insert(n.to_lowercase()), "{n} is listed twice");
        }
    }

    #[test]
    fn package_name_falls_back_to_moniker() {
        assert_eq!(resolve_package_name("contoso.app_abc123", "Contoso App", &[]), "Contoso App");
        assert_eq!(resolve_package_name("contoso.app_abc123", "", &[]), "contoso.app");
        assert_eq!(resolve_package_name("contoso.app_abc123", "ms-resource:AppName", &[]), "contoso.app");
    }
}
