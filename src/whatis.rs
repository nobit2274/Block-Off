// "What is this?": tells you what a program, service or Store app is, so you
// can decide whether to trust it. It checks the file's digital signature
// (including Windows' catalog-signed system files), where the file lives and
// what its version info says, and offers a web search and a VirusTotal lookup.
use std::ffi::c_void;
use std::io::Read;
use std::os::windows::process::CommandExt;

use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, HWND, LPARAM, S_FALSE, S_OK, WPARAM};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_SHA256_ALGORITHM,
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData,
    BCryptOpenAlgorithmProvider, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W, SC_MANAGER_CONNECT,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTIONW, SERVICE_QUERY_CONFIG,
};
use windows::Win32::UI::Controls::{
    TASKDIALOG_BUTTON, TASKDIALOG_NOTIFICATIONS, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TD_INFORMATION_ICON,
    TD_SHIELD_ICON, TD_WARNING_ICON, TDCBF_CLOSE_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION, TDF_SIZE_TO_CONTENT,
    TDN_BUTTON_CLICKED, TaskDialogIndirect,
};
use windows::core::{HRESULT, PCWSTR, w};

use crate::catalog::Item;
use crate::fw::SpecKind;
use crate::{log, util};

const ID_SEARCH: i32 = 1001;
const ID_VIRUSTOTAL: i32 = 1002;
const ID_FOLDER: i32 = 1003;

/// What a row in the window stands for.
pub enum Subject {
    Program {
        name: String,
        path: String,
    },
    Services {
        name: String,
        services: Vec<String>,
        host: String,
    },
    Package {
        name: String,
        family: String,
    },
    Feature {
        name: String,
        covers: Vec<String>,
    },
    /// A process whose file Windows doesn't reveal.
    Hidden {
        name: String,
    },
}

impl Subject {
    /// Works out the subject from a list item, or from a Live row's name and path.
    pub fn from_item(item: Option<&Item>, name: &str, path: &str, family: impl Fn(&str) -> Option<String>) -> Subject {
        let Some(it) = item else {
            return if path.contains('\\') {
                Subject::Program { name: name.into(), path: path.into() }
            } else {
                Subject::Hidden { name: name.into() }
            };
        };
        if !it.specs.is_empty() && it.specs.iter().all(|s| s.kind == SpecKind::Service) {
            let host = host_exe(&it.detail);
            return Subject::Services {
                name: it.name.clone(),
                services: it.specs.iter().map(|s| s.value.clone()).collect(),
                host,
            };
        }
        if it.specs.len() > 1 {
            return Subject::Feature { name: it.name.clone(), covers: it.specs.iter().map(|s| s.short()).collect() };
        }
        match it.specs.first() {
            Some(s) if s.kind == SpecKind::Package => {
                Subject::Package { name: it.name.clone(), family: family(&s.value).unwrap_or_else(|| s.value.clone()) }
            }
            Some(s) if s.kind == SpecKind::Program && !util::eq_ic(&s.value, "System") => {
                Subject::Program { name: it.name.clone(), path: s.value.clone() }
            }
            _ => Subject::Hidden { name: it.name.clone() },
        }
    }

    pub fn file(&self) -> Option<&str> {
        match self {
            Subject::Program { path, .. } => Some(path),
            Subject::Services { host, .. } if !host.is_empty() => Some(host),
            _ => None,
        }
    }

    pub fn search_query(&self) -> String {
        match self {
            Subject::Program { path, .. } => {
                let file = util::file_name(path);
                let company = util::version_field(path, "CompanyName").unwrap_or_default();
                let company = if company.trim().is_empty() { String::new() } else { format!("{} ", company.trim()) };
                format!("\"{file}\" {company}what is this program")
            }
            Subject::Services { services, .. } => {
                format!("\"{}\" Windows service what does it do", services.join("\" \""))
            }
            Subject::Package { name, family } => format!("\"{name}\" {family} Windows app"),
            Subject::Feature { name, .. } => format!("Windows {name} what is it"),
            Subject::Hidden { name } => {
                let exe = name.split(" (").next().unwrap_or(name);
                format!("\"{exe}\" Windows process what is it")
            }
        }
    }
}

/// The .exe a service runs in, from a row's Details text: either a plain path
/// (Live tab), or "name | <command line>" (Windows services tab).
fn host_exe(detail: &str) -> String {
    let part = detail.rsplit(" | ").next().unwrap_or(detail).trim();
    if part.to_lowercase().contains("(svchost)") {
        return format!(r"{}\System32\svchost.exe", util::windows_dir());
    }
    let exe = if let Some(rest) = part.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest).to_string()
    } else {
        match part.to_lowercase().find(".exe") {
            Some(i) => part[..i + 4].to_string(),
            None => part.to_string(),
        }
    };
    if exe.contains('\\') { exe } else { String::new() }
}

// ---------------- digital signatures ----------------

pub enum Signature {
    /// Valid signature from this signer. `catalog` is true for Windows files that
    /// Microsoft signs in bulk through a catalog instead of inside the file.
    Valid {
        signer: String,
        catalog: bool,
    },
    /// The file has a signature, but it doesn't match the file or the signer isn't trusted.
    Broken(String),
    Unsigned,
}

pub fn verify(path: &str) -> Signature {
    let wpath = util::wide(path);
    unsafe {
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wpath.as_ptr()),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };
        let r = run_trust(&mut data);
        if r == 0 {
            return Signature::Valid { signer: signer_and_close(&mut data), catalog: false };
        }
        close_trust(&mut data);
        // 0x800B0100 TRUST_E_NOSIGNATURE: no signature inside the file. Windows'
        // own files keep theirs in a catalog, so look there next.
        if r as u32 != 0x800B_0100 {
            return Signature::Broken(format!("Windows rejected the signature (code 0x{:08X})", r as u32));
        }
        verify_catalog(path).unwrap_or(Signature::Unsigned)
    }
}

unsafe fn run_trust(data: &mut WINTRUST_DATA) -> i32 {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe { WinVerifyTrust(HWND::default(), &mut action, data as *mut _ as *mut c_void) }
}

unsafe fn close_trust(data: &mut WINTRUST_DATA) {
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        run_trust(data);
    }
}

/// Reads the signer's name from a verified WinVerifyTrust call, then closes it.
unsafe fn signer_and_close(data: &mut WINTRUST_DATA) -> String {
    let mut name = String::from("an unknown signer");
    unsafe {
        let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
        if !prov.is_null() {
            let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if !sgnr.is_null() && !(*sgnr).pasCertChain.is_null() {
                let cert = (*(*sgnr).pasCertChain).pCert;
                if !cert.is_null() {
                    let mut buf = vec![0u16; 256];
                    let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
                    if n > 1 {
                        name = util::from_wide(&buf);
                    }
                }
            }
        }
        close_trust(data);
    }
    name
}

fn open_read(path: &str) -> Option<HANDLE> {
    let w = util::wide(path);
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            None,
        )
        .ok()
    }
}

fn verify_catalog(path: &str) -> Option<Signature> {
    let file = open_read(path)?;
    let mut result = None;
    unsafe {
        for alg in [w!("SHA256"), PCWSTR::null()] {
            let mut admin = 0isize;
            if CryptCATAdminAcquireContext2(&mut admin, None, alg, None, 0).is_err() {
                continue;
            }
            let mut size = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, None, 0);
            let mut hash = vec![0u8; size.max(1) as usize];
            if size == 0
                || CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, Some(hash.as_mut_ptr()), 0).is_err()
            {
                let _ = CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, 0, None);
            if cat != 0 {
                let mut info =
                    CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                if CryptCATCatalogInfoFromContext(cat, &mut info, 0).is_ok() {
                    let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
                    let wtag = util::wide(&tag);
                    let wpath = util::wide(path);
                    let mut ci = WINTRUST_CATALOG_INFO {
                        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                        pcwszMemberTag: PCWSTR(wtag.as_ptr()),
                        pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                        hMemberFile: file,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: hash.len() as u32,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    let mut data = WINTRUST_DATA {
                        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                        dwUIChoice: WTD_UI_NONE,
                        fdwRevocationChecks: WTD_REVOKE_NONE,
                        dwUnionChoice: WTD_CHOICE_CATALOG,
                        Anonymous: WINTRUST_DATA_0 { pCatalog: &mut ci },
                        dwStateAction: WTD_STATEACTION_VERIFY,
                        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                        ..Default::default()
                    };
                    let r = run_trust(&mut data);
                    result = Some(if r == 0 {
                        Signature::Valid { signer: signer_and_close(&mut data), catalog: true }
                    } else {
                        close_trust(&mut data);
                        Signature::Broken(format!("Windows rejected the catalog signature (code 0x{:08X})", r as u32))
                    });
                }
                let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if result.is_some() {
                break;
            }
        }
        let _ = CloseHandle(file);
    }
    result
}

// ---------------- file facts ----------------

/// The file's SHA-256 fingerprint in lower-case hex. VirusTotal looks files up by it.
pub fn sha256(path: &str) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("Windows couldn't open {path}: {e}"))?;
    unsafe {
        let mut alg = BCRYPT_ALG_HANDLE::default();
        BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, None, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0))
            .ok()
            .map_err(|e| e.to_string())?;
        let mut h = BCRYPT_HASH_HANDLE::default();
        let result = (|| {
            BCryptCreateHash(alg, &mut h, None, None, 0).ok().map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                BCryptHashData(h, &buf[..n], 0).ok().map_err(|e| e.to_string())?;
            }
            let mut out = [0u8; 32];
            BCryptFinishHash(h, &mut out, 0).ok().map_err(|e| e.to_string())?;
            Ok(out.iter().map(|b| format!("{b:02x}")).collect())
        })();
        if !h.is_invalid() {
            let _ = BCryptDestroyHash(h);
        }
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
        result
    }
}

/// Where the file sits, in words, plus a warning for places malware likes.
fn location(path: &str) -> (String, Option<&'static str>) {
    let p = path.to_lowercase();
    let win = util::windows_dir().to_lowercase();
    let local = util::env("LOCALAPPDATA").to_lowercase();
    let temp = util::env("TEMP").to_lowercase();
    let profile = util::env("USERPROFILE").to_lowercase();
    if p.starts_with(&format!("{win}\\")) {
        ("in the Windows folder".into(), None)
    } else if p.contains("\\program files\\windowsapps\\") {
        ("in the Microsoft Store apps folder".into(), None)
    } else if p.contains("\\program files") {
        ("in Program Files, where installers put programs".into(), None)
    } else if !temp.is_empty() && p.starts_with(&temp) {
        (
            "in your Temp folder".into(),
            Some("Programs that run from the Temp folder are often installers, and sometimes malware."),
        )
    } else if !profile.is_empty() && p.starts_with(&format!("{profile}\\downloads")) {
        ("in your Downloads folder".into(), Some("This program runs straight from Downloads, so nobody installed it."))
    } else if !local.is_empty() && p.starts_with(&local) {
        ("in your AppData folder, where some apps install for one user".into(), None)
    } else if p.starts_with("\\device\\") || p.starts_with("\\\\") {
        ("on a network or special drive".into(), None)
    } else {
        (
            "outside the usual program folders".into(),
            Some("Most installed programs live in Program Files or the Windows folder."),
        )
    }
}

fn service_description(name: &str) -> Option<String> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).ok()?;
        let wname = util::wide(name);
        let svc = OpenServiceW(scm, PCWSTR(wname.as_ptr()), SERVICE_QUERY_CONFIG);
        let mut out = None;
        if let Ok(svc) = svc {
            // u64 storage keeps the buffer 8-byte aligned for SERVICE_DESCRIPTIONW.
            let mut buf = vec![0u64; 8192 / 8];
            let bytes = std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, buf.len() * 8);
            let mut needed = 0u32;
            if QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, Some(bytes), &mut needed).is_ok() {
                let d = &*(buf.as_ptr() as *const SERVICE_DESCRIPTIONW);
                let s = util::from_pwstr(d.lpDescription);
                if !s.trim().is_empty() {
                    out = Some(s.trim().to_string());
                }
            }
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
        out
    }
}

fn display_name(service: &str) -> String {
    crate::catalog::enum_services()
        .into_iter()
        .find(|s| util::eq_ic(&s.name, service))
        .map(|s| s.display)
        .unwrap_or_else(|| service.to_string())
}

// ---------------- the dialog ----------------

struct Report {
    icon: PCWSTR,
    headline: String,
    body: String,
    file: Option<String>,
    query: String,
}

fn program_report(name: &str, path: &str) -> Report {
    let mut body = String::new();
    let exists = std::path::Path::new(path).is_file();
    let (place, place_warning) = location(path);
    let sig = if exists { verify(path) } else { Signature::Unsigned };
    let in_windows = place.starts_with("in the Windows folder");
    let (icon, headline, verdict) = match &sig {
        Signature::Valid { signer, .. } if in_windows && signer.contains("Microsoft") => (
            TD_SHIELD_ICON,
            "Part of Windows".to_string(),
            format!("{signer} signed this file, and it sits in the Windows folder."),
        ),
        Signature::Valid { signer, catalog } => (
            TD_INFORMATION_ICON,
            format!("Signed by {signer}"),
            format!(
                "Windows checked the {}signature: the file is exactly what {signer} shipped. That tells you who made it, not whether you want it.",
                if *catalog { "catalog " } else { "" }
            ),
        ),
        Signature::Broken(why) => (
            TD_WARNING_ICON,
            "The signature doesn't check out".to_string(),
            format!("{why}. Someone may have changed the file after its maker signed it. Check it on VirusTotal."),
        ),
        Signature::Unsigned if !exists => (
            TD_WARNING_ICON,
            "Block-Off can't find this file".to_string(),
            "The program may have closed and deleted itself, or Windows hides it.".to_string(),
        ),
        Signature::Unsigned => (
            TD_WARNING_ICON,
            "Nobody signed this file".to_string(),
            "Many small tools ship unsigned, and so does most malware. Check it on VirusTotal before you trust it."
                .to_string(),
        ),
    };
    body.push_str(&verdict);
    body.push_str("\n\n");
    if let Some(d) = util::version_field(path, "FileDescription") {
        body.push_str(&format!("Description: {d}\n"));
    }
    if let Some(c) = util::version_field(path, "CompanyName") {
        body.push_str(&format!("Company: {c}\n"));
    }
    if let Some(p) = util::version_field(path, "ProductName") {
        let v = util::version_field(path, "ProductVersion").unwrap_or_default();
        body.push_str(&format!("Product: {p} {v}\n"));
    }
    body.push_str(&format!("File: {path}\n"));
    body.push_str(&format!("Location: {place}\n"));
    if let Ok(m) = std::fs::metadata(path) {
        body.push_str(&format!("Size: {:.1} MB\n", m.len() as f64 / 1_048_576.0));
    }
    if let Some(w) = place_warning {
        body.push_str(&format!("\n{w}\n"));
    }
    let _ = name;
    Report {
        icon,
        headline,
        body: body.trim_end().to_string(),
        file: if exists { Some(path.to_string()) } else { None },
        query: String::new(),
    }
}

fn build(subject: &Subject) -> Report {
    let mut r = match subject {
        Subject::Program { name, path } => {
            let mut r = program_report(name, path);
            r.headline = format!("{name}: {}", r.headline);
            r
        }
        Subject::Services { name, services, host } => {
            let mut body = String::new();
            for s in services.iter().take(6) {
                let display = display_name(s);
                body.push_str(&format!("{display} ({s})\n"));
                match service_description(s) {
                    Some(d) => body.push_str(&format!("{d}\n\n")),
                    None => body.push_str("Windows has no description for this service.\n\n"),
                }
            }
            if services.len() > 6 {
                body.push_str(&format!("and {} more services\n\n", services.len() - 6));
            }
            let mut file = None;
            if !host.is_empty() {
                let sig = match verify(host) {
                    Signature::Valid { signer, .. } => format!("signed by {signer}"),
                    Signature::Broken(_) => "its signature doesn't check out".into(),
                    Signature::Unsigned => "not signed".into(),
                };
                body.push_str(&format!("Runs inside: {host} ({sig})"));
                file = Some(host.clone());
            }
            Report {
                icon: TD_INFORMATION_ICON,
                headline: if services.len() == 1 { format!("Windows service: {name}") } else { name.clone() },
                body: body.trim_end().to_string(),
                file,
                query: String::new(),
            }
        }
        Subject::Package { name, family } => Report {
            icon: TD_INFORMATION_ICON,
            headline: format!("Store app: {name}"),
            body: format!(
                "Windows installed this app from a package, either from the Microsoft Store or as part of Windows. \
                 The Store checks and signs every package.\n\nPackage: {family}"
            ),
            file: None,
            query: String::new(),
        },
        Subject::Feature { name, covers } => Report {
            icon: TD_SHIELD_ICON,
            headline: format!("Windows feature: {name}"),
            body: format!("Block-Off groups these parts of Windows under this name:\n{}", covers.join(", ")),
            file: None,
            query: String::new(),
        },
        Subject::Hidden { name } => Report {
            icon: TD_WARNING_ICON,
            headline: name.clone(),
            body: "Windows won't show this program's file to other programs, not even to an administrator. \
                   Windows does that for its own protected processes, such as antivirus and system components. \
                   Search the web for the name to learn more."
                .into(),
            file: None,
            query: String::new(),
        },
    };
    r.query = subject.search_query();
    r
}

/// The dialog's text as plain lines, for the command line.
pub fn describe(subject: &Subject) -> String {
    let r = build(subject);
    format!("{}\n\n{}\n\nWeb search: {}", r.headline, r.body, r.query)
}

struct DialogState {
    file: Option<String>,
    query: String,
}

/// Shows the "What is this?" dialog for a row.
pub fn show(owner: HWND, subject: &Subject) {
    let r = build(subject);
    let state = DialogState { file: r.file.clone(), query: r.query.clone() };
    let title = util::wide("Block-Off: what is this?");
    let head = util::wide(&r.headline);
    let body = util::wide(&r.body);
    let footer = util::wide(
        "The web search and VirusTotal open in your browser. VirusTotal gets only the file's fingerprint (its SHA-256 hash), never the file.",
    );
    let t_search = util::wide("Search the web");
    let t_vt = util::wide("Check on VirusTotal");
    let t_folder = util::wide("Open file location");
    let mut buttons = vec![TASKDIALOG_BUTTON { nButtonID: ID_SEARCH, pszButtonText: PCWSTR(t_search.as_ptr()) }];
    if state.file.is_some() {
        buttons.push(TASKDIALOG_BUTTON { nButtonID: ID_VIRUSTOTAL, pszButtonText: PCWSTR(t_vt.as_ptr()) });
        buttons.push(TASKDIALOG_BUTTON { nButtonID: ID_FOLDER, pszButtonText: PCWSTR(t_folder.as_ptr()) });
    }
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: owner,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT,
        dwCommonButtons: TDCBF_CLOSE_BUTTON,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        Anonymous1: TASKDIALOGCONFIG_0 { pszMainIcon: r.icon },
        pszMainInstruction: PCWSTR(head.as_ptr()),
        pszContent: PCWSTR(body.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        pszFooter: if state.file.is_some() { PCWSTR(footer.as_ptr()) } else { PCWSTR::null() },
        pfCallback: Some(callback),
        lpCallbackData: &state as *const _ as isize,
        ..Default::default()
    };
    if let Err(e) = unsafe { TaskDialogIndirect(&config, None, None, None) } {
        log::error("Showing the What is this? dialog", &e.to_string());
    }
}

unsafe extern "system" fn callback(
    hwnd: HWND,
    msg: TASKDIALOG_NOTIFICATIONS,
    wp: WPARAM,
    _lp: LPARAM,
    data: isize,
) -> HRESULT {
    if msg != TDN_BUTTON_CLICKED || data == 0 {
        return S_OK;
    }
    let state = unsafe { &*(data as *const DialogState) };
    match wp.0 as i32 {
        ID_SEARCH => {
            search_web(&state.query);
            S_FALSE // keep the dialog open
        }
        ID_VIRUSTOTAL => {
            if let Some(f) = &state.file {
                virustotal(hwnd, f);
            }
            S_FALSE
        }
        ID_FOLDER => {
            if let Some(f) = &state.file {
                open_folder(f);
            }
            S_FALSE
        }
        _ => S_OK,
    }
}

// ---------------- actions ----------------

/// Opens a web page in your normal browser. Block-Off runs as administrator, and
/// a browser it started itself would get admin rights too. So it asks the
/// desktop (Explorer, which runs without admin rights) to open the page.
///
/// Block-Off used to pass the address to explorer.exe on its command line, but
/// Explorer misreads addresses that contain %22 (an encoded quote mark) and opens
/// the Documents folder instead. The search links contain those.
fn open_url(url: &str) {
    if let Err(e) = desktop_shell_execute(url) {
        log::error("Opening a web page through the desktop", &format!("{url}\n{e}"));
        // Last resort: a link file. Explorer opens files reliably, whatever is in them.
        let file = std::env::temp_dir().join("Block-Off link.url");
        let explorer = format!(r"{}\explorer.exe", util::windows_dir());
        let opened =
            std::fs::write(&file, format!("[InternetShortcut]\r\nURL={url}\r\n")).map_err(|e| e.to_string()).and_then(
                |_| std::process::Command::new(explorer).arg(&file).spawn().map(|_| ()).map_err(|e| e.to_string()),
            );
        if let Err(e) = opened {
            log::error("Opening a web page", &format!("{url}\n{e}"));
        }
    }
}

/// Runs ShellExecute inside Explorer's own process, as the signed-in user
/// without admin rights.
fn desktop_shell_execute(target: &str) -> windows::core::Result<()> {
    use windows::Win32::System::Com::{CLSCTX_LOCAL_SERVER, CoCreateInstance, IDispatch, IServiceProvider};
    use windows::Win32::UI::Shell::{
        IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellView, IShellWindows, SID_STopLevelBrowser,
        SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH, ShellWindows,
    };
    use windows::core::{BSTR, Interface, VARIANT};
    unsafe {
        let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)?;
        let empty = VARIANT::default();
        let mut hwnd = 0i32;
        let desktop: IDispatch = windows.FindWindowSW(&empty, &empty, SWC_DESKTOP, &mut hwnd, SWFO_NEEDDISPATCH)?;
        let provider: IServiceProvider = desktop.cast()?;
        let browser: IShellBrowser = provider.QueryService(&SID_STopLevelBrowser)?;
        let view: IShellView = browser.QueryActiveShellView()?;
        let background: IDispatch = view.GetItemObject(SVGIO_BACKGROUND)?;
        let folder_view: IShellFolderViewDual = background.cast()?;
        let shell: IShellDispatch2 = folder_view.Application()?.cast()?;
        let none = VARIANT::default();
        shell.ShellExecute(&BSTR::from(target), &none, &none, &VARIANT::from(BSTR::from("open")), &VARIANT::from(1i32))
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn search_web(query: &str) {
    open_url(&format!("https://www.google.com/search?q={}", url_encode(query)));
}

pub fn virustotal(owner: HWND, path: &str) {
    match sha256(path) {
        Ok(h) => open_url(&format!("https://www.virustotal.com/gui/file/{h}")),
        Err(e) => {
            log::error("Fingerprinting a file for VirusTotal", &e);
            let t = util::wide(&format!("Block-Off couldn't read the file to fingerprint it:\n\n{e}"));
            unsafe {
                windows::Win32::UI::WindowsAndMessaging::MessageBoxW(
                    owner,
                    PCWSTR(t.as_ptr()),
                    w!("Block-Off"),
                    windows::Win32::UI::WindowsAndMessaging::MB_OK
                        | windows::Win32::UI::WindowsAndMessaging::MB_ICONWARNING,
                );
            }
        }
    }
}

pub fn open_folder(path: &str) {
    let explorer = format!(r"{}\explorer.exe", util::windows_dir());
    if let Err(e) = std::process::Command::new(explorer).raw_arg(format!("/select,\"{path}\"")).spawn() {
        log::error("Opening a file's folder", &format!("{path}\n{e}"));
    }
}

#[cfg(test)]
mod location_tests {
    use super::location;
    use crate::util;

    #[test]
    fn location_names_common_folders() {
        let win = util::windows_dir();
        assert_eq!(location(&format!(r"{win}\System32\x.exe")).1, None);
        assert!(location(&format!(r"{win}\System32\x.exe")).0.contains("Windows folder"));
        assert!(location(r"C:\Program Files\App\x.exe").0.contains("Program Files"));
        assert!(location(r"C:\Program Files\WindowsApps\A_1\x.exe").0.contains("Store"));
        assert!(location(r"\\server\share\x.exe").0.contains("network"));
        assert!(location(r"D:\Odd\x.exe").1.is_some());
    }
}
