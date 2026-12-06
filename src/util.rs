// Small helpers: UTF-16 strings, paths, registry, process info.
use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::Win32::System::Registry::{
    HKEY, KEY_READ, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::Shell::IsUserAnAdmin;
use windows::core::{PCWSTR, PWSTR};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

pub unsafe fn from_pwstr(p: PWSTR) -> String {
    if p.is_null() { String::new() } else { unsafe { p.to_string().unwrap_or_default() } }
}

pub fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

pub fn windows_dir() -> String {
    let w = env("SystemRoot");
    if w.is_empty() { r"C:\Windows".to_string() } else { w }
}

/// Replaces %VAR% with the value of that environment variable.
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn eq_ic(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

pub fn contains_ic(hay: &str, needle_lower: &str) -> bool {
    hay.to_lowercase().contains(needle_lower)
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

/// Full .exe path of a running process, "System" for the kernel, or None.
pub fn process_path(pid: u32) -> Option<String> {
    if pid == 4 {
        return Some("System".to_string());
    }
    if pid == 0 {
        return None;
    }
    unsafe {
        if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            let mut buf = vec![0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut size).is_ok();
            let _ = CloseHandle(h);
            if ok {
                return Some(String::from_utf16_lossy(&buf[..size as usize]));
            }
        }
    }
    // Windows won't open protected processes, even for an administrator. It still
    // tells anyone the file path through NtQuerySystemInformation.
    image_path_by_pid(pid)
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ProcessIdInformation {
    process_id: usize,
    image_name: UnicodeString,
}

/// File path of any process from its ID, via SystemProcessIdInformation (88).
fn image_path_by_pid(pid: u32) -> Option<String> {
    use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
    let mut buf = vec![0u16; 2048];
    let mut info = ProcessIdInformation {
        process_id: pid as usize,
        image_name: UnicodeString { length: 0, maximum_length: (buf.len() * 2) as u16 - 2, buffer: buf.as_mut_ptr() },
    };
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_INFORMATION_CLASS(88),
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessIdInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status.is_err() || info.image_name.length == 0 {
        return None;
    }
    let nt = String::from_utf16_lossy(&buf[..info.image_name.length as usize / 2]);
    Some(dos_path(&nt))
}

/// Turns "\Device\HarddiskVolume3\Windows\x.exe" into "C:\Windows\x.exe".
fn dos_path(nt: &str) -> String {
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let mut target = vec![0u16; 512];
        let n = unsafe { QueryDosDeviceW(PCWSTR(wide(&drive).as_ptr()), Some(&mut target)) };
        if n == 0 {
            continue;
        }
        let device = from_wide(&target);
        if let Some(rest) = strip_device(nt, &device) {
            return format!("{drive}{rest}");
        }
    }
    nt.to_string()
}

/// The rest of `nt` after the device name, starting with '\', or None if `nt`
/// isn't on that device. Uses `get` so a non-ASCII path can't make it panic.
fn strip_device<'a>(nt: &'a str, device: &str) -> Option<&'a str> {
    if device.is_empty() {
        return None;
    }
    let head = nt.get(..device.len())?;
    let rest = nt.get(device.len()..)?;
    (head.eq_ignore_ascii_case(device) && rest.starts_with('\\')).then_some(rest)
}

/// The .exe file name of a running process, from the process list. Works for
/// every process, even ones whose full path Windows hides.
pub fn process_exe_name(pid: u32) -> Option<String> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut found = None;
        if Process32FirstW(snap, &mut e).is_ok() {
            loop {
                if e.th32ProcessID == pid {
                    found = Some(from_wide(&e.szExeFile));
                    break;
                }
                if Process32NextW(snap, &mut e).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

pub fn version_field(path: &str, field: &str) -> Option<String> {
    version_string(path, field).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// "Description (file.exe)" from the file's version info, or the file name.
pub fn friendly_exe_name(path: &str) -> String {
    let file = file_name(path).to_string();
    let desc = version_string(path, "FileDescription")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| version_string(path, "ProductName").filter(|s| !s.trim().is_empty()));
    match desc {
        Some(d) if !eq_ic(d.trim(), &file) => format!("{} ({})", d.trim(), file),
        _ => file,
    }
}

fn version_string(path: &str, field: &str) -> Option<String> {
    unsafe {
        let wpath = wide(path);
        let size = GetFileVersionInfoSizeW(PCWSTR(wpath.as_ptr()), None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(PCWSTR(wpath.as_ptr()), 0, size, data.as_mut_ptr() as *mut c_void).ok()?;

        // Find the first language/code page pair, then read the field for it.
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let mut len: u32 = 0;
        let tq = wide(r"\VarFileInfo\Translation");
        let mut lang = String::from("040904b0");
        if VerQueryValueW(data.as_ptr() as *const c_void, PCWSTR(tq.as_ptr()), &mut ptr, &mut len).as_bool() && len >= 4
        {
            let pair = std::slice::from_raw_parts(ptr as *const u16, 2);
            lang = format!("{:04x}{:04x}", pair[0], pair[1]);
        }
        for l in [lang.as_str(), "040904b0", "040904e4"] {
            let q = wide(&format!(r"\StringFileInfo\{}\{}", l, field));
            if VerQueryValueW(data.as_ptr() as *const c_void, PCWSTR(q.as_ptr()), &mut ptr, &mut len).as_bool()
                && len > 0
            {
                let s = std::slice::from_raw_parts(ptr as *const u16, len as usize);
                return Some(from_wide(s));
            }
        }
        None
    }
}

// ---------------- registry ----------------

pub struct RegKey(pub HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

impl RegKey {
    pub fn open(root: HKEY, path: &str) -> Option<RegKey> {
        let w = wide(path);
        let mut h = HKEY::default();
        let r = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), 0, KEY_READ, &mut h) };
        if r == ERROR_SUCCESS { Some(RegKey(h)) } else { None }
    }

    pub fn subkey(&self, path: &str) -> Option<RegKey> {
        RegKey::open(self.0, path)
    }

    pub fn subkey_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut buf = vec![0u16; 512];
            let mut len = buf.len() as u32;
            let r =
                unsafe { RegEnumKeyExW(self.0, i, PWSTR(buf.as_mut_ptr()), &mut len, None, PWSTR::null(), None, None) };
            if r != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            i += 1;
        }
        out
    }

    fn raw(&self, name: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
        let w = wide(name);
        let mut ty = REG_VALUE_TYPE::default();
        let mut size = 0u32;
        unsafe {
            if RegQueryValueExW(self.0, PCWSTR(w.as_ptr()), None, Some(&mut ty), None, Some(&mut size)) != ERROR_SUCCESS
            {
                return None;
            }
            let mut data = vec![0u8; size as usize + 2];
            if RegQueryValueExW(
                self.0,
                PCWSTR(w.as_ptr()),
                None,
                Some(&mut ty),
                Some(data.as_mut_ptr()),
                Some(&mut size),
            ) != ERROR_SUCCESS
            {
                return None;
            }
            data.truncate(size as usize);
            Some((ty, data))
        }
    }

    pub fn string(&self, name: &str) -> Option<String> {
        let (_, data) = self.raw(name)?;
        let u: Vec<u16> = data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(from_wide(&u))
    }

    pub fn dword(&self, name: &str) -> Option<u32> {
        let (_, data) = self.raw(name)?;
        if data.len() >= 4 { Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]])) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_round_trip() {
        let w = wide("Block-Off ü");
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(from_wide(&w), "Block-Off ü");
        assert_eq!(from_wide(&[0x41, 0x42]), "AB");
    }

    #[test]
    fn expand_env_replaces_known_names() {
        let root = windows_dir();
        assert_eq!(expand_env(r"%SystemRoot%\System32"), format!(r"{root}\System32"));
        assert_eq!(expand_env("%NoSuchVariable_BlockOff%"), "%NoSuchVariable_BlockOff%");
        assert_eq!(expand_env("100% sure"), "100% sure");
        assert_eq!(expand_env("plain"), "plain");
    }

    #[test]
    fn file_name_and_case() {
        assert_eq!(file_name(r"C:\Apps\x.exe"), "x.exe");
        assert_eq!(file_name("C:/Apps/y.exe"), "y.exe");
        assert_eq!(file_name("z.exe"), "z.exe");
        assert!(eq_ic("SvcHost.EXE", "svchost.exe"));
        assert!(!eq_ic("a.exe", "b.exe"));
        assert!(contains_ic("Microsoft Edge", "edge"));
    }

    #[test]
    fn strip_device_matches_whole_device_names() {
        let dev = r"\Device\HarddiskVolume3";
        assert_eq!(strip_device(r"\Device\HarddiskVolume3\Windows\x.exe", dev), Some(r"\Windows\x.exe"));
        assert_eq!(strip_device(r"\device\harddiskvolume3\x.exe", dev), Some(r"\x.exe"));
        // Volume 30 isn't volume 3.
        assert_eq!(strip_device(r"\Device\HarddiskVolume30\x.exe", dev), None);
        assert_eq!(strip_device(r"\Device\HarddiskVolume3", dev), None);
        assert_eq!(strip_device(r"\x.exe", ""), None);
        // The device name ends inside "ü" here. This used to panic.
        assert_eq!(strip_device(r"\Device\Mup\srv\üüüü\x.exe", dev), None);
    }
}
