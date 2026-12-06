// Writes error details to %LocalAppData%\Block-Off\logs\Block-Off-<date>.log so you
// can see what went wrong after a crash. Block-Off writes here only when something
// fails, and deletes log files older than 30 days.
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::System::SystemInformation::GetLocalTime;

use crate::util::{self, RegKey};

struct State {
    header_written: bool,
    cleaned: bool,
    once: HashSet<String>,
}

static STATE: LazyLock<Mutex<State>> =
    LazyLock::new(|| Mutex::new(State { header_written: false, cleaned: false, once: HashSet::new() }));

pub fn folder() -> PathBuf {
    let mut p = PathBuf::from(util::env("LOCALAPPDATA"));
    p.push("Block-Off");
    p.push("logs");
    p
}

fn now() -> SYSTEMTIME {
    unsafe { GetLocalTime() }
}

pub fn current_file() -> PathBuf {
    let t = now();
    folder().join(format!("Block-Off-{:04}-{:02}-{:02}.log", t.wYear, t.wMonth, t.wDay))
}

/// Records an error with its details. Returns the log file path, or None if the
/// file couldn't be written. Never panics.
pub fn error(context: &str, details: &str) -> Option<PathBuf> {
    write("ERROR", context, details)
}

/// Like `error`, but writes each context and message once per run, so a failure
/// that repeats each second doesn't fill the log.
pub fn error_once(context: &str, details: &str) {
    let key = format!("{context}|{details}");
    {
        let mut st = match STATE.lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        if !st.once.insert(key) {
            return;
        }
    }
    write("ERROR", &format!("{context} (Block-Off logs this error once per run)"), details);
}

fn write(level: &str, context: &str, details: &str) -> Option<PathBuf> {
    let mut st = match STATE.lock() {
        Ok(s) => s,
        Err(p) => p.into_inner(),
    };
    let dir = folder();
    fs::create_dir_all(&dir).ok()?;
    if !st.cleaned {
        st.cleaned = true;
        delete_old_logs();
    }
    let t = now();
    let mut text = String::new();
    if !st.header_written {
        st.header_written = true;
        text.push_str(&format!(
            "\r\n===== Block-Off session {:04}-{:02}-{:02} {:02}:{:02}:{:02} =====\r\n{}\r\n",
            t.wYear,
            t.wMonth,
            t.wDay,
            t.wHour,
            t.wMinute,
            t.wSecond,
            environment()
        ));
    }
    text.push_str(&format!(
        "[{:02}:{:02}:{:02}.{:03}] {} {}\r\n",
        t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, level, context
    ));
    if !details.is_empty() {
        text.push_str(&details.replace("\r\n", "\n").replace('\n', "\r\n"));
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
    let path = current_file();
    let mut f = OpenOptions::new().create(true).append(true).open(&path).ok()?;
    f.write_all(text.as_bytes()).ok()?;
    Some(path)
}

fn delete_old_logs() {
    let Ok(entries) = fs::read_dir(folder()) else { return };
    let cutoff = SystemTime::now() - Duration::from_secs(30 * 24 * 3600);
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("Block-Off-") || !name.ends_with(".log") {
            continue;
        }
        if let Ok(m) = e.metadata().and_then(|m| m.modified())
            && m < cutoff
        {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// One line per fact that helps when you troubleshoot.
fn environment() -> String {
    let mut s = String::new();
    if let Some(k) = RegKey::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
        let mut product = k.string("ProductName").unwrap_or_else(|| "Windows".into());
        let build = k.string("CurrentBuild").unwrap_or_default();
        // Windows 11 still says "Windows 10" in ProductName. The build number tells them apart.
        if build.parse::<u32>().map(|b| b >= 22000).unwrap_or(false) {
            product = product.replace("Windows 10", "Windows 11");
        }
        s.push_str(&format!(
            "Windows: {} {}, build {}.{}\r\n",
            product,
            k.string("DisplayVersion").unwrap_or_default(),
            build,
            k.dword("UBR").unwrap_or(0)
        ));
    }
    s.push_str(&format!("Block-Off version: {} (Rust)\r\n", env!("CARGO_PKG_VERSION")));
    s.push_str(&format!("64-bit: {}\r\n", cfg!(target_pointer_width = "64")));
    s.push_str(&format!("Administrator: {}\r\n", util::is_admin()));
    s.push_str(&format!("Program: {}", std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default()));
    s
}

/// Logs every panic with its location and a backtrace before Rust handles it.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic".to_string()
        };
        let place = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
        let bt = std::backtrace::Backtrace::force_capture();
        error(
            &format!("Crash: unexpected error in thread '{thread}'"),
            &format!("{msg}\nat {place}\n\nBacktrace:\n{bt}"),
        );
    }));
}

pub fn open_folder() {
    let dir = folder();
    let _ = fs::create_dir_all(&dir);
    if let Err(e) = std::process::Command::new("explorer.exe").arg(&dir).spawn() {
        error("Opening the log folder", &e.to_string());
    }
}
