// The three network fixes in the Network tools menu. Each runs a Windows
// command (ipconfig or netsh) from System32 without showing a console window.
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::System::SystemInformation::GetLocalTime;

use crate::util;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    FlushDns,
    RenewIp,
    ResetFirewall,
}

/// What a tool did: Ok with a short summary, or Err with what went wrong.
pub type Outcome = Result<String, String>;

fn system32(exe: &str) -> PathBuf {
    PathBuf::from(util::windows_dir()).join("System32").join(exe)
}

/// Runs a System32 command and returns its output. Err if it fails to start or
/// exits with an error code.
fn run(exe: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(system32(exe))
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Windows couldn't start {exe}: {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        text.push('\n');
        text.push_str(&err);
    }
    let text = tidy(&text);
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!("{exe} {} ended with code {}.\n{text}", args.join(" "), out.status.code().unwrap_or(-1)))
    }
}

/// Drops blank lines and caps the length, so a message box can show it.
fn tidy(s: &str) -> String {
    let lines: Vec<&str> = s.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect();
    let mut t = lines.iter().take(25).copied().collect::<Vec<_>>().join("\n");
    if lines.len() > 25 {
        t.push_str("\n...");
    }
    t
}

pub fn flush_dns() -> Outcome {
    run("ipconfig.exe", &["/flushdns"])?;
    Ok("Windows cleared its DNS cache. Websites get looked up fresh on the next visit.".into())
}

pub fn renew_ip() -> Outcome {
    // On failure the error carries ipconfig's own words. It also complains about
    // unplugged adapters and ones with a fixed address, so you can judge.
    run("ipconfig.exe", &["/renew"])?;
    Ok("Windows asked your router for a fresh IP address, and got one.".into())
}

pub fn backups_folder() -> PathBuf {
    PathBuf::from(util::env("LOCALAPPDATA")).join("Block-Off").join("backups")
}

/// Saves the whole Windows Firewall setup (every rule from every app) to a .wfw file.
pub fn backup_firewall() -> Result<PathBuf, String> {
    let dir = backups_folder();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Block-Off couldn't make the folder {}: {e}", dir.display()))?;
    let t: SYSTEMTIME = unsafe { GetLocalTime() };
    let file = dir.join(format!(
        "firewall-{:04}-{:02}-{:02}-{:02}{:02}{:02}.wfw",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    ));
    let path = file.display().to_string();
    run("netsh.exe", &["advfirewall", "export", &path])?;
    if !file.exists() {
        return Err(format!("netsh said it saved the backup, but {path} isn't there."));
    }
    Ok(file)
}

/// Backs up the firewall, then resets it to Windows' defaults. Never resets
/// without a backup.
pub fn reset_firewall() -> Result<PathBuf, String> {
    let backup = backup_firewall()
        .map_err(|e| format!("Block-Off didn't reset the firewall, because the backup failed.\n\n{e}"))?;
    run("netsh.exe", &["advfirewall", "reset"])?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::tidy;

    #[test]
    fn tidy_drops_blank_lines_and_caps_length() {
        assert_eq!(tidy("a  \r\n\r\n   \nb\n"), "a\nb");
        let long: String = (0..30).map(|i| format!("line {i}\n")).collect();
        let t = tidy(&long);
        assert_eq!(t.lines().count(), 26);
        assert!(t.ends_with("..."));
    }
}
