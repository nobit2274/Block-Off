// Profiles: a file that lists what Block-Off blocks, so you can back it up and
// load it again later or on another PC. The file is JSON with a .blockoff name.
use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::System::SystemInformation::GetLocalTime;

use crate::fw::{self, RuleSpec, SpecKind};
use crate::util::{self, RegKey};

const APP: &str = "Block-Off";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub name: String,
    /// "program", "service" or "package"
    pub kind: String,
    /// Program path, service name or package SID.
    pub value: String,
    /// For Store apps: the package family name, so you can tell which app it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct File {
    app: String,
    version: u32,
    created: String,
    blocks: Vec<Entry>,
}

impl Entry {
    pub fn spec(&self) -> Option<RuleSpec> {
        RuleSpec::from_key(&format!("{}:{}", self.kind.to_lowercase(), self.value))
    }

    pub fn kind_label(&self) -> &'static str {
        match self.kind.to_lowercase().as_str() {
            "program" => "program",
            "service" => "Windows service",
            "package" => "Store app",
            _ => "unknown item",
        }
    }

    /// True when the app, service or Store app is on this PC.
    pub fn exists(&self) -> bool {
        let Some(spec) = self.spec() else { return false };
        match spec.kind {
            SpecKind::Program => util::eq_ic(&spec.value, "System") || Path::new(&spec.value).is_file(),
            SpecKind::Service => RegKey::open(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{}", spec.value)).is_some(),
            SpecKind::Package => RegKey::open(
                HKEY_CURRENT_USER,
                &format!(
                    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\{}",
                    spec.value
                ),
            )
            .is_some(),
        }
    }
}

/// What Block-Off blocks right now, one entry per item. `names` maps lower-case
/// rule keys to the names the window shows; `families` maps lower-case package
/// SIDs to package family names.
pub fn current(
    names: &HashMap<String, String>,
    families: &HashMap<String, String>,
) -> windows::core::Result<Vec<Entry>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in fw::list_managed()? {
        let lc = r.key.to_lowercase();
        if !seen.insert(lc.clone()) {
            continue;
        }
        let Some(spec) = RuleSpec::from_key(&r.key) else { continue };
        let kind = match spec.kind {
            SpecKind::Program => "program",
            SpecKind::Service => "service",
            SpecKind::Package => "package",
        };
        out.push(Entry {
            name: names.get(&lc).cloned().unwrap_or_else(|| r.display.clone()),
            kind: kind.into(),
            package_family: if spec.kind == SpecKind::Package {
                families.get(&spec.value.to_lowercase()).cloned()
            } else {
                None
            },
            value: spec.value,
        });
    }
    out.sort_by_cached_key(|e| e.name.to_lowercase());
    Ok(out)
}

pub fn save(path: &Path, blocks: &[Entry]) -> Result<(), String> {
    let t = unsafe { GetLocalTime() };
    let file = File {
        app: APP.into(),
        version: 1,
        created: format!("{:04}-{:02}-{:02} {:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute),
        blocks: blocks.to_vec(),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("Windows couldn't save {}: {e}", path.display()))
}

pub fn load(path: &Path) -> Result<Vec<Entry>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("Windows couldn't open {}: {e}", path.display()))?;
    parse(&text, &path.display().to_string())
}

/// Reads profile JSON. `shown_name` names the file in error messages.
fn parse(text: &str, shown_name: &str) -> Result<Vec<Entry>, String> {
    let file: File = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("{shown_name} isn't a Block-Off profile, or it's damaged ({e})."))?;
    if file.app != APP {
        return Err(format!("{shown_name} comes from {}, not Block-Off.", file.app));
    }
    let mut out = Vec::new();
    for e in file.blocks {
        if e.spec().is_some() {
            out.push(e);
        }
    }
    Ok(out)
}

/// Splits a profile into what's on this PC and what isn't.
pub fn split(entries: Vec<Entry>) -> (Vec<Entry>, Vec<Entry>) {
    entries.into_iter().partition(|e| e.exists())
}

/// Replaces Block-Off's current blocks with `entries`. Returns how many items it
/// blocked, and the error for each one Windows refused.
pub fn apply(entries: &[Entry]) -> Result<(usize, Vec<String>), String> {
    fw::restore_all().map_err(|e| format!("Windows Firewall refused to remove the current blocks: {}", e.message()))?;
    let mut blocked = HashSet::new();
    let mut done = 0;
    let mut errors = Vec::new();
    for e in entries {
        let Some(spec) = e.spec() else { continue };
        match fw::block(&spec, &e.name, &mut blocked) {
            Ok(()) => done += 1,
            Err(err) => errors.push(format!("{}: {}", e.name, err.message())),
        }
    }
    Ok((done, errors))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reads_a_profile() {
        let text = "\u{feff}{\"app\":\"Block-Off\",\"version\":1,\"created\":\"2026-12-06 10:00\",\"blocks\":[\
            {\"name\":\"DNS\",\"kind\":\"service\",\"value\":\"Dnscache\"},\
            {\"name\":\"Odd\",\"kind\":\"printer\",\"value\":\"HP\"},\
            {\"name\":\"Store\",\"kind\":\"Package\",\"value\":\"S-1-15-2-1\",\"package_family\":\"a_b\"}]}";
        let e = parse(text, "test.blockoff").expect("parses");
        // The unknown "printer" kind gets dropped.
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].spec().map(|s| s.key()), Some("service:Dnscache".to_string()));
        assert_eq!(e[1].kind_label(), "Store app");
        assert_eq!(e[1].package_family.as_deref(), Some("a_b"));
    }

    #[test]
    fn parse_rejects_other_files() {
        let other = r#"{"app":"Something","version":1,"created":"","blocks":[]}"#;
        assert!(parse(other, "x").unwrap_err().contains("not Block-Off"));
        assert!(parse("not json", "x").unwrap_err().contains("damaged"));
    }
}
