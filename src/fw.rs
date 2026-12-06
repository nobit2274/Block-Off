// Talks to Windows Defender Firewall through its COM API (INetFwPolicy2).
// Every rule Block-Off creates carries the group name in GROUP, and its
// description starts with DESC_PREFIX followed by a "key=" marker. Block-Off
// reads, changes and removes rules that match all of that, and no others.
use std::collections::HashSet;

use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, NET_FW_ACTION_BLOCK, NET_FW_PROFILE_TYPE2, NET_FW_RULE_DIR_OUT,
    NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::core::{BSTR, IUnknown, Interface, VARIANT};

use crate::util;

pub const GROUP: &str = "Block-Off";
/// The group name from before the rename. Block-Off still lists and removes these rules.
const OLD_GROUP: &str = "NetSwitch";
const KEY_MARKER: &str = "key=";
const DESC_PREFIX: &str = "Block-Off made this rule. Use Block-Off to remove it. ";
/// The description text rules got before the rename.
const OLD_DESC_PREFIX: &str = "NetSwitch made this rule. Use NetSwitch to remove it. ";

/// The key of a rule Block-Off (or NetSwitch) made, or None for any other rule.
/// The group alone doesn't prove it: another program could use the same group
/// name. So the description must also start with Block-Off's own words.
pub fn managed_key<'a>(group: &str, desc: &'a str) -> Option<&'a str> {
    if group != GROUP && group != OLD_GROUP {
        return None;
    }
    let rest = desc.strip_prefix(DESC_PREFIX).or_else(|| desc.strip_prefix(OLD_DESC_PREFIX))?;
    let key = rest.strip_prefix(KEY_MARKER)?.trim();
    RuleSpec::from_key(key).map(|_| key)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpecKind {
    Program,
    Service,
    Package,
}

/// One firewall rule target: a program path, a service name or a package SID.
#[derive(Clone, Debug)]
pub struct RuleSpec {
    pub kind: SpecKind,
    pub value: String,
}

impl RuleSpec {
    pub fn new(kind: SpecKind, value: &str) -> RuleSpec {
        let value = if kind == SpecKind::Program { normalize_path(value) } else { value.to_string() };
        RuleSpec { kind, value }
    }

    pub fn key(&self) -> String {
        let k = match self.kind {
            SpecKind::Program => "program",
            SpecKind::Service => "service",
            SpecKind::Package => "package",
        };
        format!("{}:{}", k, self.value)
    }

    /// Lower-case key for set lookups. Windows compares paths, service names
    /// and SIDs without regard to case.
    pub fn key_lc(&self) -> String {
        self.key().to_lowercase()
    }

    pub fn from_key(key: &str) -> Option<RuleSpec> {
        let (kind, value) = key.split_once(':')?;
        let kind = match kind {
            "program" => SpecKind::Program,
            "service" => SpecKind::Service,
            "package" => SpecKind::Package,
            _ => return None,
        };
        Some(RuleSpec::new(kind, value))
    }

    pub fn short(&self) -> String {
        match self.kind {
            SpecKind::Program => util::file_name(&self.value).to_string(),
            SpecKind::Service => self.value.clone(),
            SpecKind::Package => "Store package".into(),
        }
    }

    pub fn describe(&self) -> String {
        match self.kind {
            SpecKind::Program => format!("Program: {}", self.value),
            SpecKind::Service => format!("Service: {}", self.value),
            SpecKind::Package => format!("Store app package: {}", self.value),
        }
    }
}

pub fn normalize_path(path: &str) -> String {
    if util::eq_ic(path, "System") {
        return "System".into();
    }
    let p = util::expand_env(path.trim().trim_matches('"'));
    match std::path::absolute(&p) {
        Ok(a) => a.display().to_string(),
        Err(_) => p,
    }
}

#[derive(Clone, Debug)]
pub struct ManagedRule {
    pub name: String,
    pub key: String,
    pub display: String,
}

fn policy() -> windows::core::Result<INetFwPolicy2> {
    unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
}

/// All rules Block-Off created, found by group name and key marker.
pub fn list_managed() -> windows::core::Result<Vec<ManagedRule>> {
    let mut out = Vec::new();
    unsafe {
        let rules = policy()?.Rules()?;
        let en: IEnumVARIANT = rules._NewEnum()?.cast()?;
        loop {
            let mut v: [VARIANT; 1] = [VARIANT::default()];
            let mut fetched = 0u32;
            let hr = en.Next(&mut v, &mut fetched);
            if hr.is_err() || fetched == 0 {
                break;
            }
            let Some(unk) = object_in(&v[0]) else { continue };
            let Ok(rule) = unk.cast::<INetFwRule>() else { continue };
            let group = rule.Grouping().map(|b| b.to_string()).unwrap_or_default();
            if group != GROUP && group != OLD_GROUP {
                continue;
            }
            let desc = rule.Description().map(|b| b.to_string()).unwrap_or_default();
            let Some(key) = managed_key(&group, &desc) else { continue };
            let key = key.to_string();
            let name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
            let mut display = name
                .strip_prefix("Block-Off: ")
                .or_else(|| name.strip_prefix("NetSwitch: "))
                .unwrap_or(&name)
                .to_string();
            if let Some(b) = display.rfind(" [") {
                display.truncate(b);
            }
            out.push(ManagedRule { name, key, display });
        }
    }
    Ok(out)
}

/// The COM object inside a VARIANT. The firewall hands out rules as VT_DISPATCH,
/// which windows 0.58's IUnknown::try_from rejects, so read the union directly:
/// on x64 the type tag sits at offset 0 and the pointer at offset 8.
fn object_in(v: &VARIANT) -> Option<IUnknown> {
    const VT_DISPATCH: u16 = 9;
    const VT_UNKNOWN: u16 = 13;
    unsafe {
        let base = v as *const VARIANT as *const u8;
        let vt = *(base as *const u16);
        if vt != VT_DISPATCH && vt != VT_UNKNOWN {
            return None;
        }
        let ptr = *(base.add(8) as *const *mut std::ffi::c_void);
        IUnknown::from_raw_borrowed(&ptr).cloned()
    }
}

pub fn blocked_keys() -> windows::core::Result<HashSet<String>> {
    Ok(list_managed()?.into_iter().map(|m| m.key.to_lowercase()).collect())
}

fn random_tag() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mixed = (n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (std::process::id() as u64).rotate_left(17);
    format!("{:08x}", (mixed >> 16) as u32)
}

/// Adds one outbound block rule for the spec, unless one already exists.
pub fn block(spec: &RuleSpec, display: &str, blocked: &mut HashSet<String>) -> windows::core::Result<()> {
    if blocked.contains(&spec.key_lc()) {
        return Ok(());
    }
    let mut display: String = display.chars().take(120).collect();
    if display.is_empty() {
        display = spec.value.clone();
    }
    unsafe {
        let rule: INetFwRule3 = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
        rule.SetName(&BSTR::from(format!("Block-Off: {} [{}]", display, random_tag())))?;
        rule.SetDescription(&BSTR::from(format!("{}{}{}", DESC_PREFIX, KEY_MARKER, spec.key())))?;
        rule.SetGrouping(&BSTR::from(GROUP))?;
        rule.SetDirection(NET_FW_RULE_DIR_OUT)?;
        rule.SetProtocol(256)?; // any protocol
        rule.SetProfiles(0x7FFF_FFFF)?; // all network profiles
        rule.SetInterfaceTypes(&BSTR::from("All"))?;
        match spec.kind {
            SpecKind::Program => rule.SetApplicationName(&BSTR::from(spec.value.as_str()))?,
            SpecKind::Service => rule.SetServiceName(&BSTR::from(spec.value.as_str()))?,
            SpecKind::Package => rule.SetLocalAppPackageId(&BSTR::from(spec.value.as_str()))?,
        }
        rule.SetAction(NET_FW_ACTION_BLOCK)?;
        rule.SetEnabled(VARIANT_TRUE)?;
        let base: INetFwRule = rule.cast()?;
        policy()?.Rules()?.Add(&base)?;
    }
    blocked.insert(spec.key_lc());
    Ok(())
}

/// Removes the given rules one by one. A failed removal doesn't stop the rest.
/// Returns how many it removed, or an error that says how many it removed and
/// which ones Windows refused.
fn remove_rules(rules: &[ManagedRule]) -> windows::core::Result<usize> {
    let fw_rules = unsafe { policy()?.Rules()? };
    let mut removed = 0;
    let mut failed: Vec<(String, windows::core::Error)> = Vec::new();
    for m in rules {
        match unsafe { fw_rules.Remove(&BSTR::from(m.name.as_str())) } {
            Ok(()) => removed += 1,
            Err(e) => failed.push((m.display.clone(), e)),
        }
    }
    match failed.first() {
        None => Ok(removed),
        Some((_, first)) => {
            let names: Vec<&str> = failed.iter().map(|(d, _)| d.as_str()).collect();
            Err(windows::core::Error::new(
                first.code(),
                format!(
                    "Block-Off removed {removed} rule(s), but Windows refused to remove {}: {}. First error: {}",
                    failed.len(),
                    names.join(", "),
                    first.message()
                ),
            ))
        }
    }
}

/// Removes Block-Off's rules for one key. Returns how many it removed.
pub fn unblock(key: &str, blocked: Option<&mut HashSet<String>>) -> windows::core::Result<usize> {
    let lc = key.to_lowercase();
    let mine: Vec<ManagedRule> = list_managed()?.into_iter().filter(|m| m.key.to_lowercase() == lc).collect();
    let n = remove_rules(&mine)?;
    if let Some(b) = blocked {
        b.remove(&lc);
    }
    Ok(n)
}

/// Removes every rule Block-Off made. Leaves all other rules alone.
pub fn restore_all() -> windows::core::Result<usize> {
    remove_rules(&list_managed()?)
}

/// None when the firewall is on for every active network profile, or a sentence
/// saying which profile has it off.
pub fn firewall_problem() -> Option<String> {
    let result: windows::core::Result<Option<String>> = (|| unsafe {
        let p = policy()?;
        let types = p.CurrentProfileTypes()?;
        let mut off = Vec::new();
        for (bit, name) in [(1, "domain"), (2, "private"), (4, "public")] {
            if types & bit == 0 {
                continue;
            }
            if p.get_FirewallEnabled(NET_FW_PROFILE_TYPE2(bit))? == VARIANT_FALSE {
                off.push(name);
            }
        }
        if off.is_empty() {
            Ok(None)
        } else {
            Ok(Some(format!(
                "Windows Defender Firewall is off for your {} network, so your blocks do nothing. \
                 Turn it on in Windows Security > Firewall & network protection.",
                off.join(" and ")
            )))
        }
    })();
    match result {
        Ok(v) => v,
        Err(e) => Some(format!("Block-Off can't read your firewall settings: {}", e.message())),
    }
}

// ---------------- self-test (needs administrator rights) ----------------

/// Firewall rules the self-test made. Dropping this deletes them, even when the
/// test returns early with an error or panics.
struct TestRules {
    names: Vec<String>,
}

impl Drop for TestRules {
    fn drop(&mut self) {
        let Ok(rules) = (unsafe { policy().and_then(|p| p.Rules()) }) else { return };
        for n in &self.names {
            let _ = unsafe { rules.Remove(&BSTR::from(n.as_str())) };
        }
    }
}

/// Adds a switched-off rule that looks a bit like Block-Off's. Being off, it
/// never blocks anything, even if cleanup fails.
fn add_decoy(name: &str, group: &str, desc: &str, path: &str) -> windows::core::Result<()> {
    unsafe {
        let rule: INetFwRule3 = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
        rule.SetName(&BSTR::from(name))?;
        rule.SetDescription(&BSTR::from(desc))?;
        rule.SetGrouping(&BSTR::from(group))?;
        rule.SetDirection(NET_FW_RULE_DIR_OUT)?;
        rule.SetApplicationName(&BSTR::from(path))?;
        rule.SetAction(NET_FW_ACTION_BLOCK)?;
        rule.SetEnabled(VARIANT_FALSE)?;
        let base: INetFwRule = rule.cast()?;
        policy()?.Rules()?.Add(&base)
    }
}

fn rule_exists(name: &str) -> bool {
    unsafe { policy().and_then(|p| p.Rules()).and_then(|r| r.Item(&BSTR::from(name))).is_ok() }
}

/// Checks on the real firewall that Block-Off reads and removes only its own
/// rules. It adds decoy rules that share a group name or a key with Block-Off's,
/// blocks and unblocks a test program, and checks the decoys survive. It never
/// touches your own blocks. Returns one line per check, and true if all passed.
pub fn selftest_isolation() -> windows::core::Result<(bool, Vec<String>)> {
    const PATH: &str = r"C:\Block-Off self-test\does-not-exist.exe";
    let spec = RuleSpec::new(SpecKind::Program, PATH);
    let key = spec.key();
    let key_lc = spec.key_lc();
    let tag = random_tag();
    let decoys = [
        (
            format!("Block-Off self-test decoy: another tool in the NetSwitch group [{tag}]"),
            OLD_GROUP.to_string(),
            format!("Made by another tool. {KEY_MARKER}{key}"),
        ),
        (
            format!("Block-Off self-test decoy: our group, not our words [{tag}]"),
            GROUP.to_string(),
            format!("{KEY_MARKER}{key}"),
        ),
        (
            format!("Block-Off self-test decoy: our words, another group [{tag}]"),
            "Block-Off self-test".to_string(),
            format!("{DESC_PREFIX}{KEY_MARKER}{key}"),
        ),
    ];
    let mut results: Vec<(bool, String)> = Vec::new();
    let ours = |rules: &[ManagedRule]| rules.iter().filter(|m| m.key.to_lowercase() == key_lc).count();

    if ours(&list_managed()?) != 0 {
        results
            .push((false, "a test rule from an earlier run is still there; remove it with Restore all first".into()));
        return Ok(finish(results));
    }

    let mut guard = TestRules { names: Vec::new() };
    for (name, group, desc) in &decoys {
        // Record the name first, so the guard cleans up even if Add half-fails.
        guard.names.push(name.clone());
        add_decoy(name, group, desc, &spec.value)?;
    }
    results.push((decoys.iter().all(|d| rule_exists(&d.0)), "Windows took all 3 decoy rules".into()));
    results.push((ours(&list_managed()?) == 0, "Block-Off doesn't list any decoy as its own".into()));

    block(&spec, "self-test", &mut HashSet::new())?;
    let managed = list_managed()?;
    guard.names.extend(managed.iter().filter(|m| m.key.to_lowercase() == key_lc).map(|m| m.name.clone()));
    results.push((ours(&managed) == 1, "Block-Off lists exactly 1 rule after blocking the test program".into()));

    let removed = unblock(&key, None)?;
    results.push((removed == 1, format!("unblock removed exactly 1 rule (it removed {removed})")));
    results.push((ours(&list_managed()?) == 0, "the test program's Block-Off rule is gone".into()));
    results.push((decoys.iter().all(|d| rule_exists(&d.0)), "all 3 decoys survived the unblock".into()));

    drop(guard);
    results.push((decoys.iter().all(|d| !rule_exists(&d.0)), "cleanup deleted the decoys".into()));
    Ok(finish(results))
}

fn finish(results: Vec<(bool, String)>) -> (bool, Vec<String>) {
    let all = results.iter().all(|r| r.0);
    (all, results.into_iter().map(|(ok, what)| format!("{} {what}", if ok { "PASS" } else { "FAIL" })).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(key: &str) -> String {
        format!("{DESC_PREFIX}{KEY_MARKER}{key}")
    }

    #[test]
    fn managed_key_accepts_block_off_rules() {
        assert_eq!(managed_key(GROUP, &desc("service:Dnscache")), Some("service:Dnscache"));
        assert_eq!(managed_key(GROUP, &desc("program:System")), Some("program:System"));
    }

    #[test]
    fn managed_key_accepts_old_netswitch_rules() {
        let old = format!("{OLD_DESC_PREFIX}{KEY_MARKER}service:BITS");
        assert_eq!(managed_key(OLD_GROUP, &old), Some("service:BITS"));
    }

    #[test]
    fn managed_key_rejects_other_groups() {
        assert_eq!(managed_key("Core Networking", &desc("service:Dnscache")), None);
        assert_eq!(managed_key("", &desc("service:Dnscache")), None);
    }

    #[test]
    fn managed_key_rejects_foreign_rules_in_our_groups() {
        // Another program using the "NetSwitch" group with key= in its own text.
        assert_eq!(managed_key(OLD_GROUP, "Made by another tool. key=service:Dnscache"), None);
        assert_eq!(managed_key(GROUP, "key=service:Dnscache"), None);
        // The right opening words, but no key, or a key Block-Off never writes.
        assert_eq!(managed_key(GROUP, DESC_PREFIX), None);
        assert_eq!(managed_key(GROUP, &desc("")), None);
        assert_eq!(managed_key(GROUP, &desc("printer:HP")), None);
    }

    #[test]
    fn key_round_trip() {
        for spec in [
            RuleSpec::new(SpecKind::Service, "Dnscache"),
            RuleSpec::new(SpecKind::Package, "S-1-15-2-1"),
            RuleSpec::new(SpecKind::Program, "System"),
        ] {
            let back = RuleSpec::from_key(&spec.key()).expect("parses");
            assert_eq!(back.kind, spec.kind);
            assert_eq!(back.value, spec.value);
        }
        let p = RuleSpec::new(SpecKind::Program, r"C:\Apps\x.exe");
        assert_eq!(p.key(), r"program:C:\Apps\x.exe");
        assert_eq!(RuleSpec::from_key(&p.key()).map(|s| s.value), Some(r"C:\Apps\x.exe".to_string()));
        assert!(RuleSpec::from_key("nonsense").is_none());
        assert!(RuleSpec::from_key("printer:x").is_none());
    }

    #[test]
    fn normalize_path_cleans_input() {
        assert_eq!(normalize_path("system"), "System");
        assert_eq!(normalize_path(r#"  "C:\Apps\x.exe"  "#), r"C:\Apps\x.exe");
    }
}
