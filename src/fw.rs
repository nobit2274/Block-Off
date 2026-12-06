// Talks to Windows Defender Firewall through its COM API (INetFwPolicy2).
// Every rule Block-Off creates carries the group name in GROUP and a "key="
// marker in its description. Block-Off reads, changes and removes rules that
// carry both, and no others.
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
            let Some(i) = desc.find(KEY_MARKER) else { continue };
            let name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
            let mut display = name
                .strip_prefix("Block-Off: ")
                .or_else(|| name.strip_prefix("NetSwitch: "))
                .unwrap_or(&name)
                .to_string();
            if let Some(b) = display.rfind(" [") {
                display.truncate(b);
            }
            out.push(ManagedRule { name, key: desc[i + KEY_MARKER.len()..].trim().to_string(), display });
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

/// Removes Block-Off's rules for one key. Returns how many it removed.
pub fn unblock(key: &str, blocked: Option<&mut HashSet<String>>) -> windows::core::Result<usize> {
    let lc = key.to_lowercase();
    let rules = unsafe { policy()?.Rules()? };
    let mut n = 0;
    for m in list_managed()? {
        if m.key.to_lowercase() != lc {
            continue;
        }
        unsafe { rules.Remove(&BSTR::from(m.name.as_str()))? };
        n += 1;
    }
    if let Some(b) = blocked {
        b.remove(&lc);
    }
    Ok(n)
}

/// Removes every rule Block-Off made. Leaves all other rules alone.
pub fn restore_all() -> windows::core::Result<usize> {
    let rules = unsafe { policy()?.Rules()? };
    let mut n = 0;
    for m in list_managed()? {
        unsafe { rules.Remove(&BSTR::from(m.name.as_str()))? };
        n += 1;
    }
    Ok(n)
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
