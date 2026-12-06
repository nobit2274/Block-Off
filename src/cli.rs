// Command-line mode, used for scripted tests:
//   Block-Off.exe --cli --log <file> scan
//   Block-Off.exe --cli --log <file> list
//   Block-Off.exe --cli --log <file> block   program|service|package <value>
//   Block-Off.exe --cli --log <file> unblock program|service|package <value>
//   Block-Off.exe --cli --log <file> restore-all
//   Block-Off.exe --cli --log <file> selftest-fw   (checks Block-Off only touches its own rules)
//   Block-Off.exe --cli --log <file> live <seconds>
//   Block-Off.exe --cli --log <file> export|import <profile.blockoff>
//   Block-Off.exe --cli --log <file> flushdns
//   Block-Off.exe --cli --log <file> fw-backup
//   Block-Off.exe --cli --log <file> whatis program <file> | whatis service <name>
//   Block-Off.exe --cli --log <file> search-web "<words>"
//   Block-Off.exe --cli --log <file> crash-test
use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use crate::catalog;
use crate::fw::{self, RuleSpec, SpecKind};
use crate::live::{LiveMonitor, LiveRow};
use crate::{log, nettools, profile, util};

pub fn run(args: &[String]) -> i32 {
    let mut log_path: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--log" && i + 1 < args.len() {
            log_path = Some(args[i + 1].clone());
            i += 2;
            continue;
        }
        rest.push(args[i].clone());
        i += 1;
    }
    let mut out = String::new();
    let code = match exec(&rest, &mut out, log_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "ERROR: {e}");
            let where_ = log::error(&format!("Command line: {}", rest.join(" ")), &e);
            let _ = writeln!(out, "logged to: {}", where_.map(|p| p.display().to_string()).unwrap_or_default());
            2
        }
    };
    emit(log_path.as_deref(), &out);
    code
}

fn emit(log_path: Option<&str>, text: &str) {
    match log_path {
        Some(p) => {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
                let _ = f.write_all(text.as_bytes());
            }
        }
        None => print!("{text}"),
    }
}

fn spec(a: &[String]) -> Result<RuleSpec, String> {
    if a.len() < 3 {
        return Err("Need a kind and a value.".into());
    }
    let kind = match a[1].to_lowercase().as_str() {
        "program" => SpecKind::Program,
        "service" => SpecKind::Service,
        "package" => SpecKind::Package,
        k => return Err(format!("Unknown kind {k}")),
    };
    Ok(RuleSpec::new(kind, &a[2]))
}

fn exec(a: &[String], out: &mut String, log_path: Option<&str>) -> Result<i32, String> {
    let Some(cmd) = a.first() else {
        out.push_str("No command.\n");
        return Ok(1);
    };
    let _ = writeln!(out, "admin={}", util::is_admin());
    let e = |e: windows::core::Error| format!("{} ({:?})", e.message(), e.code());
    match cmd.as_str() {
        "scan" => {
            let mut win = Vec::new();
            let apps = catalog::load_apps(&mut win);
            let pk = catalog::load_packages();
            let store = catalog::store_app_items(&pk);
            let mut installed = HashSet::new();
            let svcs = catalog::load_services(&mut installed);
            let feats = catalog::load_features(&installed, &pk);
            let _ = writeln!(
                out,
                "apps={} windowsPrograms={} storeApps={} services={} features={}",
                apps.len(),
                win.len(),
                store.len(),
                svcs.len(),
                feats.len()
            );
            for i in apps.iter().take(8) {
                let _ = writeln!(out, "  app: {} | {} | {}", i.name, i.detail, i.note);
            }
            for i in store.iter().take(8) {
                let _ = writeln!(out, "  store: {} | {}", i.name, i.detail);
            }
            for i in &feats {
                let _ = writeln!(
                    out,
                    "  feature: {} | {}{}",
                    i.name,
                    i.note,
                    if i.warning.is_some() { " | WARN" } else { "" }
                );
            }
            let _ =
                writeln!(out, "  critical services listed: {}", svcs.iter().filter(|s| s.warning.is_some()).count());
            let _ = writeln!(out, "firewallProblem={}", fw::firewall_problem().unwrap_or_else(|| "none".into()));
            let _ = writeln!(out, "managedRules={}", fw::list_managed().map_err(e)?.len());
            Ok(0)
        }
        "list" => {
            for m in fw::list_managed().map_err(e)? {
                let _ = writeln!(out, "rule: {} | {}", m.name, m.key);
            }
            Ok(0)
        }
        "block" => {
            let s = spec(a)?;
            let mut blocked = fw::blocked_keys().map_err(e)?;
            fw::block(&s, &format!("CLI {}", s.value), &mut blocked).map_err(e)?;
            let _ = writeln!(out, "blocked {}", s.key());
            Ok(0)
        }
        "unblock" => {
            let s = spec(a)?;
            let n = fw::unblock(&s.key(), None).map_err(e)?;
            let _ = writeln!(out, "removed {} rule(s) for {}", n, s.key());
            Ok(0)
        }
        "selftest-fw" => {
            if !util::is_admin() {
                return Err("selftest-fw changes firewall rules, so it needs administrator rights.".into());
            }
            let (all, lines) = fw::selftest_isolation().map_err(e)?;
            for l in lines {
                let _ = writeln!(out, "{l}");
            }
            let _ = writeln!(out, "{}", if all { "firewall self-test passed" } else { "firewall self-test FAILED" });
            Ok(if all { 0 } else { 3 })
        }
        "restore-all" => {
            let _ = writeln!(out, "removed {} rule(s)", fw::restore_all().map_err(e)?);
            Ok(0)
        }
        "live" => {
            let secs: u64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
            let last: Arc<Mutex<Option<Vec<LiveRow>>>> = Arc::new(Mutex::new(None));
            let l2 = last.clone();
            let mut mon = LiveMonitor::start(Box::new(move |snap| {
                *l2.lock().unwrap() = Some(snap);
            }));
            let _ = writeln!(
                out,
                "trafficOn={} trafficError={}",
                mon.traffic_on.load(std::sync::atomic::Ordering::SeqCst),
                mon.traffic_error.clone().unwrap_or_else(|| "none".into())
            );
            std::thread::sleep(std::time::Duration::from_secs(secs));
            mon.stop();
            let Some(mut rows) = last.lock().unwrap().take() else {
                out.push_str("no samples\n");
                return Ok(1);
            };
            let _ = writeln!(out, "rows={}", rows.len());
            rows.sort_by_key(|r| std::cmp::Reverse(r.total_down + r.total_up));
            for r in rows.iter().take(15) {
                let _ = writeln!(
                    out,
                    "  {} | down={} up={} conns={} | {} | {}{}",
                    r.name,
                    r.total_down,
                    r.total_up,
                    r.connections,
                    r.path,
                    r.remotes,
                    if r.item.is_none() { " | (no item)" } else { "" }
                );
            }
            Ok(0)
        }
        "export" => {
            let path = a.get(1).ok_or("Need a file name.")?;
            let families: std::collections::HashMap<String, String> =
                catalog::load_packages().into_iter().map(|p| (p.sid.to_lowercase(), p.moniker)).collect();
            let blocks = profile::current(&Default::default(), &families).map_err(e)?;
            profile::save(std::path::Path::new(path), &blocks)?;
            let _ = writeln!(out, "exported {} block(s) to {path}", blocks.len());
            Ok(0)
        }
        "import" => {
            // Replaces the current blocks and leaves out items this PC doesn't have.
            let path = a.get(1).ok_or("Need a file name.")?;
            let (present, missing) = profile::split(profile::load(std::path::Path::new(path))?);
            for m in &missing {
                let _ = writeln!(out, "left out (not on this PC): {} | {} {}", m.name, m.kind, m.value);
            }
            let (n, errors) = profile::apply(&present)?;
            let _ = writeln!(out, "imported {n} block(s), {} error(s)", errors.len());
            for x in errors {
                let _ = writeln!(out, "  error: {x}");
            }
            Ok(0)
        }
        "search-web" => {
            let q = a.get(1).ok_or("Need search words.")?;
            crate::whatis::search_web(q);
            let _ = writeln!(out, "asked the desktop to search for: {q}");
            Ok(0)
        }
        "whatis" => {
            let kind = a.get(1).ok_or("Need program or service.")?;
            let value = a.get(2).ok_or("Need a file or service name.")?;
            let subject = match kind.as_str() {
                "program" => crate::whatis::Subject::Program {
                    name: std::path::Path::new(value)
                        .file_name()
                        .map(|f| f.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    path: value.clone(),
                },
                "service" => crate::whatis::Subject::Services {
                    name: value.clone(),
                    services: vec![value.clone()],
                    host: util::expand_env(r"%SystemRoot%\System32\svchost.exe"),
                },
                _ => return Err("Use program or service.".into()),
            };
            let _ = writeln!(out, "{}", crate::whatis::describe(&subject));
            if kind == "program" {
                let _ = writeln!(out, "SHA-256: {}", crate::whatis::sha256(value).unwrap_or_else(|e| e));
            }
            Ok(0)
        }
        "flushdns" => {
            let _ = writeln!(out, "{}", nettools::flush_dns()?);
            Ok(0)
        }
        "fw-backup" => {
            let _ = writeln!(out, "firewall backup: {}", nettools::backup_firewall()?.display());
            Ok(0)
        }
        "crash-test" => {
            // Crash on a background thread so the crash handler has to write the log.
            let _ = writeln!(out, "crash log goes to: {}", log::current_file().display());
            emit(log_path, out);
            out.clear();
            let h = std::thread::Builder::new()
                .name("crash test".into())
                .spawn(|| panic!("Crash test raised on purpose"))
                .map_err(|e| e.to_string())?;
            let joined = h.join();
            let _ = writeln!(out, "thread ended with panic: {}", joined.is_err());
            Ok(0)
        }
        other => {
            let _ = writeln!(out, "Unknown command {other}");
            Ok(1)
        }
    }
}
