// Work that runs off the window's thread: loading the lists, the live monitor,
// and the network tools. Each thread posts a message when its result is ready.
use super::*;

pub(super) fn start_loading(hwnd: HWND) {
    with_app(|a| {
        a.busy = true;
        a.status = "Loading apps, Store apps and Windows services...".into();
    });
    apply_ui();
    let hwnd_raw = hwnd.0 as isize;
    let _ = std::thread::Builder::new().name("loader".into()).spawn(move || {
        unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(
                None,
                windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
            );
        }
        let mut lists: Vec<Vec<Item>> = (0..TAB_COUNT).map(|_| Vec::new()).collect();
        let mut win = Vec::new();
        lists[T_APPS] = catalog::load_apps(&mut win);
        lists[T_WINPROGS] = win;
        let pk = catalog::load_packages();
        lists[T_STORE] = catalog::store_app_items(&pk);
        let mut installed = HashSet::new();
        lists[T_SERVICES] = catalog::load_services(&mut installed);
        lists[T_FEATURES] = catalog::load_features(&installed, &pk);
        let managed = fw::list_managed().map_err(|e| e.message().to_string());
        let fw_problem = fw::firewall_problem();
        let families: HashMap<String, String> = pk.iter().map(|p| (p.sid.to_lowercase(), p.moniker.clone())).collect();

        // Icons: each program's own icon, and the Store app logos from the Start menu.
        let mut icons = Vec::new();
        let mut seen = HashSet::new();
        for list in &lists {
            for it in list {
                for s in &it.specs {
                    if s.kind == SpecKind::Program && !util::eq_ic(&s.value, "System") {
                        let key = icons::file_key(&s.value);
                        if seen.insert(key.clone())
                            && let Some(raw) = icons::file_icon(&s.value)
                        {
                            icons.push((key, raw));
                        }
                    }
                }
            }
        }
        for (family, bmp) in icons::store_logos(icons::small_size()) {
            icons.push((icons::package_key(&family), Raw::Bitmap(bmp)));
        }
        *LOADED.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(Loaded { lists, managed, fw_problem, families, icons });
        unsafe {
            let _ = PostMessageW(HWND(hwnd_raw as *mut _), WM_APP_LOADED, WPARAM(0), LPARAM(0));
        }
    });
}

pub(super) fn start_live(hwnd: HWND) {
    let hwnd_raw = hwnd.0 as isize;
    let mon = LiveMonitor::start(Box::new(move |snap| {
        *LIVE_SNAP.lock().unwrap_or_else(|p| p.into_inner()) = Some(snap);
        unsafe {
            let _ = PostMessageW(HWND(hwnd_raw as *mut _), WM_APP_LIVE, WPARAM(0), LPARAM(0));
        }
    }));
    let info = if mon.traffic_on.load(Ordering::SeqCst) {
        "Speeds cover the last second, and totals start when you open Block-Off. Block-Off drops a program from this list after 2 quiet minutes.".to_string()
    } else {
        format!(
            "Block-Off can't measure speeds right now ({}). It still lists open connections.",
            mon.traffic_error.clone().unwrap_or_default()
        )
    };
    with_app(|a| a.live_info = info);
    MONITOR.with(|m| m.set(Some(mon)));
}

/// Stops the live monitor and its traffic trace. Windows keeps a trace session
/// running after the program that started it ends, so every way out of Block-Off
/// must call this. Safe to call more than once.
pub(super) fn stop_monitor() {
    if let Some(mut m) = MONITOR.with(|m| m.take()) {
        m.stop();
    }
}

pub(super) fn start_tool(tool: Tool, previous: Vec<Entry>) {
    let label = match tool {
        Tool::FlushDns => "Flushing the DNS cache...",
        Tool::RenewIp => "Renewing your IP address...",
        Tool::ResetFirewall => "Backing up and resetting Windows Firewall...",
    };
    with_app(|a| {
        a.tool_running = true;
        a.status = label.into();
    });
    apply_ui();
    let hwnd_raw = h().hwnd.0 as isize;
    let _ = std::thread::Builder::new().name("network tool".into()).spawn(move || {
        let (outcome, backup) = match tool {
            Tool::FlushDns => (nettools::flush_dns(), None),
            Tool::RenewIp => (nettools::renew_ip(), None),
            Tool::ResetFirewall => match nettools::reset_firewall() {
                Ok(p) => (Ok(String::new()), Some(p)),
                Err(e) => (Err(e), None),
            },
        };
        *TOOL_RESULT.lock().unwrap_or_else(|p| p.into_inner()) = Some(ToolResult { tool, outcome, backup, previous });
        unsafe {
            let _ = PostMessageW(HWND(hwnd_raw as *mut _), WM_APP_TOOL, WPARAM(0), LPARAM(0));
        }
    });
}
