// What happens when you click: blocking and unblocking, Restore all, the menus,
// network tools, What is this?, and saving or loading profiles.
use super::*;

pub(super) fn on_loaded() {
    let Some(mut loaded) = LOADED.lock().unwrap_or_else(|p| p.into_inner()).take() else { return };
    ICONS.with(|i| {
        if let Ok(mut g) = i.try_borrow_mut()
            && let Some(ic) = g.as_mut()
        {
            for (key, raw) in std::mem::take(&mut loaded.icons) {
                ic.add(&key, raw);
            }
        }
    });
    let mut err = None;
    with_app(|a| {
        for t in [T_APPS, T_STORE, T_FEATURES, T_SERVICES, T_WINPROGS] {
            a.lists[t] = std::mem::take(&mut loaded.lists[t]);
        }
        a.families = std::mem::take(&mut loaded.families);
        match loaded.managed.clone() {
            Ok(r) => a.set_managed(r),
            Err(e) => {
                err = Some(e.clone());
                a.status = format!("Block-Off couldn't read its firewall rules: {e}");
            }
        }
        a.banner = loaded.fw_problem.clone();
        a.busy = false;
    });
    apply_ui();
    if let Some(e) = err {
        log::error("Reading Block-Off's firewall rules", &e);
    }
}

pub(super) fn on_live() {
    let Some(snap) = LIVE_SNAP.lock().unwrap_or_else(|p| p.into_inner()).take() else { return };
    let redraw = with_app(|a| {
        if a.frozen {
            return false;
        }
        a.merge_live(snap);
        true
    });
    if redraw == Some(true) {
        apply_ui();
    }
}

pub(super) fn toggle(index: usize) {
    let owner = h().hwnd;
    let Some(Some((item, unblock))) = with_app(|a| {
        let r = a.view.get(index)?.clone();
        let it = a.item_for(&r)?;
        if it.specs.is_empty() {
            return None;
        }
        let unblock = it.blocked_count(&a.blocked) == it.specs.len();
        Some((it, unblock))
    }) else {
        return;
    };
    if !unblock && !confirm_block(owner, &item.name, item.warning) {
        return;
    }
    let result = with_app(|a| {
        let mut err = None;
        for s in &item.specs {
            let r = if unblock {
                fw::unblock(&s.key(), Some(&mut a.blocked)).map(|_| ())
            } else {
                let display =
                    if item.specs.len() > 1 { format!("{} - {}", item.name, s.short()) } else { item.name.clone() };
                fw::block(s, &display, &mut a.blocked)
            };
            if let Err(e) = r {
                err = Some(format!("{} ({:?})", e.message(), e.code()));
                break;
            }
        }
        let reload_err = a.reload_managed();
        err.or(reload_err)
    })
    .flatten();
    apply_ui();
    if let Some(e) = result {
        let verb = if unblock { "unblock" } else { "block" };
        show_error(owner, &format!("Windows Firewall refused to {verb} {}", item.name), &e);
    }
}

pub(super) fn confirm_block(owner: HWND, name: &str, warning: Option<&str>) -> bool {
    let Some(w) = warning else { return true };
    let text =
        format!("{w}\n\nBlock \"{name}\" anyway? You can undo it later by clicking the box again or with Restore all.");
    message(owner, &text, "Block-Off: Windows needs this", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES
}

pub(super) fn block_program_from_file() {
    let owner = h().hwnd;
    let mut file = vec![0u16; 1024];
    let filter: Vec<u16> = "Programs (*.exe)\0*.exe\0\0".encode_utf16().collect();
    let title = wstr("Pick a program to block");
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file.as_mut_ptr()),
        nMaxFile: file.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST,
        ..Default::default()
    };
    if !unsafe { GetOpenFileNameW(&mut ofn) }.as_bool() {
        return;
    }
    let spec = RuleSpec::new(SpecKind::Program, &util::from_wide(&file));
    let name = util::friendly_exe_name(&spec.value);
    if with_app(|a| a.blocked.contains(&spec.key_lc())) == Some(true) {
        message(owner, &format!("{name} is blocked already."), "Block-Off", MB_OK);
        return;
    }
    if !confirm_block(owner, &name, catalog::warning_for_exe(&spec.value)) {
        return;
    }
    let result = with_app(|a| {
        let r = fw::block(&spec, &name, &mut a.blocked).err().map(|e| format!("{} ({:?})", e.message(), e.code()));
        let lc = spec.key_lc();
        if !a.lists[T_APPS].iter().any(|i| i.specs.len() == 1 && i.specs[0].key_lc() == lc) {
            let mut it = Item::new(name.clone(), spec.value.clone());
            it.note = "Added by you".into();
            it.specs.push(spec.clone());
            a.lists[T_APPS].insert(0, it);
        }
        let reload = a.reload_managed();
        r.or(reload)
    })
    .flatten();
    apply_ui();
    if let Some(e) = result {
        show_error(owner, &format!("Windows Firewall refused to block {}", spec.value), &e);
    }
}

pub(super) fn restore_all() {
    let owner = h().hwnd;
    let count = match fw::list_managed() {
        Ok(r) => r.len(),
        Err(e) => {
            show_error(owner, "Block-Off couldn't read its firewall rules", &e.message().to_string());
            return;
        }
    };
    if count == 0 {
        message(owner, "Block-Off has no firewall rules to remove.", "Block-Off", MB_OK);
        return;
    }
    let text = format!(
        "Remove all {count} firewall rule(s) that Block-Off made?\n\n\
         The apps and Windows features you blocked get their internet access back. Block-Off leaves rules from Windows and other apps alone."
    );
    if message(owner, &text, "Block-Off: restore all", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES {
        return;
    }
    let result = fw::restore_all();
    let reload = with_app(|a| {
        let r = a.reload_managed();
        if let Ok(n) = &result {
            a.status = format!("Block-Off removed {n} rule(s). All your apps have their normal internet access.");
        }
        r
    })
    .flatten();
    apply_ui();
    if let Err(e) = result {
        show_error(owner, "Windows Firewall refused to remove some Block-Off rules", &e.message().to_string());
    } else if let Some(e) = reload {
        show_error(owner, "Block-Off couldn't read its firewall rules", &e);
    }
}

/// Shows a drop-down menu under `button` and returns the picked command, or 0.
pub(super) fn drop_menu(button: HWND, items: &[(u32, &str)]) -> u32 {
    unsafe {
        let Ok(menu) = CreatePopupMenu() else { return 0 };
        for (id, text) in items {
            if *id == 0 {
                let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            } else {
                let t = wstr(text);
                let _ = AppendMenuW(menu, MF_STRING, *id as usize, PCWSTR(t.as_ptr()));
            }
        }
        let mut rc = RECT::default();
        let _ = GetWindowRect(button, &mut rc);
        let cmd =
            TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, rc.left, rc.bottom, 0, h().hwnd, None);
        let _ = DestroyMenu(menu);
        cmd.0 as u32
    }
}

pub(super) fn tools_menu() {
    let cmd = drop_menu(
        h().tools,
        &[
            (IDM_FLUSH_DNS, "Flush DNS cache"),
            (IDM_RENEW_IP, "Renew IP address"),
            (0, ""),
            (IDM_RESET_FW, "Reset Windows Firewall to defaults..."),
        ],
    );
    match cmd {
        IDM_FLUSH_DNS => start_tool(Tool::FlushDns, Vec::new()),
        IDM_RENEW_IP => {
            let text = "Ask your router for a new IP address?\n\nYour internet may drop for a few seconds while Windows does this.";
            if message(h().hwnd, text, "Block-Off: renew IP address", MB_YESNO | MB_ICONQUESTION) == IDYES {
                start_tool(Tool::RenewIp, Vec::new());
            }
        }
        IDM_RESET_FW => reset_firewall(),
        _ => {}
    }
}

pub(super) fn reset_firewall() {
    let owner = h().hwnd;
    let text = format!(
        "Reset Windows Firewall to its default settings?\n\n\
         Windows deletes every firewall rule on this PC: rules from Windows, from your other apps, and from Block-Off. \
         Games, remote desktop tools and file sharing may ask for network access again.\n\n\
         Block-Off saves a backup of your current firewall settings first, in:\n{}\n\n\
         Use this when the firewall misbehaves and you can't find the rule that causes it.",
        nettools::backups_folder().display()
    );
    if message(owner, &text, "Block-Off: reset Windows Firewall", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES {
        return;
    }
    // Remember the current blocks, so you can put them back after the reset.
    let previous = with_app(|a| profile::current(&a.names(), &a.families).unwrap_or_default()).unwrap_or_default();
    start_tool(Tool::ResetFirewall, previous);
}

pub(super) fn on_tool_result() {
    let Some(r) = TOOL_RESULT.lock().unwrap_or_else(|p| p.into_inner()).take() else { return };
    let owner = h().hwnd;
    with_app(|a| {
        a.tool_running = false;
        let _ = a.reload_managed();
    });
    apply_ui();
    match (r.tool, r.outcome) {
        (Tool::ResetFirewall, Ok(_)) => {
            let backup = r.backup.map(|p| p.display().to_string()).unwrap_or_default();
            with_app(|a| a.status = "Windows Firewall is back to its default settings.".into());
            apply_ui();
            message(
                owner,
                &format!(
                    "Windows Firewall is back to its default settings.\n\n\
                     Block-Off saved your old settings to:\n{backup}\n\n\
                     To undo the reset, open PowerShell as administrator and run:\nnetsh advfirewall import \"{backup}\""
                ),
                "Block-Off: firewall reset",
                MB_OK | MB_ICONINFORMATION,
            );
            if !r.previous.is_empty() {
                let n = r.previous.len();
                let ask = format!("Block the {n} item(s) you had blocked in Block-Off again?");
                if message(owner, &ask, "Block-Off", MB_YESNO | MB_ICONQUESTION) == IDYES {
                    apply_entries(&r.previous, "put back");
                }
            }
        }
        (tool, Ok(text)) => {
            with_app(|a| a.status = text.clone());
            apply_ui();
            let caption = if tool == Tool::FlushDns { "Block-Off: flush DNS" } else { "Block-Off: renew IP address" };
            message(owner, &text, caption, MB_OK | MB_ICONINFORMATION);
        }
        (tool, Err(e)) => {
            let what = match tool {
                Tool::FlushDns => "Windows couldn't flush the DNS cache",
                Tool::RenewIp => "Windows couldn't renew every network adapter's IP address",
                Tool::ResetFirewall => "Windows couldn't reset the firewall",
            };
            with_app(|a| a.status = format!("{what}."));
            apply_ui();
            show_error(owner, what, &e);
        }
    }
}

pub(super) fn subject_at(index: usize) -> Option<(whatis::Subject, bool)> {
    with_app(|a| {
        let r = a.view.get(index)?.clone();
        let family = |sid: &str| a.families.get(&sid.to_lowercase()).cloned();
        let (subject, item) = match r {
            RowRef::Item(i) => {
                let it = a.lists[a.cur].get(i)?;
                (whatis::Subject::from_item(Some(it), &it.name, "", family), Some(it.clone()))
            }
            RowRef::Live(i) => {
                let lr = a.live_view.get(i)?;
                (whatis::Subject::from_item(lr.item.as_ref(), &lr.name, &lr.path, family), lr.item.clone())
            }
        };
        let blocked =
            item.map(|it| !it.specs.is_empty() && it.blocked_count(&a.blocked) == it.specs.len()).unwrap_or(false);
        Some((subject, blocked))
    })
    .flatten()
}

pub(super) fn what_is(index: usize) {
    if let Some((subject, _)) = subject_at(index) {
        whatis::show(h().hwnd, &subject);
    }
}

pub(super) fn row_menu(index: usize) {
    let Some((subject, blocked)) = subject_at(index) else { return };
    let has_file = subject.file().is_some();
    let mut items = vec![(IDM_WHAT, "What is this?"), (IDM_SEARCH, "Search the web for it")];
    if has_file {
        items.push((IDM_VIRUSTOTAL, "Check on VirusTotal"));
        items.push((IDM_FOLDER, "Open file location"));
    }
    items.push((0, ""));
    items.push((IDM_TOGGLE, if blocked { "Allow internet" } else { "Block internet" }));
    let mut pt = POINT::default();
    let cmd = unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut pt);
        let Ok(menu) = CreatePopupMenu() else { return };
        let texts: Vec<Vec<u16>> = items.iter().map(|(_, t)| wstr(t)).collect();
        for ((id, _), t) in items.iter().zip(&texts) {
            if *id == 0 {
                let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            } else {
                let _ = AppendMenuW(menu, MF_STRING, *id as usize, PCWSTR(t.as_ptr()));
            }
        }
        let _ = SetMenuDefaultItem(menu, IDM_WHAT, 0);
        let c = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, h().hwnd, None);
        let _ = DestroyMenu(menu);
        c.0 as u32
    };
    match cmd {
        IDM_WHAT => whatis::show(h().hwnd, &subject),
        IDM_SEARCH => whatis::search_web(&subject.search_query()),
        IDM_VIRUSTOTAL => {
            if let Some(f) = subject.file() {
                whatis::virustotal(h().hwnd, f);
            }
        }
        IDM_FOLDER => {
            if let Some(f) = subject.file() {
                whatis::open_folder(f);
            }
        }
        IDM_TOGGLE => toggle(index),
        _ => {}
    }
}

pub(super) fn profiles_menu() {
    match drop_menu(h().profiles, &[(IDM_EXPORT, "Export profile..."), (IDM_IMPORT, "Import profile...")]) {
        IDM_EXPORT => export_profile(),
        IDM_IMPORT => import_profile(),
        _ => {}
    }
}

pub(super) const PROFILE_FILTER: &str = "Block-Off profiles (*.blockoff)\0*.blockoff\0All files\0*.*\0\0";

/// Asks for a file name with the standard Windows dialog. `save` picks the
/// Save dialog, otherwise the Open dialog.
pub(super) fn pick_file(save: bool, title: &str, default_name: &str) -> Option<PathBuf> {
    let mut file = vec![0u16; 1024];
    for (i, c) in default_name.encode_utf16().take(1000).enumerate() {
        file[i] = c;
    }
    let filter: Vec<u16> = PROFILE_FILTER.encode_utf16().collect();
    let title = wstr(title);
    let ext = wstr("blockoff");
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: h().hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file.as_mut_ptr()),
        nMaxFile: file.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        lpstrDefExt: PCWSTR(ext.as_ptr()),
        Flags: if save { OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST } else { OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST },
        ..Default::default()
    };
    let ok = unsafe { if save { GetSaveFileNameW(&mut ofn) } else { GetOpenFileNameW(&mut ofn) } };
    if ok.as_bool() { Some(PathBuf::from(util::from_wide(&file))) } else { None }
}

pub(super) fn export_profile() {
    let owner = h().hwnd;
    let blocks = match with_app(|a| profile::current(&a.names(), &a.families)) {
        Some(Ok(b)) => b,
        Some(Err(e)) => {
            show_error(owner, "Block-Off couldn't read its firewall rules", &e.message().to_string());
            return;
        }
        None => return,
    };
    if blocks.is_empty() {
        message(
            owner,
            "Block-Off blocks nothing right now, so there's nothing to save in a profile.",
            "Block-Off",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    }
    let Some(path) = pick_file(true, "Save a Block-Off profile", "Block-Off profile.blockoff") else { return };
    match profile::save(&path, &blocks) {
        Ok(()) => {
            let text = format!("Block-Off saved {} block(s) to:\n{}", blocks.len(), path.display());
            with_app(|a| a.status = format!("Saved {} block(s) to {}.", blocks.len(), path.display()));
            apply_ui();
            message(owner, &text, "Block-Off: profile saved", MB_OK | MB_ICONINFORMATION);
        }
        Err(e) => show_error(owner, "Block-Off couldn't save the profile", &e),
    }
}

pub(super) fn import_profile() {
    let owner = h().hwnd;
    let Some(path) = pick_file(false, "Open a Block-Off profile", "") else { return };
    let entries = match profile::load(&path) {
        Ok(e) => e,
        Err(e) => {
            show_error(owner, "Block-Off couldn't read the profile", &e);
            return;
        }
    };
    let file_name = path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
    let (present, missing) = profile::split(entries);

    if present.is_empty() {
        let text = if missing.is_empty() {
            format!("{file_name} has no blocks in it, so Block-Off has nothing to import.")
        } else {
            format!(
                "None of the {} apps in {file_name} exist on this PC, so Block-Off has nothing to import.",
                missing.len()
            )
        };
        message(owner, &text, "Block-Off: import profile", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if !missing.is_empty() {
        let text = format!(
            "{} item(s) in this profile don't exist on this PC, so Block-Off will leave them out of the import:\n\n{}\n\n\
             Click OK to import the other {}.",
            missing.len(),
            bullet_list(&missing),
            present.len()
        );
        if message(owner, &text, "Block-Off: missing apps", MB_OKCANCEL | MB_ICONWARNING) != IDOK {
            return;
        }
    }

    // Items Windows needs get their own warning, with No as the safe default.
    let critical: Vec<Entry> = present.iter().filter(|e| entry_warning(e).is_some()).cloned().collect();
    let current = with_app(|a| a.lists[T_BLOCKED].len()).unwrap_or(0);
    let mut text = format!("Import {} block(s) from {file_name}?", present.len());
    if current > 0 {
        text.push_str(&format!(
            "\n\nBlock-Off first removes the {current} block(s) you have now, so your blocks match the profile."
        ));
    }
    let mut style = MB_YESNO | MB_ICONQUESTION;
    if !critical.is_empty() {
        text.push_str(&format!(
            "\n\nThe profile blocks items Windows needs. Blocking them can cut off your internet, security updates or the clock:\n\n{}",
            bullet_list(&critical)
        ));
        style = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2;
    }
    if message(owner, &text, "Block-Off: import profile", style) != IDYES {
        return;
    }
    apply_entries(&present, &format!("imported from {file_name}"));
}

/// Replaces the current blocks with `entries`, then updates the window.
pub(super) fn apply_entries(entries: &[Entry], verb: &str) {
    let owner = h().hwnd;
    let result = profile::apply(entries);
    with_app(|a| {
        let _ = a.reload_managed();
        if let Ok((n, _)) = &result {
            a.status = format!("Block-Off {verb} {n} block(s).");
        }
    });
    apply_ui();
    match result {
        Ok((_, errors)) if !errors.is_empty() => {
            show_error(owner, "Windows Firewall refused some of the blocks", &errors.join("\n"));
        }
        Ok(_) => {}
        Err(e) => show_error(owner, "Block-Off couldn't apply the blocks", &e),
    }
}

pub(super) fn entry_warning(e: &Entry) -> Option<&'static str> {
    let spec = e.spec()?;
    match spec.kind {
        SpecKind::Program => catalog::warning_for_exe(&spec.value),
        SpecKind::Service => catalog::warning_for_service(&spec.value),
        SpecKind::Package => None,
    }
}

/// "• Name (kind)" lines, at most 12, then "and N more".
pub(super) fn bullet_list(entries: &[Entry]) -> String {
    let mut lines: Vec<String> =
        entries.iter().take(12).map(|e| format!("\u{2022} {} ({})", e.name, e.kind_label())).collect();
    if entries.len() > 12 {
        lines.push(format!("and {} more", entries.len() - 12));
    }
    lines.join("\n")
}
