// Building the window: the app icon, fonts, version label, every child control,
// and where each one sits when the window changes size.
use super::*;

/// The Block-Off logo from the exe's resources (ID 1) at the given size, or the
/// standard Windows app icon if the exe has none.
pub(super) fn app_icon(size: i32) -> HICON {
    unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        // MAKEINTRESOURCE(1): the resource ID travels as the pointer value itself.
        let id = PCWSTR(std::ptr::without_provenance(1));
        match LoadImageW(hinst, id, IMAGE_ICON, size, size, LR_DEFAULTCOLOR) {
            Ok(h) if !h.is_invalid() => HICON(h.0),
            _ => LoadIconW(None, IDI_APPLICATION).unwrap_or_default(),
        }
    }
}

/// Loads the bundled Atkinson Hyperlegible font for this process only. Windows
/// doesn't install it, and other apps don't see it.
pub(super) fn load_fonts() {
    for data in [FONT_REGULAR, FONT_BOLD] {
        // Windows writes the font count into n. The binding says *const, so pass
        // a pointer made from a mutable variable.
        let mut n = 0u32;
        let h: HANDLE = unsafe { AddFontMemResourceEx(data.as_ptr() as *const _, data.len() as u32, None, &raw mut n) };
        if h.is_invalid() || n == 0 {
            log::error_once(
                "Loading the Atkinson Hyperlegible font",
                "AddFontMemResourceEx failed; Windows uses its own font instead.",
            );
        }
    }
}

pub(super) fn make_font(base: &LOGFONTW, height: i32, weight: i32) -> HFONT {
    let mut lf = *base;
    lf.lfHeight = height;
    lf.lfWeight = weight;
    lf.lfFaceName = [0; 32];
    for (i, c) in FONT_FACE.encode_utf16().take(31).enumerate() {
        lf.lfFaceName[i] = c;
    }
    unsafe { CreateFontIndirectW(&lf) }
}

/// "version 0.3.0", or "version 0.3.0 (beta)" while Cargo.toml says 0.3.0-beta.
pub(super) fn version_label() -> String {
    let number = format!(
        "{}.{}.{}",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH")
    );
    match env!("CARGO_PKG_VERSION_PRE") {
        "" => format!("version {number}"),
        pre => format!("version {number} ({pre})"),
    }
}

pub(super) unsafe fn child(parent: HWND, class: PCWSTR, text: &str, style: u32, id: i32) -> HWND {
    let t = wstr(text);
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class,
            PCWSTR(t.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | style),
            0,
            0,
            10,
            10,
            parent,
            HMENU(id as isize as *mut _),
            GetModuleHandleW(None).unwrap_or_default(),
            None,
        )
        .unwrap_or_default()
    }
}

pub(super) fn create_controls(hwnd: HWND) {
    unsafe {
        let dpi = GetDpiForWindow(hwnd).max(96);
        let mut hs = Handles { hwnd, dpi, ..Default::default() };
        H.with(|c| c.set(hs));

        let st = w!("STATIC");
        let btn = w!("BUTTON");
        hs.logo = child(hwnd, st, "", 0x0003 | 0x0800, 0); // SS_ICON | SS_REALSIZEIMAGE
        let logo_icon = app_icon(s(48));
        send(hs.logo, STM_SETICON, logo_icon.0 as usize, 0);
        hs.title = child(hwnd, st, TITLE, 0, 0);
        hs.version = child(hwnd, st, &version_label(), 0, 0);
        hs.help = child(hwnd, st, HELP, 0, 0);
        hs.banner = child(hwnd, st, "", 0, 0);
        let _ = ShowWindow(hs.banner, SW_HIDE);
        hs.search_label = child(hwnd, st, "Search:", 0, 0);
        hs.search = child(hwnd, w!("EDIT"), "", WS_TABSTOP.0 | ES_AUTOHSCROLL as u32, IDC_SEARCH);
        let _ = SetWindowLongPtrW(hs.search, GWL_EXSTYLE, WS_EX_CLIENTEDGE.0 as isize);
        // Buttons draw themselves (BS_OWNERDRAW), so they match the light or dark theme.
        let od = WS_TABSTOP.0 | BS_OWNERDRAW as u32;
        hs.refresh = child(hwnd, btn, "Refresh", od, IDC_REFRESH);
        hs.add = child(hwnd, btn, "Block a program...", od, IDC_ADD);
        hs.restore = child(hwnd, btn, "Restore all", od, IDC_RESTORE);
        hs.tools = child(hwnd, btn, "Network tools \u{25BE}", od, IDC_TOOLS);
        hs.profiles = child(hwnd, btn, "Profiles \u{25BE}", od, IDC_PROFILES);
        hs.logs = child(hwnd, btn, "Open logs", od, IDC_LOGS);
        hs.tab = child(hwnd, w!("BlockOffTabs"), "", 0, IDC_TAB);
        hs.toggle = child(hwnd, w!("BlockOffTheme"), "", 0, IDC_THEME);
        hs.live_info = child(hwnd, st, "", 0, 0);
        hs.freeze = child(hwnd, btn, "Freeze list", od, IDC_FREEZE);
        hs.list = child(
            hwnd,
            WC_LISTVIEWW,
            "",
            WS_TABSTOP.0 | LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS | LVS_SINGLESEL,
            IDC_LIST,
        );
        for b in [hs.refresh, hs.add, hs.restore, hs.tools, hs.profiles, hs.logs, hs.freeze] {
            let _ = SetWindowSubclass(b, Some(button_hover_proc), 1, 0);
        }
        let _ = SetWindowSubclass(hs.list, Some(list_proc), 2, 0);
        hs.status = child(hwnd, st, "", 0, 0);

        // Font: Atkinson Hyperlegible, a little larger than the Windows message
        // font because its letters run small.
        load_fonts();
        let mut ncm =
            NONCLIENTMETRICSW { cbSize: std::mem::size_of::<NONCLIENTMETRICSW>() as u32, ..Default::default() };
        let _ = SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            ncm.cbSize,
            Some(&mut ncm as *mut _ as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
        let base = ncm.lfMessageFont;
        let body_h = if base.lfHeight < 0 { (base.lfHeight as f32 * 1.12).round() as i32 } else { -s(14) };
        let font = make_font(&base, body_h, 400);
        let title_font = make_font(&base, -s(24), 700);
        for c in [
            hs.help,
            hs.banner,
            hs.search_label,
            hs.search,
            hs.refresh,
            hs.add,
            hs.restore,
            hs.tools,
            hs.profiles,
            hs.logs,
            hs.tab,
            hs.list,
            hs.live_info,
            hs.freeze,
            hs.status,
            hs.version,
        ] {
            send(c, WM_SETFONT, font.0 as usize, 1);
        }
        send(hs.title, WM_SETFONT, title_font.0 as usize, 1);
        hs.font = font;
        hs.title_font = title_font;
        ICONS.with(|i| {
            let icons = Icons::new();
            send(hs.list, LVM_SETIMAGELIST, LVSIL_SMALL as usize, icons.list.0);
            *i.borrow_mut() = Some(icons);
        });
        TABS.with(|t| t.borrow_mut().titles = TAB_NAMES.iter().map(|s| s.to_string()).collect());

        let ex = LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP;
        send(hs.list, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as usize, ex as isize);
        send(hs.list, LVM_SETCALLBACKMASK, LVIS_STATEIMAGEMASK.0 as usize, 0);

        H.with(|c| c.set(hs));
        set_columns(T_LIVE);
        apply_theme();
    }
}

pub(super) fn layout() {
    let hs = h();
    if hs.hwnd.is_invalid() {
        return;
    }
    let cur = with_app(|a| a.cur).unwrap_or(T_LIVE);
    let banner_on = unsafe { IsWindowVisible(hs.banner).as_bool() };
    unsafe {
        let mut rc = RECT::default();
        let _ = GetClientRect(hs.hwnd, &mut rc);
        let (w, ht) = (rc.right, rc.bottom);
        let pad = s(8);
        let mut y = s(6);
        let mv = |c: HWND, x: i32, y: i32, cw: i32, ch: i32| {
            let _ = MoveWindow(c, x, y, cw.max(0), ch.max(0), true);
        };
        mv(hs.logo, pad, y + s(4), s(48), s(48));
        let tx = pad + s(58);
        let toggle_w = s(TOGGLE_W);
        mv(hs.toggle, w - pad - toggle_w, y + s(2), toggle_w, s(32));
        // The version sits after the title, on the same baseline.
        let title_w = {
            let dc = GetDC(hs.title);
            let old = SelectObject(dc, hs.title_font);
            let tw = text_width(dc, TITLE);
            SelectObject(dc, old);
            ReleaseDC(hs.title, dc);
            tw
        };
        mv(hs.title, tx, y, title_w + s(4), s(32));
        mv(hs.version, tx + title_w + s(10), y + s(11), s(180), s(20));
        mv(hs.help, tx, y + s(32), w - tx - pad, s(38));
        y += s(76);
        if banner_on {
            mv(hs.banner, pad, y, w - 2 * pad, s(24));
            y += s(28);
        }
        let bh = s(28);
        mv(hs.search_label, pad, y + s(5), s(54), s(20));
        let mut x = pad + s(56);
        mv(hs.search, x, y + s(1), s(220), s(26));
        x += s(230);
        for (c, cw) in
            [(hs.refresh, 80), (hs.add, 140), (hs.restore, 100), (hs.tools, 130), (hs.profiles, 100), (hs.logs, 95)]
        {
            mv(c, x, y, s(cw), bh);
            x += s(cw) + s(6);
        }
        y += bh + s(10);
        let status_h = s(24);
        mv(hs.status, pad, ht - status_h, w - 2 * pad, s(20));
        let tabs_h = s(36);
        mv(hs.tab, pad, y, w - 2 * pad, tabs_h);
        y += tabs_h + s(6);

        let (ix, iy, iw, ih) = (pad, y, w - 2 * pad, ht - status_h - s(4) - y);
        if cur == T_LIVE {
            let _ = ShowWindow(hs.live_info, SW_SHOW);
            let _ = ShowWindow(hs.freeze, SW_SHOW);
            mv(hs.live_info, ix + s(2), iy + s(5), iw - s(150), s(20));
            mv(hs.freeze, ix + iw - s(130), iy, s(130), s(28));
            mv(hs.list, ix, iy + s(34), iw, ih - s(34));
        } else {
            let _ = ShowWindow(hs.live_info, SW_HIDE);
            let _ = ShowWindow(hs.freeze, SW_HIDE);
            mv(hs.list, ix, iy, iw, ih);
        }
    }
}
