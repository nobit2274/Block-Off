// The --selftest mode: a text report of what the window shows, and pictures of
// the window saved next to the report.
use super::*;

pub(super) fn selftest_report() -> String {
    let hs = h();
    let mut out = String::new();
    with_app(|a| {
        let q = String::new();
        for (i, t) in a.tab_titles(&q).iter().enumerate() {
            let rows = if i == T_LIVE { a.live_all.len() } else { a.lists[i].len() };
            out.push_str(&format!("tab: {t} | rows={rows}\r\n"));
        }
        out.push_str(&format!("liveInfo: {}\r\n", a.live_info));
        let mut live = a.live_all.clone();
        live.sort_by_key(|r| std::cmp::Reverse(r.total_down + r.total_up));
        for r in live.iter().take(6) {
            let (st, _, _) = a.status_of(r.item.as_ref());
            out.push_str(&format!(
                "  live: {} | {} | {}/s | {} | conns {} | {}\r\n",
                st,
                r.name,
                format_bytes(r.rate_down),
                format_bytes(r.total_down),
                r.connections,
                r.remotes
            ));
        }
        out.push_str(&format!("status: {}\r\n", a.status));
        out.push_str(&format!("banner: {}\r\n", a.banner.clone().unwrap_or_else(|| "(hidden)".into())));
        out.push_str(&format!("errors={}\r\n", a.selftest_errors.len()));
        for e in &a.selftest_errors {
            out.push_str(e);
            out.push_str("\r\n----\r\n");
        }
    });
    out.push_str(&format!("listRowsShown={}\r\n", send(hs.list, LVM_GETITEMCOUNT, 0, 0).0));
    out
}

/// Self-test only: saves pictures of Block-Off's own window on three tabs, as
/// <log>-live.bmp, <log>-apps.bmp and <log>-store.bmp.
pub(super) fn save_window_pictures(hwnd: HWND, log_path: &std::path::Path) {
    let stem = log_path.with_extension("");
    for (tab, name) in
        [(T_LIVE, "live"), (T_APPS, "apps"), (T_STORE, "store"), (T_SERVICES, "services"), (T_FEATURES, "features")]
    {
        tabs_select(tab);
        switch_tab();
        unsafe {
            let _ = RedrawWindow(hwnd, None, None, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
        }
        let file = PathBuf::from(format!("{}-{name}.bmp", stem.display()));
        if let Err(e) = capture_window(hwnd, &file) {
            log::error("Self-test: saving a picture of the window", &e);
        }
    }
    // The same window in the other theme, without saving the choice.
    let other = if pal().dark { Mode::Light } else { Mode::Dark };
    theme::set_mode(other);
    KNOB.with(|k| k.set(other.index() as f32));
    apply_theme();
    let suffix = if other == Mode::Dark { "dark" } else { "light" };
    for (tab, name) in [(T_APPS, "apps"), (T_SERVICES, "services")] {
        tabs_select(tab);
        switch_tab();
        unsafe {
            let _ = RedrawWindow(hwnd, None, None, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
        }
        let file = PathBuf::from(format!("{}-{name}-{suffix}.bmp", stem.display()));
        if let Err(e) = capture_window(hwnd, &file) {
            log::error("Self-test: saving a picture of the window", &e);
        }
    }
}

pub(super) fn capture_window(hwnd: HWND, file: &std::path::Path) -> Result<(), String> {
    unsafe {
        let mut rc = RECT::default();
        GetWindowRect(hwnd, &mut rc).map_err(|e| e.to_string())?;
        let (w, ht) = (rc.right - rc.left, rc.bottom - rc.top);
        let screen = GetDC(None);
        let mem = CreateCompatibleDC(screen);
        let bmp = CreateCompatibleBitmap(screen, w, ht);
        let old = SelectObject(mem, bmp);
        let ok = PrintWindow(hwnd, mem, PRINT_WINDOW_FLAGS(2)).as_bool(); // PW_RENDERFULLCONTENT
        let mut info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: ht, // bottom-up rows, as a .bmp file stores them
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut pixels = vec![0u8; (w * ht * 4) as usize];
        SelectObject(mem, old);
        let lines = GetDIBits(mem, bmp, 0, ht as u32, Some(pixels.as_mut_ptr() as *mut _), &mut info, DIB_RGB_COLORS);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem);
        ReleaseDC(None, screen);
        if !ok || lines == 0 {
            return Err("PrintWindow or GetDIBits failed".into());
        }
        let mut out = Vec::with_capacity(54 + pixels.len());
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&((54 + pixels.len()) as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&54u32.to_le_bytes());
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&w.to_le_bytes());
        out.extend_from_slice(&ht.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&pixels);
        std::fs::write(file, out).map_err(|e| e.to_string())
    }
}
