// The list in the middle of the window: its columns per tab, filling it from
// App, sorting, switching tabs, and painting rows in the theme's colours.
use super::*;

pub(super) fn set_columns(tab: usize) {
    let list = h().list;
    {
        while send(list, LVM_DELETECOLUMN, 0, 0).0 != 0 {}
        let cols: &[(&str, i32)] = if tab == T_LIVE { &LIVE_COLS } else { &LIST_COLS };
        for (i, (name, width)) in cols.iter().enumerate() {
            let mut t = wstr(name);
            let numeric = tab == T_LIVE && LIVE_NUMERIC.contains(&(i as i32));
            let col = LVCOLUMNW {
                mask: LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM | LVCF_FMT,
                fmt: if numeric { LVCFMT_RIGHT } else { LVCFMT_LEFT },
                cx: s(*width),
                pszText: PWSTR(t.as_mut_ptr()),
                iSubItem: i as i32,
                ..Default::default()
            };
            send(list, LVM_INSERTCOLUMNW, i, &col as *const _ as isize);
        }
    }
}

/// Recomputes the current view and pushes it to the controls.
pub(super) fn apply_ui() {
    let hs = h();
    let query = get_text(hs.search);
    // Remember the selected row, so it stays selected after the list reorders.
    let sel = send(hs.list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as isize).0 as i32;
    let prepared = with_app(|a| {
        let sel_key = if sel >= 0 { a.view.get(sel as usize).map(|r| a.row_key(r)) } else { None };
        let display = a.build_view(&query);
        let new_sel = sel_key.and_then(|k| a.view.iter().position(|r| a.row_key(r) == k));
        let flags = (a.busy, a.tool_running);
        (
            display,
            new_sel,
            a.tab_titles(&query),
            a.status.clone(),
            a.banner.clone(),
            a.live_info.clone(),
            flags,
            a.view.len(),
        )
    });
    let Some((display, new_sel, titles, status, banner, live_info, (busy, tool_running), count)) = prepared else {
        return;
    };

    DISPLAY.with(|d| *d.borrow_mut() = display);
    unsafe {
        send(hs.list, LVM_SETITEMCOUNT, count, (LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL) as isize);
        if let Some(i) = new_sel
            && i as i32 != sel
        {
            let mut clear = LVITEMW { stateMask: SEL_FOCUS, ..Default::default() };
            send(hs.list, LVM_SETITEMSTATE, usize::MAX, &mut clear as *mut _ as isize);
            let mut set = LVITEMW { state: SEL_FOCUS, stateMask: SEL_FOCUS, ..Default::default() };
            send(hs.list, LVM_SETITEMSTATE, i, &mut set as *mut _ as isize);
        }
        let _ = InvalidateRect(hs.list, None, false);
        tabs_set_titles(titles);
        set_text(hs.status, &status);
        set_text(hs.live_info, &live_info);
        let was_visible = IsWindowVisible(hs.banner).as_bool();
        match &banner {
            Some(b) => {
                set_text(hs.banner, &format!("  {b}"));
                let _ = ShowWindow(hs.banner, SW_SHOW);
            }
            None => {
                let _ = ShowWindow(hs.banner, SW_HIDE);
            }
        }
        if was_visible != banner.is_some() {
            layout();
        }
        for c in [hs.refresh, hs.add, hs.restore, hs.tab, hs.profiles] {
            let _ = EnableWindow(c, !busy && !tool_running);
        }
        let _ = EnableWindow(hs.tools, !tool_running);
    }
}

pub(super) fn switch_tab() {
    let hs = h();
    let i = tabs_sel();
    with_app(|a| a.cur = i);
    set_columns(i);
    // Clear the selection; row numbers mean something else on the new tab.
    let mut clear = LVITEMW { stateMask: SEL_FOCUS, ..Default::default() };
    send(hs.list, LVM_SETITEMSTATE, usize::MAX, &mut clear as *mut _ as isize);
    layout();
    apply_ui();
}

pub(super) fn sort_by(col: i32) {
    with_app(|a| {
        let cur = a.cur;
        let (c, d) = a.sort[cur];
        a.sort[cur] = if c == col { (col, !d) } else { (col, a.cur == T_LIVE && LIVE_NUMERIC.contains(&col)) };
    });
    apply_ui();
}

/// Dark list headers keep black text unless someone sets the colour while they draw.
pub(super) unsafe extern "system" fn list_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    if msg == WM_NOTIFY {
        let hdr = unsafe { &*(lp.0 as *const NMHDR) };
        if hdr.code == NM_CUSTOMDRAW && pal().dark {
            let header = HWND(send(hwnd, LVM_GETHEADER, 0, 0).0 as *mut _);
            if hdr.hwndFrom == header {
                let cd = unsafe { &*(lp.0 as *const NMCUSTOMDRAW) };
                if cd.dwDrawStage == CDDS_PREPAINT {
                    return LRESULT(CDRF_NOTIFYITEMDRAW as isize);
                }
                if cd.dwDrawStage == CDDS_ITEMPREPAINT {
                    unsafe {
                        SetTextColor(cd.hdc, cref(pal().text));
                    }
                    return LRESULT(CDRF_DODEFAULT as isize);
                }
            }
        }
    }
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

/// Row text, checkbox state and text color for the list. Reads DISPLAY only.
pub(super) unsafe fn paint_notify(lp: LPARAM) -> Option<LRESULT> {
    let hdr = unsafe { &*(lp.0 as *const NMHDR) };
    if hdr.hwndFrom != h().list {
        return None;
    }
    if hdr.code == LVN_GETDISPINFOW {
        let di = unsafe { &mut *(lp.0 as *mut NMLVDISPINFOW) };
        DISPLAY.with(|d| {
            let Ok(d) = d.try_borrow() else { return };
            let Some(row) = d.rows.get(di.item.iItem as usize) else { return };
            if (di.item.mask & LVIF_TEXT).0 != 0 && !di.item.pszText.is_null() && di.item.cchTextMax > 0 {
                let empty = vec![0u16];
                let cell = row.cells.get(di.item.iSubItem as usize).unwrap_or(&empty);
                let max = (di.item.cchTextMax as usize).saturating_sub(1);
                let n = cell.iter().position(|&c| c == 0).unwrap_or(cell.len()).min(max);
                unsafe {
                    std::ptr::copy_nonoverlapping(cell.as_ptr(), di.item.pszText.0, n);
                    *di.item.pszText.0.add(n) = 0;
                }
            }
            if (di.item.mask & LVIF_IMAGE).0 != 0 {
                di.item.iImage = row.image;
            }
            if (di.item.mask & LVIF_STATE).0 != 0 && di.item.iSubItem == 0 {
                let image = if row.checked { 2u32 } else { 1u32 };
                di.item.state = LIST_VIEW_ITEM_STATE_FLAGS(image << 12);
                di.item.stateMask = LVIS_STATEIMAGEMASK;
            }
        });
        return Some(LRESULT(0));
    }
    if hdr.code == NM_CUSTOMDRAW {
        let cd = unsafe { &mut *(lp.0 as *mut NMLVCUSTOMDRAW) };
        if cd.nmcd.dwDrawStage == CDDS_PREPAINT {
            return Some(LRESULT(CDRF_NOTIFYITEMDRAW as isize));
        }
        if cd.nmcd.dwDrawStage == CDDS_ITEMPREPAINT {
            let red = DISPLAY.with(|d| {
                d.try_borrow().ok().and_then(|d| d.rows.get(cd.nmcd.dwItemSpec).map(|r| r.red)).unwrap_or(false)
            });
            if red {
                cd.clrText = cref(pal().red);
                return Some(LRESULT(CDRF_NEWFONT as isize));
            }
            return Some(LRESULT(CDRF_DODEFAULT as isize));
        }
    }
    None
}
