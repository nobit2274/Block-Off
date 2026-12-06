// Owner-drawn parts of the window: the tab bar, the theme switch, buttons and
// their hover colours, and applying the Light or Dark palette.
use super::*;

pub(super) fn tabs_set_titles(titles: Vec<String>) {
    let changed = TABS.with(|t| {
        let mut t = t.borrow_mut();
        if t.titles != titles {
            t.titles = titles;
            true
        } else {
            false
        }
    });
    if changed {
        unsafe {
            let _ = InvalidateRect(h().tab, None, false);
        }
    }
}

pub(super) fn tabs_sel() -> usize {
    TABS.with(|t| t.borrow().sel)
}

pub(super) fn tabs_select(i: usize) {
    TABS.with(|t| t.borrow_mut().sel = i);
    unsafe {
        let _ = InvalidateRect(h().tab, None, false);
    }
}

/// Paints into an off-screen bitmap, then copies it to the window in one step,
/// so the control doesn't flicker.
pub(super) unsafe fn buffered_paint(hwnd: HWND, draw: impl FnOnce(HDC, &RECT)) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let mem = CreateCompatibleDC(hdc);
        let bmp = CreateCompatibleBitmap(hdc, rc.right.max(1), rc.bottom.max(1));
        let old = SelectObject(mem, bmp);
        let old_font = SelectObject(mem, h().font);
        draw(mem, &rc);
        let _ = BitBlt(hdc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old_font);
        SelectObject(mem, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem);
        let _ = EndPaint(hwnd, &ps);
    }
}

pub(super) fn text_width(hdc: HDC, text: &str) -> i32 {
    let w: Vec<u16> = text.encode_utf16().collect();
    let mut size = SIZE::default();
    unsafe {
        let _ = GetTextExtentPoint32W(hdc, &w, &mut size);
    }
    size.cx
}

pub(super) fn draw_text(hdc: HDC, text: &str, rc: &RECT, rgb: u32, flags: DRAW_TEXT_FORMAT) {
    let mut w: Vec<u16> = text.encode_utf16().collect();
    let mut r = *rc;
    unsafe {
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, cref(rgb));
        DrawTextW(hdc, &mut w, &mut r, flags | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
    }
}

/// Asks Windows for WM_MOUSELEAVE, so hover colours go away.
pub(super) fn track_leave(hwnd: HWND) {
    let mut t = TRACKMOUSEEVENT {
        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_LEAVE,
        hwndTrack: hwnd,
        dwHoverTime: 0,
    };
    unsafe {
        let _ = TrackMouseEvent(&mut t);
    }
}

pub(super) fn mouse_xy(lp: LPARAM) -> POINT {
    POINT { x: (lp.0 & 0xFFFF) as i16 as i32, y: ((lp.0 >> 16) & 0xFFFF) as i16 as i32 }
}

pub(super) unsafe extern "system" fn tabs_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            unsafe {
                buffered_paint(hwnd, |dc, rc| {
                    let p = pal();
                    FillRect(dc, rc, h().bg_brush);
                    let enabled = IsWindowEnabled(hwnd).as_bool();
                    let canvas = Canvas::new(dc);
                    canvas.fill_round_f(0.0, (rc.bottom - 1) as f32, rc.right as f32, 1.0, 0.0, p.border);
                    TABS.with(|t| {
                        let mut t = t.borrow_mut();
                        let pad = s(12);
                        let mut x = 0;
                        let mut rects = Vec::new();
                        for (i, title) in t.titles.iter().enumerate() {
                            let w = text_width(dc, title) + 2 * pad;
                            let r = RECT { left: x, top: s(2), right: x + w, bottom: rc.bottom - s(5) };
                            let sel = i == t.sel;
                            if t.hot == Some(i) && !sel && enabled {
                                canvas.fill_round(&r, s(6) as f32, p.hover);
                            }
                            let color = if sel {
                                p.accent
                            } else if enabled {
                                p.text
                            } else {
                                p.subtext
                            };
                            draw_text(dc, title, &r, color, DT_CENTER);
                            if sel {
                                canvas.fill_round_f(
                                    (x + pad) as f32,
                                    (rc.bottom - s(3)) as f32,
                                    (w - 2 * pad) as f32,
                                    s(3) as f32,
                                    s(2) as f32,
                                    p.accent,
                                );
                            }
                            rects.push(r);
                            x += w + s(2);
                        }
                        t.rects = rects;
                    });
                });
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let pt = mouse_xy(lp);
            let changed = TABS.with(|t| {
                let mut t = t.borrow_mut();
                let hot = t.rects.iter().position(|r| pt.x >= r.left && pt.x < r.right);
                let changed = hot != t.hot;
                t.hot = hot;
                changed
            });
            if changed {
                track_leave(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_MOUSELEAVE => {
            TABS.with(|t| t.borrow_mut().hot = None);
            unsafe {
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            let pt = mouse_xy(lp);
            let picked = TABS.with(|t| {
                let mut t = t.borrow_mut();
                match t.rects.iter().position(|r| pt.x >= r.left && pt.x < r.right) {
                    Some(i) if i != t.sel => {
                        t.sel = i;
                        true
                    }
                    _ => false,
                }
            });
            if picked {
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                    let parent = GetParent(hwnd).unwrap_or_default();
                    SendMessageW(parent, WM_COMMAND, WPARAM(IDC_TAB as usize), LPARAM(hwnd.0 as isize));
                }
            }
            LRESULT(0)
        }
        WM_ENABLE => {
            unsafe {
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// The pill of the theme switch, inside the switch's window.
pub(super) fn toggle_track(rc: &RECT) -> RECT {
    let (w, ht) = (s(84), s(28));
    let top = (rc.bottom - ht) / 2;
    RECT { left: rc.right - w, top, right: rc.right, bottom: top + ht }
}

/// Changes the theme, saves it (outside self-tests), and slides the knob there.
pub(super) fn pick_theme(m: Mode) {
    theme::set_mode(m);
    if with_app(|a| a.selftest.is_none()).unwrap_or(true) {
        theme::save(m);
    }
    apply_theme();
    unsafe {
        SetTimer(h().toggle, TIMER_KNOB, 15, None);
    }
}

pub(super) unsafe extern "system" fn toggle_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            unsafe {
                buffered_paint(hwnd, |dc, rc| {
                    let p = pal();
                    FillRect(dc, rc, h().bg_brush);
                    let track = toggle_track(rc);
                    let label = RECT { left: 0, top: 0, right: track.left - s(8), bottom: rc.bottom };
                    draw_text(dc, theme::mode().label(), &label, p.subtext, DT_RIGHT);
                    let c = Canvas::new(dc);
                    let hot = HOT_BUTTON.with(|b| b.get()) == hwnd.0 as isize;
                    c.fill_round(&track, (track.bottom - track.top) as f32 / 2.0, p.track);
                    if hot {
                        c.stroke_round(&track, (track.bottom - track.top) as f32 / 2.0, p.border, s(1) as f32);
                    }
                    let cy = (track.top + track.bottom) as f32 / 2.0;
                    let slot = s(28) as f32;
                    let cx = |k: f32| track.left as f32 + slot / 2.0 + k * slot;
                    for k in 0..3 {
                        c.theme_symbol(k, cx(k as f32), cy, s(14) as f32, p.subtext, p.track);
                    }
                    let knob = KNOB.with(|k| k.get());
                    c.fill_circle(cx(knob), cy, s(11) as f32, p.accent);
                    c.theme_symbol(knob.round() as usize, cx(knob), cy, s(14) as f32, p.accent_text, p.accent);
                });
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            if HOT_BUTTON.with(|b| b.replace(hwnd.0 as isize)) != hwnd.0 as isize {
                track_leave(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_MOUSELEAVE => {
            HOT_BUTTON.with(|b| b.set(0));
            unsafe {
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            let pt = mouse_xy(lp);
            let mut rc = RECT::default();
            unsafe {
                let _ = GetClientRect(hwnd, &mut rc);
            }
            let track = toggle_track(&rc);
            let next = if pt.x >= track.left {
                ((pt.x - track.left) / s(28)).clamp(0, 2) as usize
            } else {
                (theme::mode().index() + 1) % 3 // a click on the word steps to the next mode
            };
            if next != theme::mode().index() {
                pick_theme(Mode::from_index(next));
            }
            LRESULT(0)
        }
        WM_TIMER if wp.0 == TIMER_KNOB => {
            let target = theme::mode().index() as f32;
            let done = KNOB.with(|k| {
                let now = k.get();
                let step = (target - now).clamp(-0.2, 0.2);
                k.set(if (target - now).abs() < 0.2 { target } else { now + step });
                k.get() == target
            });
            unsafe {
                if done {
                    let _ = KillTimer(hwnd, TIMER_KNOB);
                }
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// Hover tracking for the owner-drawn buttons.
pub(super) unsafe extern "system" fn button_hover_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    match msg {
        WM_MOUSEMOVE => {
            if HOT_BUTTON.with(|b| b.replace(hwnd.0 as isize)) != hwnd.0 as isize {
                track_leave(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
        }
        WM_MOUSELEAVE => {
            HOT_BUTTON.with(|b| {
                if b.get() == hwnd.0 as isize {
                    b.set(0)
                }
            });
            unsafe {
                let _ = InvalidateRect(hwnd, None, false);
            }
        }
        // Owner-drawn buttons turn a quick second click into a double-click and
        // drop it. Treat it as a click.
        WM_LBUTTONDBLCLK => return unsafe { DefSubclassProc(hwnd, WM_LBUTTONDOWN, wp, lp) },
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

pub(super) fn draw_button(di: &DRAWITEMSTRUCT) {
    let p = pal();
    let hs = h();
    let (hwnd, dc, rc) = (di.hwndItem, di.hDC, di.rcItem);
    let state = di.itemState.0;
    let pressed = state & ODS_SELECTED.0 != 0;
    let disabled = state & ODS_DISABLED.0 != 0;
    let focus = state & ODS_FOCUS.0 != 0 && state & ODS_NOFOCUSRECT.0 == 0;
    let hot = HOT_BUTTON.with(|b| b.get()) == hwnd.0 as isize;
    let text = get_text(hwnd);
    unsafe {
        FillRect(dc, &rc, hs.bg_brush);
        let c = Canvas::new(dc);
        let fill = if disabled {
            p.bg
        } else if pressed {
            p.pressed
        } else if hot {
            p.hover
        } else {
            p.surface
        };
        let r = s(6) as f32;
        c.fill_round(&rc, r, fill);
        c.stroke_round(&rc, r, if focus { p.accent } else { p.border }, s(1) as f32);
        let color = if disabled { p.subtext } else { p.text };
        if hwnd == hs.freeze {
            let frozen = with_app(|a| a.frozen).unwrap_or(false);
            let size = s(14);
            let bx = rc.left + s(10);
            let by = (rc.top + rc.bottom - size) / 2;
            let bx_rc = RECT { left: bx, top: by, right: bx + size, bottom: by + size };
            if frozen {
                c.fill_round(&bx_rc, s(3) as f32, p.accent);
                let (x, y, z) = (bx as f32, by as f32, size as f32);
                let w = s(2) as f32;
                c.line(x + z * 0.24, y + z * 0.52, x + z * 0.44, y + z * 0.72, p.accent_text, w);
                c.line(x + z * 0.44, y + z * 0.72, x + z * 0.78, y + z * 0.30, p.accent_text, w);
            } else {
                c.stroke_round(&bx_rc, s(3) as f32, p.subtext, s(1) as f32);
            }
            drop(c);
            let t = RECT { left: bx + size + s(8), ..rc };
            draw_text(dc, &text, &t, color, DT_LEFT);
        } else {
            drop(c);
            draw_text(dc, &text, &rc, color, DT_CENTER);
        }
    }
}

/// Reads the theme setting and repaints every part of the window in its colours.
pub(super) fn apply_theme() {
    let p = theme::palette();
    PAL.with(|c| c.set(p));
    let mut hs = h();
    if hs.hwnd.is_invalid() {
        return;
    }
    theme::set_app_dark(p.dark);
    theme::style_title_bar(hs.hwnd, &p);
    unsafe {
        for b in [hs.bg_brush, hs.surface_brush, hs.banner_brush] {
            if !b.is_invalid() {
                let _ = DeleteObject(b);
            }
        }
        hs.bg_brush = CreateSolidBrush(cref(p.bg));
        hs.surface_brush = CreateSolidBrush(cref(p.surface));
        hs.banner_brush = CreateSolidBrush(cref(p.banner_bg));
        H.with(|c| c.set(hs));

        send(hs.list, LVM_SETBKCOLOR, 0, cref(p.surface).0 as isize);
        send(hs.list, LVM_SETTEXTBKCOLOR, 0, cref(p.surface).0 as isize);
        send(hs.list, LVM_SETTEXTCOLOR, 0, cref(p.text).0 as isize);
        theme::style_control(hs.list, p.dark, w!("DarkMode_Explorer"), w!("Explorer"));
        let header = HWND(send(hs.list, LVM_GETHEADER, 0, 0).0 as *mut _);
        theme::style_control(header, p.dark, w!("DarkMode_ItemsView"), w!("ItemsView"));
        theme::style_control(hs.search, p.dark, w!("DarkMode_CFD"), w!("Explorer"));
        // The list makes its tick boxes when the style turns on, in the colours of
        // that moment. Turn it off and on so they match.
        let cb = LVS_EX_CHECKBOXES as usize;
        send(hs.list, LVM_SETEXTENDEDLISTVIEWSTYLE, cb, 0);
        send(hs.list, LVM_SETEXTENDEDLISTVIEWSTYLE, cb, cb as isize);
        send(hs.list, LVM_SETCALLBACKMASK, LVIS_STATEIMAGEMASK.0 as usize, 0);
        let _ = RedrawWindow(hs.hwnd, None, None, RDW_ERASE | RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN);
    }
}
