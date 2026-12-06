// The Block-Off window, built from standard Windows controls.
//
// Re-entrancy: Windows calls back into `wndproc` while a message box is open or
// while the list asks for row text. So:
//  - DISPLAY holds the precomputed row text. Only the list's paint callbacks read it.
//  - APP holds everything else. Code borrows it in short steps and never keeps the
//    borrow while it opens a dialog or sends a message to a control.
//
// This file holds startup, the constants and the window procedure. The rest:
//   state.rs       App, window handles, shared slots, small helpers
//   layout.rs      creating the controls and placing them
//   list.rs        the list: columns, rows, sorting, row colours
//   paint.rs       tab bar, theme switch, buttons, applying the theme
//   actions.rs     what clicks and menus do
//   background.rs  loader, live monitor and network tool threads
//   selftest.rs    the --selftest report and window pictures
// Each part says `use super::*`, so they all see the same names.
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows::Win32::Graphics::Gdi::{
    AddFontMemResourceEx, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, BitBlt, CreateCompatibleBitmap,
    CreateCompatibleDC, CreateFontIndirectW, CreateSolidBrush, DIB_RGB_COLORS, DRAW_TEXT_FORMAT, DT_CENTER, DT_LEFT,
    DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, GetDC,
    GetDIBits, GetTextExtentPoint32W, HBRUSH, HDC, HFONT, InvalidateRect, LOGFONTW, PAINTSTRUCT, RDW_ALLCHILDREN,
    RDW_ERASE, RDW_FRAME, RDW_INVALIDATE, RDW_UPDATENOW, RedrawWindow, ReleaseDC, SRCCOPY, SelectObject, SetBkColor,
    SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::Controls::*;
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, IsWindowEnabled, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_SPACE,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, PWSTR, w};

use crate::catalog::{self, Item};
use crate::fw::{self, ManagedRule, RuleSpec, SpecKind};
use crate::icons::{self, Icons, Raw};
use crate::live::{LiveMonitor, LiveRow};
use crate::nettools::{self, Tool};
use crate::profile::{self, Entry};
use crate::theme::{self, Canvas, Mode, Palette, cref};
use crate::{log, util, whatis};
use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};

mod state;
use state::*;
mod layout;
use layout::*;
mod paint;
use paint::*;
mod list;
use list::*;
mod background;
use background::*;
mod actions;
use actions::*;
mod selftest;
use selftest::*;

pub struct SelfTest {
    pub log: PathBuf,
    pub seconds: u32,
    pub throw: bool,
    /// Save pictures of the window (several tabs, light and dark) next to the log.
    pub shot: bool,
    /// Start in this theme instead of the saved one, and don't save changes.
    pub theme: Option<Mode>,
}

static FONT_REGULAR: &[u8] = include_bytes!("../../Assets/fonts/AtkinsonHyperlegible-Regular.ttf");
static FONT_BOLD: &[u8] = include_bytes!("../../Assets/fonts/AtkinsonHyperlegible-Bold.ttf");
const FONT_FACE: &str = "Atkinson Hyperlegible";

const IDC_SEARCH: i32 = 101;
const IDC_REFRESH: i32 = 102;
const IDC_ADD: i32 = 103;
const IDC_RESTORE: i32 = 104;
const IDC_LOGS: i32 = 105;
const IDC_FREEZE: i32 = 106;
const IDC_TAB: i32 = 107;
const IDC_LIST: i32 = 108;
const IDC_TOOLS: i32 = 109;
const IDC_PROFILES: i32 = 110;

// Menu commands.
const IDM_FLUSH_DNS: u32 = 201;
const IDM_RENEW_IP: u32 = 202;
const IDM_RESET_FW: u32 = 203;
const IDM_EXPORT: u32 = 211;
const IDM_IMPORT: u32 = 212;
const IDM_WHAT: u32 = 221;
const IDM_SEARCH: u32 = 222;
const IDM_VIRUSTOTAL: u32 = 223;
const IDM_FOLDER: u32 = 224;
const IDM_TOGGLE: u32 = 225;

const WM_APP_LOADED: u32 = WM_APP + 1;
const WM_APP_LIVE: u32 = WM_APP + 2;
const WM_APP_TOOL: u32 = WM_APP + 3;
const SEL_FOCUS: LIST_VIEW_ITEM_STATE_FLAGS = LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0);
const TIMER_SELFTEST: usize = 1;
const TIMER_THROW: usize = 2;

const TITLE: &str = "Block-Off";
const TAGLINE: &str = "Internet on/off for each app";
const HELP: &str = "Untick the box next to a name to cut its internet, and tick it to allow it again. Each block is one Windows Firewall rule.\r\n\
                    Don't know what something is? Double-click it, or right-click it for more.";

// Tabs, in display order.
const T_LIVE: usize = 0;
const T_APPS: usize = 1;
const T_STORE: usize = 2;
const T_FEATURES: usize = 3;
const T_SERVICES: usize = 4;
const T_WINPROGS: usize = 5;
const T_BLOCKED: usize = 6;
const TAB_COUNT: usize = 7;
const TAB_NAMES: [&str; TAB_COUNT] =
    ["Live", "Apps", "Store apps", "Windows features", "Windows services", "Windows programs", "Blocked now"];

// Column 0 holds the box, the icon and the name. "Internet" says Allowed or Blocked.
const LIST_COLS: [(&str, i32); 4] = [("Name", 360), ("Internet", 100), ("Details", 420), ("Notes", 330)];
const LIVE_COLS: [(&str, i32); 8] = [
    ("Program", 330),
    ("Internet", 90),
    ("Download", 90),
    ("Upload", 90),
    ("Total down", 90),
    ("Total up", 90),
    ("Connections", 95),
    ("Talking to", 330),
];
/// Live columns that hold numbers: right-aligned, and sorted largest first.
const LIVE_NUMERIC: std::ops::RangeInclusive<i32> = 2..=6;

// ---------------- startup ----------------

pub fn run(selftest: Option<SelfTest>) -> i32 {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class = w!("BlockOffMain");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: hinst.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: HBRUSH::default(), // WM_ERASEBKGND paints the theme colour
            lpszClassName: class,
            hIcon: app_icon(GetSystemMetrics(SM_CXICON)),
            hIconSm: app_icon(GetSystemMetrics(SM_CXSMICON)),
            ..Default::default()
        };
        RegisterClassExW(&wc);
        for (name, proc_) in [
            (w!("BlockOffTabs"), tabs_proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT),
            (w!("BlockOffTheme"), toggle_proc),
        ] {
            let c = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(proc_),
                hInstance: hinst.into(),
                hCursor: LoadCursorW(None, IDC_HAND).unwrap_or_default(),
                lpszClassName: name,
                ..Default::default()
            };
            RegisterClassExW(&c);
        }
        theme::gdiplus_start();
        let forced = selftest.as_ref().and_then(|t| t.theme);
        theme::set_mode(forced.unwrap_or_else(theme::load_saved));
        KNOB.with(|k| k.set(theme::mode().index() as f32));

        APP.with(|a| {
            *a.borrow_mut() = Some(App {
                lists: (0..TAB_COUNT).map(|_| Vec::new()).collect(),
                live_all: Vec::new(),
                live_view: Vec::new(),
                view: Vec::new(),
                blocked: HashSet::new(),
                managed: Vec::new(),
                families: HashMap::new(),
                tool_running: false,
                cur: T_LIVE,
                sort: [(-1, false); TAB_COUNT],
                busy: true,
                banner: None,
                status: "Loading apps, Store apps and Windows services...".into(),
                live_info: "Starting live monitor...".into(),
                frozen: false,
                selftest,
                selftest_errors: Vec::new(),
            })
        });

        let title = wstr(&format!("{TITLE}: {TAGLINE}"));
        let hwnd = match CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class,
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            (1240 * GetDpiForSystem().max(96) / 96) as i32,
            (760 * GetDpiForSystem().max(96) / 96) as i32,
            None,
            None,
            hinst,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                log::error("Creating the main window", &e.to_string());
                return 2;
            }
        };
        create_controls(hwnd);
        let _ = ShowWindow(hwnd, SW_SHOW);
        layout();
        apply_ui();

        start_loading(hwnd);
        start_live(hwnd);

        if let Some(Some((secs, throw))) = with_app(|a| a.selftest.as_ref().map(|t| (t.seconds, t.throw))) {
            SetTimer(hwnd, TIMER_SELFTEST, secs.max(1) * 1000, None);
            if throw {
                SetTimer(hwnd, TIMER_THROW, 3000, None);
            }
        }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if IsDialogMessageW(hwnd, &msg).as_bool() {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let errors = with_app(|a| a.selftest_errors.len()).unwrap_or(0);
        // WM_DESTROY stops it already. This covers any other way out of the loop.
        stop_monitor();
        if errors > 0 { 3 } else { 0 }
    }
}

// ---------------- window procedure ----------------

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // The list's paint callbacks run often and must not touch APP.
    if msg == WM_NOTIFY
        && let Some(r) = unsafe { paint_notify(lp) }
    {
        return r;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe { handle(hwnd, msg, wp, lp) }));
    match result {
        Ok(Some(r)) => r,
        Ok(None) => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
        Err(_) => {
            // The panic hook already wrote the details to the log.
            let in_selftest = with_app(|a| {
                if a.selftest.is_some() {
                    a.selftest_errors.push(format!("panic while handling message 0x{msg:04x} (see log)"));
                    true
                } else {
                    false
                }
            });
            if in_selftest != Some(true) {
                let path = log::current_file();
                message(
                    hwnd,
                    &format!(
                        "Block-Off hit a problem and skipped one step.\n\nCheck the Blocked now tab to see which rules are in place.\n\nBlock-Off saved the details to:\n{}",
                        path.display()
                    ),
                    "Block-Off",
                    MB_OK | MB_ICONWARNING,
                );
            }
            LRESULT(0)
        }
    }
}

unsafe fn handle(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
    match msg {
        WM_SIZE => {
            layout();
            Some(LRESULT(0))
        }
        WM_GETMINMAXINFO => {
            let mm = unsafe { &mut *(lp.0 as *mut MINMAXINFO) };
            mm.ptMinTrackSize = POINT { x: s(1000), y: s(480) };
            Some(LRESULT(0))
        }
        WM_CTLCOLORSTATIC => {
            let hs = h();
            let p = pal();
            let hdc = HDC(wp.0 as *mut _);
            let ctl = HWND(lp.0 as *mut _);
            unsafe {
                if ctl == hs.banner {
                    SetBkColor(hdc, cref(p.banner_bg));
                    SetTextColor(hdc, cref(p.banner_text));
                    return Some(LRESULT(hs.banner_brush.0 as isize));
                }
                SetBkMode(hdc, TRANSPARENT);
                SetBkColor(hdc, cref(p.bg));
                let color = if ctl == hs.title {
                    p.title
                } else if ctl == hs.help || ctl == hs.status || ctl == hs.live_info || ctl == hs.version {
                    p.subtext
                } else {
                    p.text
                };
                SetTextColor(hdc, cref(color));
                Some(LRESULT(hs.bg_brush.0 as isize))
            }
        }
        WM_CTLCOLOREDIT => {
            let hs = h();
            let p = pal();
            let hdc = HDC(wp.0 as *mut _);
            unsafe {
                SetBkColor(hdc, cref(p.surface));
                SetTextColor(hdc, cref(p.text));
            }
            Some(LRESULT(hs.surface_brush.0 as isize))
        }
        WM_ERASEBKGND => {
            let hdc = HDC(wp.0 as *mut _);
            unsafe {
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                FillRect(hdc, &rc, h().bg_brush);
            }
            Some(LRESULT(1))
        }
        WM_DRAWITEM => {
            let di = unsafe { &*(lp.0 as *const DRAWITEMSTRUCT) };
            draw_button(di);
            Some(LRESULT(1))
        }
        WM_SETTINGCHANGE => {
            if theme::mode() == Mode::System && lp.0 != 0 {
                let area = unsafe { PCWSTR(lp.0 as *const u16).to_string() }.unwrap_or_default();
                if area == "ImmersiveColorSet" {
                    apply_theme();
                }
            }
            None
        }
        WM_COMMAND => {
            let id = (wp.0 & 0xFFFF) as i32;
            let code = ((wp.0 >> 16) & 0xFFFF) as u32;
            match (id, code) {
                (IDC_SEARCH, EN_CHANGE) => apply_ui(),
                (IDC_REFRESH, BN_CLICKED) => start_loading(hwnd),
                (IDC_ADD, BN_CLICKED) => block_program_from_file(),
                (IDC_RESTORE, BN_CLICKED) => restore_all(),
                (IDC_LOGS, BN_CLICKED) => log::open_folder(),
                (IDC_TOOLS, BN_CLICKED) => tools_menu(),
                (IDC_PROFILES, BN_CLICKED) => profiles_menu(),
                (IDC_TAB, _) => switch_tab(),
                (IDC_FREEZE, BN_CLICKED) => {
                    let checked = with_app(|a| {
                        a.frozen = !a.frozen;
                        a.frozen
                    })
                    .unwrap_or(false);
                    unsafe {
                        let _ = InvalidateRect(h().freeze, None, false);
                    }
                    if !checked {
                        on_live();
                        apply_ui();
                    }
                }
                _ => return None,
            }
            Some(LRESULT(0))
        }
        WM_NOTIFY => {
            let hdr = unsafe { &*(lp.0 as *const NMHDR) };
            let hs = h();
            if hdr.hwndFrom != hs.list {
                return None;
            }
            match hdr.code {
                NM_CLICK => {
                    let ia = unsafe { &*(lp.0 as *const NMITEMACTIVATE) };
                    let mut hit = LVHITTESTINFO { pt: ia.ptAction, ..Default::default() };
                    let idx = send(hs.list, LVM_HITTEST, 0, &mut hit as *mut _ as isize).0;
                    if idx >= 0 && (hit.flags & LVHT_ONITEMSTATEICON).0 != 0 {
                        toggle(idx as usize);
                    }
                    Some(LRESULT(0))
                }
                NM_DBLCLK | NM_RCLICK => {
                    let ia = unsafe { &*(lp.0 as *const NMITEMACTIVATE) };
                    let mut hit = LVHITTESTINFO { pt: ia.ptAction, ..Default::default() };
                    let idx = send(hs.list, LVM_HITTEST, 0, &mut hit as *mut _ as isize).0;
                    // A double-click on the box itself is two clicks on the box, not a question.
                    if idx >= 0 && (hit.flags & LVHT_ONITEMSTATEICON).0 == 0 {
                        if hdr.code == NM_DBLCLK { what_is(idx as usize) } else { row_menu(idx as usize) }
                    }
                    Some(LRESULT(0))
                }
                LVN_KEYDOWN => {
                    let kd = unsafe { &*(lp.0 as *const NMLVKEYDOWN) };
                    if kd.wVKey == VK_SPACE.0 {
                        let sel = send(hs.list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as isize).0;
                        if sel >= 0 {
                            toggle(sel as usize);
                        }
                    }
                    Some(LRESULT(0))
                }
                LVN_COLUMNCLICK => {
                    let nl = unsafe { &*(lp.0 as *const NMLISTVIEW) };
                    sort_by(nl.iSubItem);
                    Some(LRESULT(0))
                }
                _ => None,
            }
        }
        WM_APP_LOADED => {
            on_loaded();
            Some(LRESULT(0))
        }
        WM_APP_LIVE => {
            on_live();
            Some(LRESULT(0))
        }
        WM_APP_TOOL => {
            on_tool_result();
            Some(LRESULT(0))
        }
        WM_TIMER => {
            match wp.0 {
                TIMER_THROW => {
                    unsafe {
                        let _ = KillTimer(hwnd, TIMER_THROW);
                    }
                    panic!("Self-test error raised on purpose");
                }
                TIMER_SELFTEST => {
                    unsafe {
                        let _ = KillTimer(hwnd, TIMER_SELFTEST);
                    }
                    let report = selftest_report();
                    if let Some(Some((path, shot))) = with_app(|a| a.selftest.as_ref().map(|t| (t.log.clone(), t.shot)))
                    {
                        let text = format!("admin={}\r\n{}", util::is_admin(), report);
                        let _ = std::fs::write(&path, text);
                        if shot {
                            save_window_pictures(hwnd, &path);
                        }
                    }
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                }
                _ => return None,
            }
            Some(LRESULT(0))
        }
        WM_DESTROY => {
            stop_monitor();
            unsafe { PostQuitMessage(0) };
            Some(LRESULT(0))
        }
        // Signing out or shutting down: Windows ends Block-Off after this message
        // without running the rest of the message loop.
        WM_ENDSESSION => {
            if wp.0 != 0 {
                stop_monitor();
            }
            Some(LRESULT(0))
        }
        _ => None,
    }
}

#[cfg(test)]
mod version_tests {
    #[test]
    fn version_label_matches_cargo_toml() {
        let label = super::version_label();
        assert!(label.starts_with(&format!("version {}.", env!("CARGO_PKG_VERSION_MAJOR"))));
        let pre = env!("CARGO_PKG_VERSION_PRE");
        assert_eq!(label.ends_with(&format!("({pre})")), !pre.is_empty());
        assert!(!label.contains('-'));
    }
}
