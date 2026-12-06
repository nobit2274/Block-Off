// The Block-Off window, built from standard Windows controls.
//
// Re-entrancy: Windows calls back into `wndproc` while a message box is open or
// while the list asks for row text. So:
//  - DISPLAY holds the precomputed row text. Only the list's paint callbacks read it.
//  - APP holds everything else. Code borrows it in short steps and never keeps the
//    borrow while it opens a dialog or sends a message to a control.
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

pub struct SelfTest {
    pub log: PathBuf,
    pub seconds: u32,
    pub throw: bool,
    /// Save pictures of the window (several tabs, light and dark) next to the log.
    pub shot: bool,
    /// Start in this theme instead of the saved one, and don't save changes.
    pub theme: Option<Mode>,
}

static FONT_REGULAR: &[u8] = include_bytes!("../Assets/fonts/AtkinsonHyperlegible-Regular.ttf");
static FONT_BOLD: &[u8] = include_bytes!("../Assets/fonts/AtkinsonHyperlegible-Bold.ttf");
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
    ("Program", 330), ("Internet", 90), ("Download", 90), ("Upload", 90), ("Total down", 90), ("Total up", 90),
    ("Connections", 95), ("Talking to", 330),
];
/// Live columns that hold numbers: right-aligned, and sorted largest first.
const LIVE_NUMERIC: std::ops::RangeInclusive<i32> = 2..=6;

#[derive(Clone, Copy, Default)]
struct Handles {
    hwnd: HWND,
    logo: HWND,
    title: HWND,
    tools: HWND,
    profiles: HWND,
    help: HWND,
    banner: HWND,
    search_label: HWND,
    search: HWND,
    refresh: HWND,
    add: HWND,
    restore: HWND,
    logs: HWND,
    tab: HWND,
    list: HWND,
    live_info: HWND,
    freeze: HWND,
    status: HWND,
    toggle: HWND,
    version: HWND,
    font: HFONT,
    title_font: HFONT,
    bg_brush: HBRUSH,
    surface_brush: HBRUSH,
    banner_brush: HBRUSH,
    dpi: u32,
}

/// The custom tab bar's state.
#[derive(Default)]
struct TabState {
    titles: Vec<String>,
    sel: usize,
    hot: Option<usize>,
    rects: Vec<RECT>,
}

const IDC_THEME: i32 = 111;
/// Width of the theme switch, label included, at 100% scaling.
const TOGGLE_W: i32 = 160;
const TIMER_KNOB: usize = 1;

#[derive(Default)]
struct DisplayRow {
    cells: Vec<Vec<u16>>,
    checked: bool,
    red: bool,
    /// Position in the image list of the icon shown before the name.
    image: i32,
}

#[derive(Default)]
struct Display {
    rows: Vec<DisplayRow>,
}

struct Loaded {
    lists: Vec<Vec<Item>>, // indexed by tab; Live and Blocked stay empty here
    managed: Result<Vec<ManagedRule>, String>,
    fw_problem: Option<String>,
    /// Lower-case package SID -> package family name.
    families: HashMap<String, String>,
    icons: Vec<(String, Raw)>,
}

/// What a Network tools command reported, handed from its thread to the window.
struct ToolResult {
    tool: Tool,
    outcome: Result<String, String>,
    /// For a firewall reset: the backup file.
    backup: Option<PathBuf>,
    /// For a firewall reset: the blocks Block-Off had before, to put back.
    previous: Vec<Entry>,
}

#[derive(Clone)]
enum RowRef {
    Item(usize),
    Live(usize),
}

struct App {
    lists: Vec<Vec<Item>>,
    live_all: Vec<LiveRow>,
    live_view: Vec<LiveRow>,
    view: Vec<RowRef>,
    blocked: HashSet<String>,
    managed: Vec<ManagedRule>,
    families: HashMap<String, String>,
    tool_running: bool,
    cur: usize,
    sort: [(i32, bool); TAB_COUNT],
    busy: bool,
    banner: Option<String>,
    status: String,
    live_info: String,
    frozen: bool,
    monitor: Option<LiveMonitor>,
    selftest: Option<SelfTest>,
    selftest_errors: Vec<String>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    static DISPLAY: RefCell<Display> = RefCell::new(Display::default());
    static H: Cell<Handles> = Cell::new(Handles::default());
    static ICONS: RefCell<Option<Icons>> = const { RefCell::new(None) };
    static TABS: RefCell<TabState> = RefCell::new(TabState::default());
    static PAL: Cell<Palette> = const { Cell::new(theme::LIGHT) };
    /// The button under the mouse, for hover colours.
    static HOT_BUTTON: Cell<isize> = const { Cell::new(0) };
    /// Where the theme switch's knob is drawn: 0.0 Light, 1.0 System, 2.0 Dark.
    static KNOB: Cell<f32> = const { Cell::new(1.0) };
}

fn pal() -> Palette {
    PAL.with(|p| p.get())
}

static LOADED: Mutex<Option<Loaded>> = Mutex::new(None);
static TOOL_RESULT: Mutex<Option<ToolResult>> = Mutex::new(None);

/// Position of the icon for `key` in the list's image list.
fn icon_index(key: &str, fallback: &str) -> i32 {
    ICONS.with(|i| i.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(|ic| ic.index(key, fallback))).unwrap_or(-1))
}
static LIVE_SNAP: Mutex<Option<Vec<LiveRow>>> = Mutex::new(None);

fn h() -> Handles {
    H.with(|c| c.get())
}

/// Runs `f` on the app state, or returns None if another handler holds it right now.
fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| match a.try_borrow_mut() {
        Ok(mut g) => g.as_mut().map(f),
        Err(_) => None,
    })
}

fn wstr(s: &str) -> Vec<u16> {
    util::wide(s)
}

fn s(px: i32) -> i32 {
    (px as f32 * h().dpi.max(96) as f32 / 96.0).round() as i32
}

fn send(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> LRESULT {
    unsafe { SendMessageW(hwnd, msg, WPARAM(wp), LPARAM(lp)) }
}

fn set_text(hwnd: HWND, text: &str) {
    let w = wstr(text);
    unsafe {
        let _ = SetWindowTextW(hwnd, PCWSTR(w.as_ptr()));
    }
}

fn get_text(hwnd: HWND) -> String {
    let mut buf = vec![0u16; 512];
    let n = unsafe { GetWindowTextW(hwnd, &mut buf) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

fn message(owner: HWND, text: &str, caption: &str, style: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    let t = wstr(text);
    let c = wstr(caption);
    unsafe { MessageBoxW(owner, PCWSTR(t.as_ptr()), PCWSTR(c.as_ptr()), style) }
}

fn format_bytes(b: u64) -> String {
    let b = b as f64;
    if b < 1024.0 {
        format!("{} B", b as u64)
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", b / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Logs the error, then tells you where the details went and offers to open the folder.
fn show_error(owner: HWND, headline: &str, details: &str) {
    let path = log::error(headline, details);
    let where_ = match &path {
        Some(p) => format!("Block-Off saved the details to:\n{}\n\nOpen the log folder now?", p.display()),
        None => "Block-Off couldn't write a log file either.".to_string(),
    };
    let text = format!("{headline}:\n\n{details}\n\nCheck the Blocked now tab to see which rules are in place.\n\n{where_}");
    let style = if path.is_some() { MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 } else { MB_OK | MB_ICONWARNING };
    if message(owner, &text, "Block-Off", style) == IDYES {
        log::open_folder();
    }
}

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
                monitor: None,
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
        APP.with(|a| {
            if let Ok(mut g) = a.try_borrow_mut() {
                if let Some(app) = g.as_mut() {
                    if let Some(mut m) = app.monitor.take() {
                        m.stop();
                    }
                }
            }
        });
        if errors > 0 { 3 } else { 0 }
    }
}

/// The Block-Off logo from the exe's resources (ID 1) at the given size, or the
/// standard Windows app icon if the exe has none.
fn app_icon(size: i32) -> HICON {
    unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        match LoadImageW(hinst, PCWSTR(1 as *const u16), IMAGE_ICON, size, size, LR_DEFAULTCOLOR) {
            Ok(h) if !h.is_invalid() => HICON(h.0),
            _ => LoadIconW(None, IDI_APPLICATION).unwrap_or_default(),
        }
    }
}

/// Loads the bundled Atkinson Hyperlegible font for this process only. Windows
/// doesn't install it, and other apps don't see it.
fn load_fonts() {
    for data in [FONT_REGULAR, FONT_BOLD] {
        let mut n = 0u32;
        let h: HANDLE = unsafe { AddFontMemResourceEx(data.as_ptr() as *const _, data.len() as u32, None, &mut n) };
        if h.is_invalid() || n == 0 {
            log::error_once("Loading the Atkinson Hyperlegible font", "AddFontMemResourceEx failed; Windows uses its own font instead.");
        }
    }
}

fn make_font(base: &LOGFONTW, height: i32, weight: i32) -> HFONT {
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
fn version_label() -> String {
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

unsafe fn child(parent: HWND, class: PCWSTR, text: &str, style: u32, id: i32) -> HWND {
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

fn create_controls(hwnd: HWND) {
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
        let mut ncm = NONCLIENTMETRICSW { cbSize: std::mem::size_of::<NONCLIENTMETRICSW>() as u32, ..Default::default() };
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
            hs.help, hs.banner, hs.search_label, hs.search, hs.refresh, hs.add, hs.restore, hs.tools, hs.profiles, hs.logs,
            hs.tab, hs.list, hs.live_info, hs.freeze, hs.status, hs.version,
        ] {
            send(c, WM_SETFONT, font.0 as usize, 1);
        }
        send(hs.title, WM_SETFONT, title_font.0 as usize, 1);
        hs.font = font;
        hs.title_font = title_font;
        ICONS.with(|i| {
            let icons = Icons::new();
            send(hs.list, LVM_SETIMAGELIST, LVSIL_SMALL as usize, icons.list.0 as isize);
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

fn set_columns(tab: usize) {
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

fn layout() {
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
        for (c, cw) in [(hs.refresh, 80), (hs.add, 140), (hs.restore, 100), (hs.tools, 130), (hs.profiles, 100), (hs.logs, 95)] {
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

// ---------------- background work ----------------

fn start_loading(hwnd: HWND) {
    with_app(|a| {
        a.busy = true;
        a.status = "Loading apps, Store apps and Windows services...".into();
    });
    apply_ui();
    let hwnd_raw = hwnd.0 as isize;
    let _ = std::thread::Builder::new().name("loader".into()).spawn(move || {
        unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_APARTMENTTHREADED);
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
                        if seen.insert(key.clone()) {
                            if let Some(raw) = icons::file_icon(&s.value) {
                                icons.push((key, raw));
                            }
                        }
                    }
                }
            }
        }
        for (family, bmp) in icons::store_logos(icons::small_size()) {
            icons.push((icons::package_key(&family), Raw::Bitmap(bmp)));
        }
        *LOADED.lock().unwrap_or_else(|p| p.into_inner()) = Some(Loaded { lists, managed, fw_problem, families, icons });
        unsafe {
            let _ = PostMessageW(HWND(hwnd_raw as *mut _), WM_APP_LOADED, WPARAM(0), LPARAM(0));
        }
    });
}

fn start_live(hwnd: HWND) {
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
    with_app(|a| {
        a.live_info = info;
        a.monitor = Some(mon);
    });
}

// ---------------- state ----------------

impl App {
    fn set_managed(&mut self, rules: Vec<ManagedRule>) {
        self.blocked = rules.iter().map(|m| m.key.to_lowercase()).collect();
        // Rebuild "Blocked now" from the firewall itself, so it also shows blocks
        // whose app no longer appears in the other lists.
        let mut known: HashMap<String, String> = HashMap::new();
        for t in [T_APPS, T_STORE, T_FEATURES, T_SERVICES, T_WINPROGS] {
            for it in &self.lists[t] {
                if it.specs.len() == 1 {
                    known.entry(it.specs[0].key_lc()).or_insert_with(|| it.name.clone());
                }
            }
        }
        let mut groups: Vec<(String, Vec<&ManagedRule>)> = Vec::new();
        for r in &rules {
            let k = r.key.to_lowercase();
            match groups.iter_mut().find(|g| g.0 == k) {
                Some(g) => g.1.push(r),
                None => groups.push((k, vec![r])),
            }
        }
        let mut list = Vec::new();
        for (k, rs) in groups {
            let Some(spec) = RuleSpec::from_key(&rs[0].key) else { continue };
            let name = known.get(&k).cloned().unwrap_or_else(|| rs[0].display.clone());
            let mut it = Item::new(name, spec.describe());
            it.note = if rs.len() == 1 { "1 firewall rule".into() } else { format!("{} firewall rules", rs.len()) };
            it.specs.push(spec);
            list.push(it);
        }
        list.sort_by_cached_key(|i| i.name.to_lowercase());
        self.lists[T_BLOCKED] = list;
        self.managed = rules;
        let keys: HashSet<String> = self.managed.iter().map(|m| m.key.to_lowercase()).collect();
        self.status = if self.managed.is_empty() {
            "Block-Off has no firewall rules right now. All your apps have their normal internet access.".into()
        } else {
            format!("Block-Off has {} firewall rule(s) in place, blocking {} item(s).", self.managed.len(), keys.len())
        };
    }

    /// Lower-case rule key -> the name the Blocked now tab shows for it.
    fn names(&self) -> HashMap<String, String> {
        self.lists[T_BLOCKED]
            .iter()
            .filter(|i| i.specs.len() == 1)
            .map(|i| (i.specs[0].key_lc(), i.name.clone()))
            .collect()
    }

    fn reload_managed(&mut self) -> Option<String> {
        match fw::list_managed() {
            Ok(r) => {
                self.set_managed(r);
                None
            }
            Err(e) => Some(e.message().to_string()),
        }
    }

    fn merge_live(&mut self, snap: Vec<LiveRow>) {
        // Keep blocked programs on the list after they go quiet, so you can unblock them here.
        let keys: HashSet<String> = snap.iter().map(|r| r.key.clone()).collect();
        let mut all = snap;
        for old in &self.live_all {
            if keys.contains(&old.key) {
                continue;
            }
            let is_blocked = old.item.as_ref().map(|i| i.blocked_count(&self.blocked) > 0).unwrap_or(false);
            if is_blocked {
                let mut r = old.clone();
                r.rate_down = 0;
                r.rate_up = 0;
                all.push(r);
            }
        }
        self.live_all = all;
    }

    fn item_for(&self, r: &RowRef) -> Option<Item> {
        match r {
            RowRef::Item(i) => self.lists[self.cur].get(*i).cloned(),
            RowRef::Live(i) => self.live_view.get(*i).and_then(|l| l.item.clone()),
        }
    }

    fn row_key(&self, r: &RowRef) -> String {
        match r {
            RowRef::Item(i) => self.lists[self.cur].get(*i).map(|x| format!("{}|{}", x.name, x.detail)).unwrap_or_default(),
            RowRef::Live(i) => self.live_view.get(*i).map(|x| x.key.clone()).unwrap_or_default(),
        }
    }

    /// The icon for a row: the program's own icon, the Store app's logo, or a
    /// Windows stock icon for services and feature groups.
    fn icon_of(&self, it: &Item) -> i32 {
        if self.cur == T_FEATURES || it.specs.len() != 1 {
            return icon_index(icons::SHIELD, icons::SHIELD);
        }
        let s = &it.specs[0];
        match s.kind {
            SpecKind::Program if util::eq_ic(&s.value, "System") => icon_index(icons::PC, icons::APP),
            SpecKind::Program => icon_index(&icons::file_key(&s.value), icons::APP),
            SpecKind::Service => icon_index(icons::GEAR, icons::APP),
            SpecKind::Package => match self.families.get(&s.value.to_lowercase()) {
                Some(f) => icon_index(&icons::package_key(f), icons::APP),
                None => icon_index(icons::APP, icons::APP),
            },
        }
    }

    fn live_icon(&self, r: &LiveRow) -> i32 {
        match &r.item {
            Some(it) if it.specs.iter().all(|s| s.kind == SpecKind::Service) => icon_index(icons::GEAR, icons::APP),
            Some(it) => self.icon_of(it),
            None if r.path.contains('\\') => icon_index(&icons::file_key(&r.path), icons::APP),
            None => icon_index(icons::APP, icons::APP),
        }
    }

    fn status_of(&self, it: Option<&Item>) -> (&'static str, bool, bool) {
        match it {
            None => ("Unknown", true, false),
            Some(it) => {
                let n = it.blocked_count(&self.blocked);
                if n == 0 {
                    ("Allowed", true, false)
                } else if n == it.specs.len() {
                    ("Blocked", false, true)
                } else {
                    ("Partly blocked", false, true)
                }
            }
        }
    }

    /// Filters and sorts the current tab, and builds the row text for the list.
    fn build_view(&mut self, query: &str) -> Display {
        let q = query.trim().to_lowercase();
        let (col, desc) = self.sort[self.cur];
        let mut rows = Vec::new();
        if self.cur == T_LIVE {
            let mut v: Vec<LiveRow> = self
                .live_all
                .iter()
                .filter(|r| q.is_empty() || util::contains_ic(&r.name, &q) || util::contains_ic(&r.path, &q))
                .cloned()
                .collect();
            match col {
                0 => v.sort_by_cached_key(|r| r.name.to_lowercase()),
                1 => v.sort_by_cached_key(|r| self.status_of(r.item.as_ref()).0),
                2 => v.sort_by_key(|r| r.rate_down),
                3 => v.sort_by_key(|r| r.rate_up),
                4 => v.sort_by_key(|r| r.total_down),
                5 => v.sort_by_key(|r| r.total_up),
                6 => v.sort_by_key(|r| r.connections),
                7 => v.sort_by_cached_key(|r| r.remotes.to_lowercase()),
                _ => v.sort_by_key(|r| std::cmp::Reverse((r.rate_down + r.rate_up, r.total_down + r.total_up))),
            }
            if desc && col >= 0 {
                v.reverse();
            }
            self.view = (0..v.len()).map(RowRef::Live).collect();
            for r in &v {
                let (st, checked, red) = self.status_of(r.item.as_ref());
                rows.push(DisplayRow {
                    cells: vec![
                        wstr(&r.name),
                        wstr(st),
                        wstr(&format!("{}/s", format_bytes(r.rate_down))),
                        wstr(&format!("{}/s", format_bytes(r.rate_up))),
                        wstr(&format_bytes(r.total_down)),
                        wstr(&format_bytes(r.total_up)),
                        wstr(&r.connections.to_string()),
                        wstr(&r.remotes),
                    ],
                    checked,
                    red,
                    image: self.live_icon(r),
                });
            }
            self.live_view = v;
        } else {
            let list = &self.lists[self.cur];
            let mut idx: Vec<usize> = (0..list.len())
                .filter(|&i| q.is_empty() || util::contains_ic(&list[i].name, &q) || util::contains_ic(&list[i].detail, &q))
                .collect();
            if col >= 0 {
                idx.sort_by_cached_key(|&i| {
                    let it = &list[i];
                    match col {
                        0 => it.name.to_lowercase(),
                        1 => self.status_of(Some(it)).0.to_string(),
                        2 => it.detail.to_lowercase(),
                        _ => it.note.to_lowercase(),
                    }
                });
                if desc {
                    idx.reverse();
                }
            }
            for &i in &idx {
                let it = &list[i];
                let (st, checked, red) = self.status_of(Some(it));
                let note = match it.warning {
                    Some(_) if it.note.is_empty() => "Important to Windows".to_string(),
                    Some(_) => format!("Important to Windows. {}", it.note),
                    None => it.note.clone(),
                };
                rows.push(DisplayRow {
                    cells: vec![wstr(&it.name), wstr(st), wstr(&it.detail), wstr(&note)],
                    checked,
                    red,
                    image: self.icon_of(it),
                });
            }
            self.view = idx.into_iter().map(RowRef::Item).collect();
        }
        Display { rows }
    }

    fn tab_titles(&self, query: &str) -> Vec<String> {
        let q = query.trim().to_lowercase();
        (0..TAB_COUNT)
            .map(|t| {
                if t == T_LIVE {
                    let down: u64 = self.live_all.iter().map(|r| r.rate_down).sum();
                    let up: u64 = self.live_all.iter().map(|r| r.rate_up).sum();
                    format!("Live ({}/s down, {}/s up)", format_bytes(down), format_bytes(up))
                } else {
                    let n = self.lists[t]
                        .iter()
                        .filter(|i| q.is_empty() || util::contains_ic(&i.name, &q) || util::contains_ic(&i.detail, &q))
                        .count();
                    format!("{} ({})", TAB_NAMES[t], n)
                }
            })
            .collect()
    }
}

/// Recomputes the current view and pushes it to the controls.
fn apply_ui() {
    let hs = h();
    let query = get_text(hs.search);
    // Remember the selected row, so it stays selected after the list reorders.
    let sel = send(hs.list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as isize).0 as i32;
    let prepared = with_app(|a| {
        let sel_key = if sel >= 0 { a.view.get(sel as usize).map(|r| a.row_key(r)) } else { None };
        let display = a.build_view(&query);
        let new_sel = sel_key.and_then(|k| a.view.iter().position(|r| a.row_key(r) == k));
        let flags = (a.busy, a.tool_running);
        (display, new_sel, a.tab_titles(&query), a.status.clone(), a.banner.clone(), a.live_info.clone(), flags, a.view.len())
    });
    let Some((display, new_sel, titles, status, banner, live_info, (busy, tool_running), count)) = prepared else { return };

    DISPLAY.with(|d| *d.borrow_mut() = display);
    unsafe {
        send(hs.list, LVM_SETITEMCOUNT, count, (LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL) as isize);
        if let Some(i) = new_sel {
            if i as i32 != sel {
                let mut clear = LVITEMW { stateMask: SEL_FOCUS, ..Default::default() };
                send(hs.list, LVM_SETITEMSTATE, usize::MAX, &mut clear as *mut _ as isize);
                let mut set = LVITEMW {
                    state: SEL_FOCUS,
                    stateMask: SEL_FOCUS,
                    ..Default::default()
                };
                send(hs.list, LVM_SETITEMSTATE, i, &mut set as *mut _ as isize);
            }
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

// ---------------- actions ----------------

fn on_loaded() {
    let Some(mut loaded) = LOADED.lock().unwrap_or_else(|p| p.into_inner()).take() else { return };
    ICONS.with(|i| {
        if let Ok(mut g) = i.try_borrow_mut() {
            if let Some(ic) = g.as_mut() {
                for (key, raw) in std::mem::take(&mut loaded.icons) {
                    ic.add(&key, raw);
                }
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

fn on_live() {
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

fn toggle(index: usize) {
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
                let display = if item.specs.len() > 1 { format!("{} - {}", item.name, s.short()) } else { item.name.clone() };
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

fn confirm_block(owner: HWND, name: &str, warning: Option<&str>) -> bool {
    let Some(w) = warning else { return true };
    let text = format!(
        "{w}\n\nBlock \"{name}\" anyway? You can undo it later by clicking the box again or with Restore all."
    );
    message(owner, &text, "Block-Off: Windows needs this", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES
}

fn block_program_from_file() {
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

fn restore_all() {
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
        show_error(owner, "Windows Firewall refused to remove the Block-Off rules", &e.message().to_string());
    } else if let Some(e) = reload {
        show_error(owner, "Block-Off couldn't read its firewall rules", &e);
    }
}

// ---------------- menus ----------------

/// Shows a drop-down menu under `button` and returns the picked command, or 0.
fn drop_menu(button: HWND, items: &[(u32, &str)]) -> u32 {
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
        let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, rc.left, rc.bottom, 0, h().hwnd, None);
        let _ = DestroyMenu(menu);
        cmd.0 as u32
    }
}

fn tools_menu() {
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

fn reset_firewall() {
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

fn start_tool(tool: Tool, previous: Vec<Entry>) {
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

fn on_tool_result() {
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

// ---------------- what is this? ----------------

fn subject_at(index: usize) -> Option<(whatis::Subject, bool)> {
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
        let blocked = item.map(|it| !it.specs.is_empty() && it.blocked_count(&a.blocked) == it.specs.len()).unwrap_or(false);
        Some((subject, blocked))
    })
    .flatten()
}

fn what_is(index: usize) {
    if let Some((subject, _)) = subject_at(index) {
        whatis::show(h().hwnd, &subject);
    }
}

fn row_menu(index: usize) {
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

fn profiles_menu() {
    match drop_menu(h().profiles, &[(IDM_EXPORT, "Export profile..."), (IDM_IMPORT, "Import profile...")]) {
        IDM_EXPORT => export_profile(),
        IDM_IMPORT => import_profile(),
        _ => {}
    }
}

const PROFILE_FILTER: &str = "Block-Off profiles (*.blockoff)\0*.blockoff\0All files\0*.*\0\0";

/// Asks for a file name with the standard Windows dialog. `save` picks the
/// Save dialog, otherwise the Open dialog.
fn pick_file(save: bool, title: &str, default_name: &str) -> Option<PathBuf> {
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

fn export_profile() {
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
        message(owner, "Block-Off blocks nothing right now, so there's nothing to save in a profile.", "Block-Off", MB_OK | MB_ICONINFORMATION);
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

fn import_profile() {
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
            format!("None of the {} apps in {file_name} exist on this PC, so Block-Off has nothing to import.", missing.len())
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
fn apply_entries(entries: &[Entry], verb: &str) {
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

fn entry_warning(e: &Entry) -> Option<&'static str> {
    let spec = e.spec()?;
    match spec.kind {
        SpecKind::Program => catalog::warning_for_exe(&spec.value),
        SpecKind::Service => catalog::warning_for_service(&spec.value),
        SpecKind::Package => None,
    }
}

/// "• Name (kind)" lines, at most 12, then "and N more".
fn bullet_list(entries: &[Entry]) -> String {
    let mut lines: Vec<String> = entries.iter().take(12).map(|e| format!("\u{2022} {} ({})", e.name, e.kind_label())).collect();
    if entries.len() > 12 {
        lines.push(format!("and {} more", entries.len() - 12));
    }
    lines.join("\n")
}

fn switch_tab() {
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

fn sort_by(col: i32) {
    with_app(|a| {
        let cur = a.cur;
        let (c, d) = a.sort[cur];
        a.sort[cur] = if c == col { (col, !d) } else { (col, a.cur == T_LIVE && LIVE_NUMERIC.contains(&col)) };
    });
    apply_ui();
}

fn selftest_report() -> String {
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
                st, r.name, format_bytes(r.rate_down), format_bytes(r.total_down), r.connections, r.remotes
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
fn save_window_pictures(hwnd: HWND, log_path: &std::path::Path) {
    let stem = log_path.with_extension("");
    for (tab, name) in [(T_LIVE, "live"), (T_APPS, "apps"), (T_STORE, "store"), (T_SERVICES, "services"), (T_FEATURES, "features")] {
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

fn capture_window(hwnd: HWND, file: &std::path::Path) -> Result<(), String> {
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

// ---------------- theme: tab bar, theme switch, buttons ----------------

fn tabs_set_titles(titles: Vec<String>) {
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

fn tabs_sel() -> usize {
    TABS.with(|t| t.borrow().sel)
}

fn tabs_select(i: usize) {
    TABS.with(|t| t.borrow_mut().sel = i);
    unsafe {
        let _ = InvalidateRect(h().tab, None, false);
    }
}

/// Paints into an off-screen bitmap, then copies it to the window in one step,
/// so the control doesn't flicker.
unsafe fn buffered_paint(hwnd: HWND, draw: impl FnOnce(HDC, &RECT)) {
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

fn text_width(hdc: HDC, text: &str) -> i32 {
    let w: Vec<u16> = text.encode_utf16().collect();
    let mut size = SIZE::default();
    unsafe {
        let _ = GetTextExtentPoint32W(hdc, &w, &mut size);
    }
    size.cx
}

fn draw_text(hdc: HDC, text: &str, rc: &RECT, rgb: u32, flags: DRAW_TEXT_FORMAT) {
    let mut w: Vec<u16> = text.encode_utf16().collect();
    let mut r = *rc;
    unsafe {
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, cref(rgb));
        DrawTextW(hdc, &mut w, &mut r, flags | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
    }
}

/// Asks Windows for WM_MOUSELEAVE, so hover colours go away.
fn track_leave(hwnd: HWND) {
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

fn mouse_xy(lp: LPARAM) -> POINT {
    POINT { x: (lp.0 & 0xFFFF) as i16 as i32, y: ((lp.0 >> 16) & 0xFFFF) as i16 as i32 }
}

unsafe extern "system" fn tabs_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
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
                            let color = if sel { p.accent } else if enabled { p.text } else { p.subtext };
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
fn toggle_track(rc: &RECT) -> RECT {
    let (w, ht) = (s(84), s(28));
    let top = (rc.bottom - ht) / 2;
    RECT { left: rc.right - w, top, right: rc.right, bottom: top + ht }
}

/// Changes the theme, saves it (outside self-tests), and slides the knob there.
fn pick_theme(m: Mode) {
    theme::set_mode(m);
    if with_app(|a| a.selftest.is_none()).unwrap_or(true) {
        theme::save(m);
    }
    apply_theme();
    unsafe {
        SetTimer(h().toggle, TIMER_KNOB, 15, None);
    }
}

unsafe extern "system" fn toggle_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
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
unsafe extern "system" fn button_hover_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _id: usize, _data: usize) -> LRESULT {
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

/// Dark list headers keep black text unless someone sets the colour while they draw.
unsafe extern "system" fn list_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _id: usize, _data: usize) -> LRESULT {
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

fn draw_button(di: &DRAWITEMSTRUCT) {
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
fn apply_theme() {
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

// ---------------- window procedure ----------------

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // The list's paint callbacks run often and must not touch APP.
    if msg == WM_NOTIFY {
        if let Some(r) = unsafe { paint_notify(lp) } {
            return r;
        }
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

/// Row text, checkbox state and text color for the list. Reads DISPLAY only.
unsafe fn paint_notify(lp: LPARAM) -> Option<LRESULT> {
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
                    if let Some(Some((path, shot))) = with_app(|a| a.selftest.as_ref().map(|t| (t.log.clone(), t.shot))) {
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
            unsafe { PostQuitMessage(0) };
            Some(LRESULT(0))
        }
        _ => None,
    }
}
