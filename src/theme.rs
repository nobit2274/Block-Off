// Light, dark and "follow Windows" themes: the colours, the saved choice, and
// the Windows calls that turn the title bar, menus, scroll bars and list dark.
// Also holds the GDI+ helpers that draw smooth (anti-aliased) shapes.
use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{BOOL, COLORREF, HWND, RECT};
use windows::Win32::Graphics::Dwm::{DWMWINDOWATTRIBUTE, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::HDC;
use windows::Win32::Graphics::GdiPlus::*;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::HKEY_CURRENT_USER;
use windows::Win32::UI::Controls::SetWindowTheme;
use windows::core::{PCSTR, PCWSTR, w};

use crate::util::{self, RegKey};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Light,
    System,
    Dark,
}

impl Mode {
    pub fn index(self) -> usize {
        match self {
            Mode::Light => 0,
            Mode::System => 1,
            Mode::Dark => 2,
        }
    }
    pub fn from_index(i: usize) -> Mode {
        match i {
            0 => Mode::Light,
            2 => Mode::Dark,
            _ => Mode::System,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Mode::Light => "Light",
            Mode::System => "System",
            Mode::Dark => "Dark",
        }
    }
}

/// Colours as 0x00RRGGBB.
#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub bg: u32,
    pub surface: u32,
    pub text: u32,
    pub subtext: u32,
    pub border: u32,
    pub accent: u32,
    pub accent_text: u32,
    pub hover: u32,
    pub pressed: u32,
    pub red: u32,
    pub banner_bg: u32,
    pub banner_text: u32,
    pub title: u32,
    pub track: u32,
}

pub const LIGHT: Palette = Palette {
    dark: false,
    bg: 0xF6F6FA,
    surface: 0xFFFFFF,
    text: 0x1B1B1F,
    subtext: 0x5B5B66,
    border: 0xD6D6E0,
    accent: 0x4F46E5,
    accent_text: 0xFFFFFF,
    hover: 0xECECF6,
    pressed: 0xDEDDF0,
    red: 0xB22222,
    banner_bg: 0xFFF1C2,
    banner_text: 0x4D3800,
    title: 0x2E278F,
    track: 0xE6E5F2,
};

pub const DARK: Palette = Palette {
    dark: true,
    bg: 0x1B1A21,
    surface: 0x232229,
    text: 0xECECF1,
    subtext: 0xA3A3B2,
    border: 0x3B3A47,
    accent: 0x8B85FF,
    accent_text: 0x14131A,
    hover: 0x2E2D38,
    pressed: 0x393846,
    red: 0xFF7B7B,
    banner_bg: 0x4A3B00,
    banner_text: 0xFFE8A3,
    title: 0xC7C3FF,
    track: 0x2E2D38,
};

/// COLORREF wants 0x00BBGGRR.
pub fn cref(rgb: u32) -> COLORREF {
    COLORREF(((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF))
}

static MODE: AtomicU8 = AtomicU8::new(1);

pub fn mode() -> Mode {
    Mode::from_index(MODE.load(Ordering::SeqCst) as usize)
}

pub fn set_mode(m: Mode) {
    MODE.store(m.index() as u8, Ordering::SeqCst);
}

/// True when Windows' "Choose your app mode" setting says Dark.
pub fn system_is_dark() -> bool {
    RegKey::open(HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|k| k.dword("AppsUseLightTheme"))
        .map(|v| v == 0)
        .unwrap_or(false)
}

pub fn palette() -> Palette {
    let dark = match mode() {
        Mode::Light => false,
        Mode::Dark => true,
        Mode::System => system_is_dark(),
    };
    if dark { DARK } else { LIGHT }
}

// ---------------- saved settings ----------------

#[derive(Serialize, Deserialize, Default)]
struct Settings {
    #[serde(default)]
    theme: Option<Mode>,
}

fn settings_path() -> std::path::PathBuf {
    std::path::PathBuf::from(util::env("LOCALAPPDATA")).join("Block-Off").join("settings.json")
}

pub fn load_saved() -> Mode {
    std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|t| serde_json::from_str::<Settings>(&t).ok())
        .and_then(|s| s.theme)
        .unwrap_or(Mode::System)
}

pub fn save(m: Mode) {
    let p = settings_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // GDI+ has a status constant named Ok, so spell out the Result variant.
    if let std::result::Result::Ok(text) = serde_json::to_string_pretty(&Settings { theme: Some(m) })
        && let Err(e) = std::fs::write(&p, text)
    {
        crate::log::error_once("Saving settings", &format!("{}: {e}", p.display()));
    }
}

// ---------------- Windows dark mode ----------------

/// uxtheme.dll's unnamed exports that Notepad, Explorer and Terminal use for
/// dark menus and controls: 135 SetPreferredAppMode, 133 AllowDarkModeForWindow,
/// 136 FlushMenuThemes. They have no names, so Block-Off looks them up by number
/// and skips them if a future Windows drops them.
fn uxtheme_fn(ordinal: usize) -> Option<unsafe extern "system" fn() -> isize> {
    unsafe {
        let lib = LoadLibraryW(w!("uxtheme.dll")).ok()?;
        GetProcAddress(lib, PCSTR(ordinal as *const u8))
    }
}

/// Makes context menus and other Windows-drawn parts follow the theme.
pub fn set_app_dark(dark: bool) {
    unsafe {
        if let Some(f) = uxtheme_fn(135) {
            let f: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(f);
            f(if dark { 2 } else { 3 }); // ForceDark / ForceLight
        }
        if let Some(f) = uxtheme_fn(136) {
            let f: unsafe extern "system" fn() = std::mem::transmute(f);
            f();
        }
    }
}

fn allow_dark(hwnd: HWND, dark: bool) {
    unsafe {
        if let Some(f) = uxtheme_fn(133) {
            let f: unsafe extern "system" fn(HWND, BOOL) -> BOOL = std::mem::transmute(f);
            let _ = f(hwnd, BOOL::from(dark));
        }
    }
}

/// Dark or light title bar, with the caption in the window's own background colour.
pub fn style_title_bar(hwnd: HWND, p: &Palette) {
    unsafe {
        let dark = BOOL::from(p.dark);
        let _ = DwmSetWindowAttribute(hwnd, DWMWINDOWATTRIBUTE(20), &dark as *const _ as *const _, 4);
        let caption = cref(p.bg);
        let _ = DwmSetWindowAttribute(hwnd, DWMWINDOWATTRIBUTE(35), &caption as *const _ as *const _, 4);
        let text = cref(p.text);
        let _ = DwmSetWindowAttribute(hwnd, DWMWINDOWATTRIBUTE(36), &text as *const _ as *const _, 4);
    }
}

/// Gives a standard control Windows' dark or light visual style.
pub fn style_control(hwnd: HWND, dark: bool, dark_class: PCWSTR, light_class: PCWSTR) {
    allow_dark(hwnd, dark);
    unsafe {
        let _ = SetWindowTheme(hwnd, if dark { dark_class } else { light_class }, PCWSTR::null());
    }
}

// ---------------- smooth drawing (GDI+) ----------------

pub fn gdiplus_start() {
    let input = GdiplusStartupInput { GdiplusVersion: 1, ..Default::default() };
    let mut token = 0usize;
    unsafe {
        let _ = GdiplusStartup(&mut token, &input, std::ptr::null_mut());
    }
}

fn argb(rgb: u32) -> u32 {
    0xFF00_0000 | rgb
}

/// A GDI+ drawing surface on a device context, with anti-aliasing on.
pub struct Canvas(*mut GpGraphics);

impl Canvas {
    pub fn new(hdc: HDC) -> Canvas {
        let mut g = std::ptr::null_mut();
        unsafe {
            GdipCreateFromHDC(hdc, &mut g);
            GdipSetSmoothingMode(g, SmoothingModeAntiAlias);
            GdipSetPixelOffsetMode(g, PixelOffsetModeHalf);
        }
        Canvas(g)
    }

    fn round_path(x: f32, y: f32, w: f32, h: f32, r: f32) -> *mut GpPath {
        let mut path = std::ptr::null_mut();
        let r = r.min(w / 2.0).min(h / 2.0);
        let d = r * 2.0;
        unsafe {
            GdipCreatePath(FillModeAlternate, &mut path);
            if r <= 0.0 {
                GdipAddPathRectangle(path, x, y, w, h);
            } else {
                GdipAddPathArc(path, x, y, d, d, 180.0, 90.0);
                GdipAddPathArc(path, x + w - d, y, d, d, 270.0, 90.0);
                GdipAddPathArc(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
                GdipAddPathArc(path, x, y + h - d, d, d, 90.0, 90.0);
                GdipClosePathFigure(path);
            }
        }
        path
    }

    pub fn fill_round(&self, rc: &RECT, r: f32, rgb: u32) {
        self.fill_round_f(
            rc.left as f32,
            rc.top as f32,
            (rc.right - rc.left) as f32,
            (rc.bottom - rc.top) as f32,
            r,
            rgb,
        );
    }

    pub fn fill_round_f(&self, x: f32, y: f32, w: f32, h: f32, r: f32, rgb: u32) {
        unsafe {
            let path = Self::round_path(x, y, w, h, r);
            let mut brush = std::ptr::null_mut();
            GdipCreateSolidFill(argb(rgb), &mut brush);
            GdipFillPath(self.0, brush as *mut GpBrush, path);
            GdipDeleteBrush(brush as *mut GpBrush);
            GdipDeletePath(path);
        }
    }

    pub fn stroke_round(&self, rc: &RECT, r: f32, rgb: u32, width: f32) {
        unsafe {
            let half = width / 2.0;
            let path = Self::round_path(
                rc.left as f32 + half,
                rc.top as f32 + half,
                (rc.right - rc.left) as f32 - width,
                (rc.bottom - rc.top) as f32 - width,
                r,
            );
            let mut pen = std::ptr::null_mut();
            GdipCreatePen1(argb(rgb), width, UnitPixel, &mut pen);
            GdipDrawPath(self.0, pen, path);
            GdipDeletePen(pen);
            GdipDeletePath(path);
        }
    }

    pub fn fill_circle(&self, cx: f32, cy: f32, r: f32, rgb: u32) {
        unsafe {
            let mut brush = std::ptr::null_mut();
            GdipCreateSolidFill(argb(rgb), &mut brush);
            GdipFillEllipse(self.0, brush as *mut GpBrush, cx - r, cy - r, r * 2.0, r * 2.0);
            GdipDeleteBrush(brush as *mut GpBrush);
        }
    }

    pub fn line(&self, x1: f32, y1: f32, x2: f32, y2: f32, rgb: u32, width: f32) {
        unsafe {
            let mut pen = std::ptr::null_mut();
            GdipCreatePen1(argb(rgb), width, UnitPixel, &mut pen);
            GdipSetPenStartCap(pen, LineCapRound);
            GdipSetPenEndCap(pen, LineCapRound);
            GdipDrawLine(self.0, pen, x1, y1, x2, y2);
            GdipDeletePen(pen);
        }
    }

    /// A pie slice, for the half-filled "follow Windows" circle.
    pub fn fill_pie(&self, cx: f32, cy: f32, r: f32, start: f32, sweep: f32, rgb: u32) {
        unsafe {
            let mut brush = std::ptr::null_mut();
            GdipCreateSolidFill(argb(rgb), &mut brush);
            GdipFillPie(self.0, brush as *mut GpBrush, cx - r, cy - r, r * 2.0, r * 2.0, start, sweep);
            GdipDeleteBrush(brush as *mut GpBrush);
        }
    }

    pub fn ring(&self, cx: f32, cy: f32, r: f32, rgb: u32, width: f32) {
        unsafe {
            let mut pen = std::ptr::null_mut();
            GdipCreatePen1(argb(rgb), width, UnitPixel, &mut pen);
            GdipDrawEllipse(self.0, pen, cx - r, cy - r, r * 2.0, r * 2.0);
            GdipDeletePen(pen);
        }
    }

    /// The three theme symbols. `which`: 0 sun, 1 half circle, 2 moon.
    pub fn theme_symbol(&self, which: usize, cx: f32, cy: f32, size: f32, rgb: u32, cutout: u32) {
        match which {
            0 => {
                self.fill_circle(cx, cy, size * 0.24, rgb);
                for i in 0..8 {
                    let a = i as f32 * std::f32::consts::FRAC_PI_4;
                    let (s, c) = a.sin_cos();
                    self.line(
                        cx + c * size * 0.36,
                        cy + s * size * 0.36,
                        cx + c * size * 0.48,
                        cy + s * size * 0.48,
                        rgb,
                        size * 0.09,
                    );
                }
            }
            1 => {
                self.ring(cx, cy, size * 0.40, rgb, size * 0.09);
                self.fill_pie(cx, cy, size * 0.40, 90.0, 180.0, rgb);
            }
            _ => {
                self.fill_circle(cx, cy, size * 0.42, rgb);
                self.fill_circle(cx + size * 0.20, cy - size * 0.16, size * 0.36, cutout);
            }
        }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe {
            GdipDeleteGraphics(self.0);
        }
    }
}
