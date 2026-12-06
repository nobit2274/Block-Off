// Small icons for the list rows: each program's own icon, Store app logos from
// the Start menu's app list, and Windows' stock icons for services and features.
use std::collections::HashMap;

use windows::Win32::Foundation::SIZE;
use windows::Win32::Graphics::Gdi::{DeleteObject, HBITMAP};
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Controls::{
    HIMAGELIST, ILC_COLOR32, ILC_MASK, IMAGELIST_CREATION_FLAGS, ImageList_Add, ImageList_Create, ImageList_ReplaceIcon,
};
use windows::Win32::UI::Shell::{
    BHID_EnumItems, IEnumShellItems, IShellItem, IShellItemImageFactory, SHCreateItemFromParsingName, SHFILEINFOW,
    SHDefExtractIconW, SHGFI_ICON, SHGFI_SMALLICON, SHGSI_ICONLOCATION, SHGetFileInfoW, SHGetStockIconInfo, SHSTOCKICONID,
    SHSTOCKICONINFO, SIGDN_PARENTRELATIVEPARSING, SIID_APPLICATION, SIID_DESKTOPPC, SIID_SETTINGS, SIID_SHIELD,
    SIIGBF_ICONONLY,
};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetSystemMetrics, HICON, PrivateExtractIconsW, SM_CXSMICON};
use windows::core::{Interface, PCWSTR, w};

use crate::util;

pub const APP: &str = "stock:app";
pub const GEAR: &str = "stock:gear";
pub const SHIELD: &str = "stock:shield";
pub const PC: &str = "stock:pc";

pub fn small_size() -> i32 {
    unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16)
}

pub fn file_key(path: &str) -> String {
    format!("file:{}", path.to_lowercase())
}

pub fn package_key(family: &str) -> String {
    format!("pkg:{}", family.to_lowercase())
}

/// An icon handle made on a loader thread and handed to the window. Raw handle
/// values, because Windows' handles work from any thread in the process.
pub enum Raw {
    Icon(isize),
    Bitmap(isize),
}

/// The program's own icon at exactly `small_size()` pixels. Asking the shell
/// for the exact size matters: a 16-pixel icon stretched to 24 pixels (150%
/// display scaling) looks blurry.
pub fn file_icon(path: &str) -> Option<Raw> {
    let size = small_size();
    unsafe {
        let w = util::wide(path);
        if let Ok(item) = SHCreateItemFromParsingName::<_, _, IShellItem>(PCWSTR(w.as_ptr()), None) {
            if let Ok(f) = item.cast::<IShellItemImageFactory>() {
                if let Ok(bmp) = f.GetImage(SIZE { cx: size, cy: size }, SIIGBF_ICONONLY) {
                    return Some(Raw::Bitmap(bmp.0 as isize));
                }
            }
        }
        // Fallback: the shell's small icon, which may be the wrong size.
        let mut sfi = SHFILEINFOW::default();
        let r = SHGetFileInfoW(
            PCWSTR(w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_SMALLICON,
        );
        if r == 0 || sfi.hIcon.is_invalid() { None } else { Some(Raw::Icon(sfi.hIcon.0 as isize)) }
    }
}

/// A Windows stock icon at exactly `small_size()` pixels. Reads it from the file
/// it lives in, because SHGetStockIconInfo's own small icon comes out as a black
/// square for some icons (the gear) and at the wrong size for others.
fn stock_icon(id: SHSTOCKICONID) -> Option<HICON> {
    let size = small_size() as u32;
    let mut info = SHSTOCKICONINFO { cbSize: std::mem::size_of::<SHSTOCKICONINFO>() as u32, ..Default::default() };
    unsafe {
        SHGetStockIconInfo(id, SHGSI_ICONLOCATION, &mut info).ok()?;
        let path = util::expand_env(&util::from_wide(&info.szPath));
        let w = util::wide(&path);
        let mut icon = HICON::default();
        let r = SHDefExtractIconW(PCWSTR(w.as_ptr()), info.iIcon, 0, Some(&mut icon), None, size | (size << 16));
        if r.is_ok() && !icon.is_invalid() {
            return Some(icon);
        }
        extract_icon(&path, info.iIcon)
    }
}

/// Reads one icon from an .exe or .dll at exactly `small_size()` pixels.
/// A negative index means a resource ID.
fn extract_icon(path: &str, index: i32) -> Option<HICON> {
    let size = small_size();
    let w = util::wide(path);
    let mut buf = [0u16; 260];
    let n = w.len().min(259);
    buf[..n].copy_from_slice(&w[..n]);
    let mut icons = [HICON::default()];
    let got = unsafe { PrivateExtractIconsW(&buf, index, size, size, Some(&mut icons), None, 0) };
    if got >= 1 && got != u32::MAX && !icons[0].is_invalid() { Some(icons[0]) } else { None }
}

/// The gears icon from Windows' own Services window, for Windows services.
/// The stock "settings" icon has no usable small picture.
fn services_icon() -> Option<HICON> {
    let path = format!(r"{}\System32\filemgmt.dll", util::windows_dir());
    extract_icon(&path, 0).or_else(|| stock_icon(SIID_SETTINGS))
}

/// Store app logos, keyed by package family name in lower case. Reads the
/// Start menu's "All apps" list (shell:AppsFolder), where each app's ID starts
/// with its package family name.
pub fn store_logos(size: i32) -> HashMap<String, isize> {
    let mut out = HashMap::new();
    unsafe {
        let folder: IShellItem = match SHCreateItemFromParsingName(w!("shell:AppsFolder"), None) {
            Ok(f) => f,
            Err(_) => return out,
        };
        let Ok(items) = folder.BindToHandler::<_, IEnumShellItems>(None, &BHID_EnumItems) else { return out };
        loop {
            let mut one: [Option<IShellItem>; 1] = [None];
            let mut fetched = 0u32;
            if items.Next(&mut one, Some(&mut fetched)).is_err() || fetched == 0 {
                break;
            }
            let Some(item) = one[0].take() else { break };
            let Ok(name) = item.GetDisplayName(SIGDN_PARENTRELATIVEPARSING) else { continue };
            let id = util::from_pwstr(name);
            CoTaskMemFree(Some(name.0 as *const _));
            let Some((family, _)) = id.split_once('!') else { continue };
            let family = family.to_lowercase();
            if out.contains_key(&family) {
                continue;
            }
            let Ok(factory) = item.cast::<IShellItemImageFactory>() else { continue };
            if let Ok(bmp) = factory.GetImage(SIZE { cx: size, cy: size }, SIIGBF_ICONONLY) {
                out.insert(family, bmp.0 as isize);
            }
        }
    }
    out
}

/// The window's image list, plus which key sits at which position.
pub struct Icons {
    pub list: HIMAGELIST,
    map: HashMap<String, i32>,
}

impl Icons {
    pub fn new() -> Icons {
        let size = small_size();
        let list = unsafe {
            ImageList_Create(size, size, IMAGELIST_CREATION_FLAGS(ILC_COLOR32.0 | ILC_MASK.0), 64, 64)
        };
        let mut icons = Icons { list, map: HashMap::new() };
        for (key, id) in [(APP, SIID_APPLICATION), (SHIELD, SIID_SHIELD), (PC, SIID_DESKTOPPC)] {
            if let Some(h) = stock_icon(id) {
                icons.add(key, Raw::Icon(h.0 as isize));
            }
        }
        if let Some(h) = services_icon() {
            icons.add(GEAR, Raw::Icon(h.0 as isize));
        }
        icons
    }

    /// Adds an icon and frees the handle. Returns its position in the list.
    pub fn add(&mut self, key: &str, raw: Raw) -> i32 {
        if let Some(&i) = self.map.get(key) {
            free(raw);
            return i;
        }
        let i = unsafe {
            match raw {
                Raw::Icon(h) => {
                    let h = HICON(h as *mut _);
                    let i = ImageList_ReplaceIcon(self.list, -1, h);
                    let _ = DestroyIcon(h);
                    i
                }
                Raw::Bitmap(h) => {
                    let b = HBITMAP(h as *mut _);
                    let i = ImageList_Add(self.list, b, None);
                    let _ = DeleteObject(b);
                    i
                }
            }
        };
        if i >= 0 {
            self.map.insert(key.to_string(), i);
        }
        i
    }

    /// Position of the icon for `key`. Loads program icons the first time it
    /// sees them, and falls back to `fallback` for anything it can't load.
    pub fn index(&mut self, key: &str, fallback: &str) -> i32 {
        if let Some(&i) = self.map.get(key) {
            return i;
        }
        if let Some(path) = key.strip_prefix("file:") {
            let i = match file_icon(path) {
                Some(raw) => self.add(key, raw),
                None => -1,
            };
            if i >= 0 {
                return i;
            }
            // Remember the miss, so the list doesn't ask the shell again on each repaint.
            let f = self.map.get(fallback).copied().unwrap_or(-1);
            self.map.insert(key.to_string(), f);
            return f;
        }
        self.map.get(fallback).copied().unwrap_or(-1)
    }
}

fn free(raw: Raw) {
    unsafe {
        match raw {
            Raw::Icon(h) => {
                let _ = DestroyIcon(HICON(h as *mut _));
            }
            Raw::Bitmap(h) => {
                let _ = DeleteObject(HBITMAP(h as *mut _));
            }
        }
    }
}
