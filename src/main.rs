// Block-Off: internet on/off for each app and Windows component.
#![windows_subsystem = "windows"]

mod catalog;
mod cli;
mod fw;
mod icons;
mod live;
mod log;
mod nettools;
mod profile;
mod theme;
mod ui;
mod util;
mod whatis;

use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW};
use windows::core::w;

fn main() {
    log::install_panic_hook();
    let args: Vec<String> = std::env::args().skip(1).collect();
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }

    if args.first().map(String::as_str) == Some("--cli") {
        std::process::exit(cli::run(&args[1..]));
    }

    if args.first().map(String::as_str) == Some("--selftest") && args.len() >= 2 {
        let secs = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(20);
        let throw = args.iter().skip(3).any(|s| s == "throw");
        let shot = args.iter().skip(3).any(|s| s == "shot");
        let theme = if args.iter().any(|s| s == "dark") {
            Some(theme::Mode::Dark)
        } else if args.iter().any(|s| s == "light") {
            Some(theme::Mode::Light)
        } else {
            None
        };
        let code = ui::run(Some(ui::SelfTest { log: args[1].clone().into(), seconds: secs, throw, shot, theme }));
        std::process::exit(code);
    }

    if !util::is_admin() {
        unsafe {
            MessageBoxW(
                None,
                w!(
                    "Block-Off needs administrator rights to change firewall rules.\n\nRight-click Block-Off.exe and pick Run as administrator."
                ),
                w!("Block-Off"),
                MB_OK | MB_ICONINFORMATION,
            );
        }
        std::process::exit(1);
    }
    std::process::exit(ui::run(None));
}
