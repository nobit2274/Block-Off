// Block-Off's window state: the App struct, window handles, shared slots that
// background threads fill, and small helpers every part of the window uses.
use super::*;

#[derive(Clone, Copy, Default)]
pub(super) struct Handles {
    pub(super) hwnd: HWND,
    pub(super) logo: HWND,
    pub(super) title: HWND,
    pub(super) tools: HWND,
    pub(super) profiles: HWND,
    pub(super) help: HWND,
    pub(super) banner: HWND,
    pub(super) search_label: HWND,
    pub(super) search: HWND,
    pub(super) refresh: HWND,
    pub(super) add: HWND,
    pub(super) restore: HWND,
    pub(super) logs: HWND,
    pub(super) tab: HWND,
    pub(super) list: HWND,
    pub(super) live_info: HWND,
    pub(super) freeze: HWND,
    pub(super) status: HWND,
    pub(super) toggle: HWND,
    pub(super) version: HWND,
    pub(super) font: HFONT,
    pub(super) title_font: HFONT,
    pub(super) bg_brush: HBRUSH,
    pub(super) surface_brush: HBRUSH,
    pub(super) banner_brush: HBRUSH,
    pub(super) dpi: u32,
}

/// The custom tab bar's state.
#[derive(Default)]
pub(super) struct TabState {
    pub(super) titles: Vec<String>,
    pub(super) sel: usize,
    pub(super) hot: Option<usize>,
    pub(super) rects: Vec<RECT>,
}

pub(super) const IDC_THEME: i32 = 111;
/// Width of the theme switch, label included, at 100% scaling.
pub(super) const TOGGLE_W: i32 = 160;
pub(super) const TIMER_KNOB: usize = 1;

#[derive(Default)]
pub(super) struct DisplayRow {
    pub(super) cells: Vec<Vec<u16>>,
    pub(super) checked: bool,
    pub(super) red: bool,
    /// Position in the image list of the icon shown before the name.
    pub(super) image: i32,
}

#[derive(Default)]
pub(super) struct Display {
    pub(super) rows: Vec<DisplayRow>,
}

pub(super) struct Loaded {
    pub(super) lists: Vec<Vec<Item>>, // indexed by tab; Live and Blocked stay empty here
    pub(super) managed: Result<Vec<ManagedRule>, String>,
    pub(super) fw_problem: Option<String>,
    /// Lower-case package SID -> package family name.
    pub(super) families: HashMap<String, String>,
    pub(super) icons: Vec<(String, Raw)>,
}

/// What a Network tools command reported, handed from its thread to the window.
pub(super) struct ToolResult {
    pub(super) tool: Tool,
    pub(super) outcome: Result<String, String>,
    /// For a firewall reset: the backup file.
    pub(super) backup: Option<PathBuf>,
    /// For a firewall reset: the blocks Block-Off had before, to put back.
    pub(super) previous: Vec<Entry>,
}

#[derive(Clone)]
pub(super) enum RowRef {
    Item(usize),
    Live(usize),
}

pub(super) struct App {
    pub(super) lists: Vec<Vec<Item>>,
    pub(super) live_all: Vec<LiveRow>,
    pub(super) live_view: Vec<LiveRow>,
    pub(super) view: Vec<RowRef>,
    pub(super) blocked: HashSet<String>,
    pub(super) managed: Vec<ManagedRule>,
    pub(super) families: HashMap<String, String>,
    pub(super) tool_running: bool,
    pub(super) cur: usize,
    pub(super) sort: [(i32, bool); TAB_COUNT],
    pub(super) busy: bool,
    pub(super) banner: Option<String>,
    pub(super) status: String,
    pub(super) live_info: String,
    pub(super) frozen: bool,
    pub(super) selftest: Option<SelfTest>,
    pub(super) selftest_errors: Vec<String>,
}

thread_local! {
    pub(super) static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    /// The live monitor sits apart from APP, in a Cell, so stopping it can never
    /// fail on a busy RefCell and leave the traffic trace running.
    pub(super) static MONITOR: Cell<Option<LiveMonitor>> = const { Cell::new(None) };
    pub(super) static DISPLAY: RefCell<Display> = RefCell::new(Display::default());
    pub(super) static H: Cell<Handles> = Cell::new(Handles::default());
    pub(super) static ICONS: RefCell<Option<Icons>> = const { RefCell::new(None) };
    pub(super) static TABS: RefCell<TabState> = RefCell::new(TabState::default());
    pub(super) static PAL: Cell<Palette> = const { Cell::new(theme::LIGHT) };
    /// The button under the mouse, for hover colours.
    pub(super) static HOT_BUTTON: Cell<isize> = const { Cell::new(0) };
    /// Where the theme switch's knob is drawn: 0.0 Light, 1.0 System, 2.0 Dark.
    pub(super) static KNOB: Cell<f32> = const { Cell::new(1.0) };
}

pub(super) fn pal() -> Palette {
    PAL.with(|p| p.get())
}

pub(super) static LOADED: Mutex<Option<Loaded>> = Mutex::new(None);
pub(super) static TOOL_RESULT: Mutex<Option<ToolResult>> = Mutex::new(None);

/// Position of the icon for `key` in the list's image list.
pub(super) fn icon_index(key: &str, fallback: &str) -> i32 {
    ICONS.with(|i| i.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(|ic| ic.index(key, fallback))).unwrap_or(-1))
}
pub(super) static LIVE_SNAP: Mutex<Option<Vec<LiveRow>>> = Mutex::new(None);

pub(super) fn h() -> Handles {
    H.with(|c| c.get())
}

/// Runs `f` on the app state, or returns None if another handler holds it right now.
pub(super) fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| match a.try_borrow_mut() {
        Ok(mut g) => g.as_mut().map(f),
        Err(_) => None,
    })
}

pub(super) fn wstr(s: &str) -> Vec<u16> {
    util::wide(s)
}

pub(super) fn s(px: i32) -> i32 {
    (px as f32 * h().dpi.max(96) as f32 / 96.0).round() as i32
}

pub(super) fn send(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> LRESULT {
    unsafe { SendMessageW(hwnd, msg, WPARAM(wp), LPARAM(lp)) }
}

pub(super) fn set_text(hwnd: HWND, text: &str) {
    let w = wstr(text);
    unsafe {
        let _ = SetWindowTextW(hwnd, PCWSTR(w.as_ptr()));
    }
}

pub(super) fn get_text(hwnd: HWND) -> String {
    let mut buf = vec![0u16; 512];
    let n = unsafe { GetWindowTextW(hwnd, &mut buf) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

pub(super) fn message(owner: HWND, text: &str, caption: &str, style: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    let t = wstr(text);
    let c = wstr(caption);
    unsafe { MessageBoxW(owner, PCWSTR(t.as_ptr()), PCWSTR(c.as_ptr()), style) }
}

pub(super) fn format_bytes(b: u64) -> String {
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
pub(super) fn show_error(owner: HWND, headline: &str, details: &str) {
    let path = log::error(headline, details);
    let where_ = match &path {
        Some(p) => format!("Block-Off saved the details to:\n{}\n\nOpen the log folder now?", p.display()),
        None => "Block-Off couldn't write a log file either.".to_string(),
    };
    let text =
        format!("{headline}:\n\n{details}\n\nCheck the Blocked now tab to see which rules are in place.\n\n{where_}");
    let style = if path.is_some() { MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 } else { MB_OK | MB_ICONWARNING };
    if message(owner, &text, "Block-Off", style) == IDYES {
        log::open_folder();
    }
}

/// True when a program rule points at a file that isn't there any more, for
/// example after an uninstall. Skips "System" and network paths: checking a
/// network share that's offline can take seconds, and this runs on the UI thread.
pub(super) fn program_missing(spec: &RuleSpec) -> bool {
    spec.kind == SpecKind::Program
        && !util::eq_ic(&spec.value, "System")
        && !spec.value.starts_with(r"\\")
        && !std::path::Path::new(&spec.value).exists()
}

impl App {
    pub(super) fn set_managed(&mut self, rules: Vec<ManagedRule>) {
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
            if program_missing(&spec) {
                it.note.push_str(
                    ". The program file is gone, so this block does nothing. Tick the box to remove the rule",
                );
            }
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
    pub(super) fn names(&self) -> HashMap<String, String> {
        self.lists[T_BLOCKED]
            .iter()
            .filter(|i| i.specs.len() == 1)
            .map(|i| (i.specs[0].key_lc(), i.name.clone()))
            .collect()
    }

    pub(super) fn reload_managed(&mut self) -> Option<String> {
        match fw::list_managed() {
            Ok(r) => {
                self.set_managed(r);
                None
            }
            Err(e) => Some(e.message().to_string()),
        }
    }

    pub(super) fn merge_live(&mut self, snap: Vec<LiveRow>) {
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

    pub(super) fn item_for(&self, r: &RowRef) -> Option<Item> {
        match r {
            RowRef::Item(i) => self.lists[self.cur].get(*i).cloned(),
            RowRef::Live(i) => self.live_view.get(*i).and_then(|l| l.item.clone()),
        }
    }

    pub(super) fn row_key(&self, r: &RowRef) -> String {
        match r {
            RowRef::Item(i) => {
                self.lists[self.cur].get(*i).map(|x| format!("{}|{}", x.name, x.detail)).unwrap_or_default()
            }
            RowRef::Live(i) => self.live_view.get(*i).map(|x| x.key.clone()).unwrap_or_default(),
        }
    }

    /// The icon for a row: the program's own icon, the Store app's logo, or a
    /// Windows stock icon for services and feature groups.
    pub(super) fn icon_of(&self, it: &Item) -> i32 {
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

    pub(super) fn live_icon(&self, r: &LiveRow) -> i32 {
        match &r.item {
            Some(it) if it.specs.iter().all(|s| s.kind == SpecKind::Service) => icon_index(icons::GEAR, icons::APP),
            Some(it) => self.icon_of(it),
            None if r.path.contains('\\') => icon_index(&icons::file_key(&r.path), icons::APP),
            None => icon_index(icons::APP, icons::APP),
        }
    }

    pub(super) fn status_of(&self, it: Option<&Item>) -> (&'static str, bool, bool) {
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
    pub(super) fn build_view(&mut self, query: &str) -> Display {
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
                .filter(|&i| {
                    q.is_empty() || util::contains_ic(&list[i].name, &q) || util::contains_ic(&list[i].detail, &q)
                })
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

    pub(super) fn tab_titles(&self, query: &str) -> Vec<String> {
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
