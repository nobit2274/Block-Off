# Block-Off

Block-Off lets you cut off internet access for one app or one part of Windows at a time. It lists your apps, Store apps, Windows services and Windows programs, each with its icon and a box. Untick the box to block that item, and tick it to allow it again. The Internet column says Allowed or Blocked.

![Block-Off in light mode, showing the Windows services tab](docs/screenshot-light.png)

<details>
<summary>Dark mode</summary>

![Block-Off in dark mode](docs/screenshot-dark.png)

</details>

> [!NOTE]
> **Block-Off is vibe coded.** An AI coding assistant wrote the code. I described what I wanted, tested each version and reported what broke. Read [How Block-Off was made](#how-block-off-was-made) before you trust it with your firewall.

I made Block-Off for Windows 11 version 26H2 (build 26300) and tested it on that build. Windows 10 and older Windows 11 builds have the same firewall features, but I haven't tried Block-Off on them.

## How Block-Off was made

I built Block-Off by chatting with Claude Code, Anthropic's AI coding assistant. I'm not a programmer. I described each feature in plain words, the AI wrote the Rust code, and I tried the result on my own PC and sent back screenshots and bug reports. The whole project took one day.

What that means for you:

- **I didn't write or review the code line by line.** The AI wrote all of it, and I can't vouch for every detail myself.
- **The AI tested its own work** with a built-in self-test, command-line tests, and real downloads that it blocked and unblocked. The [Beta](#beta) section lists what passed and what nobody has tested.
- **The code is all here.** If you can read Rust, check `src\fw.rs` first: it's the file that creates and deletes firewall rules.
- **Restore all is your safety net.** Block-Off only deletes rules it made itself, and one click removes them all.

Block-Off is a personal project. I built it for my own daily use, and I'll keep pushing commits as I use it and improve it. Feedback and reviews are welcome. I test it only on my own Windows 11 PC.

Found something wrong? Please [open an issue](https://github.com/nobit2274/Block-Off/issues).

## Beta

Block-Off 0.3.1 is a beta. The blocking works, but it has had one tester on one PC.

Tested and working on Windows 11 build 26300:

- Blocking and unblocking a program, a Windows service and a Store app, checked with real downloads
- **Restore all**, which removed every Block-Off rule and left the 467 other firewall rules alone
- Profiles export and import, including files that name apps this PC doesn't have
- Flush DNS and the firewall backup
- The window in light and dark, with all 7 tabs filled, and the Live tab's speeds

Not tested yet:

- Windows 10, and Windows 11 builds older than 26300
- Other display scaling than 150%, and more than one screen
- The light and dark styling relies on parts of Windows that Microsoft doesn't document. A future Windows update could make the window fall back to plain light colours. Blocking wouldn't change.

Found a problem? Open an issue on GitHub and attach the log from **Open logs**.

## Download

Get `Block-Off.exe` from the **Releases** section on the right of this GitHub page. It's a single 6 MB file written in Rust, with nothing to install. Windows SmartScreen may warn you the first time, because the file isn't signed. Click **More info**, then **Run anyway**.

GitHub Actions builds each `Block-Off.exe` in Releases from this repository, after `cargo fmt --check`, the unit tests and `cargo clippy -- -D warnings` pass, and publishes a `.sha256` file next to it.

## Virus scan results

[VirusTotal checked Block-Off 0.3.1-beta](https://www.virustotal.com/gui/file/f50dd21511934bedd450544cc4507e34143b41cbdc954b1e362710255b31f97e/detection) with 69 antivirus engines on 6 December 2026. 68 found nothing, including Microsoft Defender, Kaspersky, BitDefender, ESET and Malwarebytes.

One engine flagged it with a machine-learning guess, not with a match to any known virus:

| Engine | Label |
|---|---|
| CrowdStrike Falcon | `Win/malicious_confidence_70% (D)` |

Engines like this score how a file behaves. Block-Off asks for administrator rights, changes firewall rules, watches which programs use the network and reads details about other running programs, and malware does those things too. The exe is also new and unsigned, which raises the score.

To check the file you downloaded, compare its SHA-256 fingerprint with the one in the link: `f50dd21511934bedd450544cc4507e34143b41cbdc954b1e362710255b31f97e`. In PowerShell, run `Get-FileHash .\Block-Off.exe`. The code is all here, so you can also build the exe yourself.

## What you need to build it

To build it yourself you need Rust. Block-Off uses the GNU version of Rust, which brings its own linker, so you skip the multi-gigabyte Visual Studio Build Tools. Install it once with:

```powershell
winget install Rustlang.Rustup --override "-y --default-host x86_64-pc-windows-gnu --profile minimal"
```

Rust takes about 1.3 GB in `%UserProfile%\.rustup` and `%UserProfile%\.cargo`. To remove it later, run `rustup self uninstall`.

## Build it

Open PowerShell in this folder and run:

```powershell
.\build.ps1
```

You get `bin\Block-Off.exe`. Cargo keeps build files in `target\`. Run `cargo clean` to delete them.

Block-Off uses version 0.58 of Microsoft's `windows` crate on purpose. Newer versions need `dlltool.exe` and an assembler that the slim GNU toolchain leaves out.

The slim toolchain has no resource compiler either, so `build.ps1` runs `set-icon.ps1` after each build to put the logo and the version details into the exe. A plain `cargo build` gives you an exe with the standard Windows icon and a blank Details tab. To release a new version, change `version` in `Cargo.toml` and build again. The window and the file's Properties both pick up the new number. Add `-beta` to the number, as in `0.3.0-beta`, and the window says "(beta)" after it.

`build.ps1` also swaps your user folder for `~` in the source paths the exe keeps for crash logs, so an exe you share doesn't carry your Windows user name.

## Logo and font

`Assets\make-logo.ps1` draws the logo (a white shield on an indigo tile, with an amber arrow bouncing off it) and writes `Assets\Block-Off.png` and `Assets\Block-Off.ico`. The .ico holds the logo at 18 sizes from 16 to 256 pixels, so Windows never has to stretch a small one at 125%, 150% or 200% display scaling. Edit the shapes in that script and run it to change the logo.

The window uses Atkinson Hyperlegible, a font the Braille Institute designed for easy reading. It's free under the SIL Open Font License (`Assets\fonts\OFL.txt`). Block-Off carries the font inside the exe and loads it for its own window only, so Windows doesn't get a font installed.

## Run it

Double-click `Block-Off.exe`. You'll find it in your Downloads folder if you got it from Releases, or in `bin\` if you built it yourself. Windows asks for administrator rights, because firewall rules need an administrator. Click Yes.

You can keep the exe anywhere, for example in a folder under `C:\Program Files` or on your desktop. It doesn't install anything. Your blocks live in Windows Firewall, so they stay on after you close Block-Off and after a restart. Click **Restore all** to remove them.

## The tabs

| Tab | What it lists | How Block-Off blocks it |
|---|---|---|
| Live | Programs using the network right now, with speed, totals, open connections and the servers they talk to | The same way as on the program's own tab. For a shared Windows service host, Block-Off shows the service names and blocks those services |
| Apps | Programs in your Start menu and on your desktop, plus programs running outside the Windows folder | One firewall rule for the program's .exe path |
| Store apps | Apps from the Microsoft Store and built-in Windows apps | One rule for the app's package ID |
| Windows features | Groups such as Windows Update, telemetry, widgets, Copilot and Xbox | One rule for each service, program or package in the group |
| Windows services | The 270 or so services on your PC | One rule for that service alone, even inside a shared svchost process |
| Windows programs | Programs running from the Windows folder, plus the Windows kernel | One rule for the .exe path |
| Blocked now | Everything Block-Off blocks at the moment | Click a box here to unblock it |

Type in the Search box to filter all the tabs at once.

## What is this?

Double-click a row, or right-click it and pick **What is this?**, to learn what a program or service does. Block-Off tells you:

- who signed the file, and whether Windows trusts that signature. A file signed by Microsoft that sits in the Windows folder counts as part of Windows.
- the description, company and version the file carries.
- where the file lives. Block-Off warns you about programs that run from Temp or Downloads.
- for a service, Windows' own description of it.

The window has three buttons. **Search the web** looks the name up on Google. **Check on VirusTotal** opens the file's VirusTotal page, where dozens of antivirus engines have checked the same file. Block-Off sends only the file's fingerprint (its SHA-256 hash), never the file. **Open file location** shows the file in File Explorer.

An unsigned file isn't always malware, since many small tools ship unsigned. Check those on VirusTotal before you trust them.

## Light and dark

The switch at the top right picks **Light**, **System** or **Dark**. System follows the "Choose your app mode" setting in Windows and changes when you change that setting. Block-Off remembers your pick in `%LocalAppData%\Block-Off\settings.json`.

## The Live tab

Block-Off refreshes the Live tab each second and puts the busiest program at the top. Click a column header to sort by that column instead. The tab title shows your total download and upload speed.

- **Download / Upload:** speed over the last second.
- **Total down / Total up:** data since you opened Block-Off. The counts start from zero each time you open it.
- **Connections:** open TCP connections to other computers.
- **Talking to:** up to three of those servers, by name when Windows can look the name up, by IP address when it can't.

Tick **Freeze list** to stop the rows moving while you pick one. Block-Off drops a program from the list after two quiet minutes, unless you blocked it.

Block-Off counts traffic with Event Tracing for Windows, a logging feature built into Windows. It starts a trace session called `Block-Off Live Traffic` when it opens and stops the session when you close the window. Block-Off ignores traffic between programs on your own PC and keeps no traffic history.

## Error logs

When something goes wrong, Block-Off writes the details to a log file and tells you where it is:

```
%LocalAppData%\Block-Off\logs\Block-Off-<date>.log
```

Click **Open logs** in the toolbar to open that folder. Each entry has the time, what Block-Off was doing, and the full error. The first entry of each run also lists your Windows build, the Block-Off version and whether Block-Off had administrator rights. Block-Off writes to the log on errors and crashes, and nothing else. It deletes log files older than 30 days.

Block-Off catches errors in the window, failed firewall changes, lists that fail to load, live monitor failures and crashes on background threads. A crash inside Windows itself, such as in the tracing system, can end Block-Off before it writes anything. For those, check Event Viewer > Windows Logs > Application.

## Network tools

The **Network tools** button opens a menu with three fixes:

- **Flush DNS cache** clears the list of website addresses Windows remembers (`ipconfig /flushdns`). Try it when one website won't load or loads an old version.
- **Renew IP address** asks your router for a fresh address (`ipconfig /renew`). Your internet can drop for a few seconds. If an adapter is unplugged or has a fixed address, Windows complains about it, and Block-Off shows you what Windows said.
- **Reset Windows Firewall to defaults** deletes every firewall rule on your PC, from Windows, other apps and Block-Off, and puts back Windows' own settings (`netsh advfirewall reset`). Block-Off saves a backup of your firewall to `%LocalAppData%\Block-Off\backups` first, and won't reset if the backup fails. Afterwards it offers to block your Block-Off items again. To undo a reset, open PowerShell as administrator and run `netsh advfirewall import "<backup file>"`.

## Profiles

A profile is a file that lists what Block-Off blocks. Use **Profiles > Export profile...** to save your blocks to a `.blockoff` file, and **Import profile...** to load one, on this PC or another.

An import replaces your current blocks, so afterwards your blocks match the profile. Before it changes anything, Block-Off checks that each app, service and Store app in the file exists on this PC. It lists the ones that don't, leaves them out, and imports the rest when you click OK. If the profile blocks something Windows needs, you get the usual warning with **No** selected.

The file is plain JSON, so you can open it in Notepad to see what's in it.

## Safety

- Block-Off puts each rule it makes in a firewall group called `Block-Off` and tags it. It reads, changes and deletes rules with that group and tag, and leaves rules from Windows and other apps alone.
- Before you block something Windows needs, Block-Off shows a warning with **No** selected. The list covers the DNS client, DHCP, network detection, Microsoft Defender, SmartScreen, Windows Update, clock sync and a few more. You'll see "Important to Windows" in the Notes column for these.
- **Restore all** deletes the Block-Off rules in one click and gives your apps their internet access back.
- With the Windows firewall turned off, your blocks have no effect. Block-Off shows a yellow bar at the top when that happens.

## Undo everything without the app

If Block-Off won't start, open PowerShell as administrator and run:

```powershell
Remove-NetFirewallRule -Group "Block-Off"
```

That command removes the Block-Off rules and leaves the rest of your firewall as it was. Rules from before the rename sit in the group `NetSwitch`; remove those with `-Group "NetSwitch"`.

## Limits

- Block-Off blocks new outgoing connections. An app with a connection open when you block it can keep that connection until it closes it. Restart the app after you block it to cut that connection.
- Some Windows services don't mark their network traffic with their own ID. The Notes column says "Windows can't single out this service's traffic" for those, and a block on them may do nothing.
- Some Store apps run as normal desktop programs, and a package block can miss them. Block the app's .exe from the Apps tab for those. You'll find it under `C:\Program Files\WindowsApps`.
- Blocking `svchost.exe` as a whole cuts off most of Windows. Block single services on the Windows services tab.
- Block-Off reads Store app names from your own Windows account and no other.
- If Block-Off crashes, its trace session keeps running until you open Block-Off again, which stops the old session first. To stop it yourself, run `logman stop "Block-Off Live Traffic" -ets` in an admin PowerShell window.
- The Connections column counts TCP connections. Video calls and some browser traffic use UDP, so those programs show their speed but can read 0 connections.

## Command line

For scripted tests, Block-Off has a command-line mode. Run it from an admin PowerShell window:

```powershell
.\bin\Block-Off.exe --cli --log result.txt scan
.\bin\Block-Off.exe --cli --log result.txt block program "C:\path\to\app.exe"
.\bin\Block-Off.exe --cli --log result.txt unblock program "C:\path\to\app.exe"
.\bin\Block-Off.exe --cli --log result.txt restore-all
.\bin\Block-Off.exe --cli --log result.txt export my-blocks.blockoff
.\bin\Block-Off.exe --cli --log result.txt import my-blocks.blockoff
```

`block` and `unblock` take `service <name>` or `package <SID>` as well. `import` on the command line leaves out missing apps without asking and lists them in the log. `flushdns` flushes the DNS cache, and `fw-backup` saves a firewall backup. `live 15` watches traffic for 15 seconds and writes the busiest programs to the log. `whatis program "<file>"` and `whatis service <name>` write the What is this? text to the log, and `search-web "<words>"` opens a web search the same way the Search the web button does. `--selftest result.txt 25` opens the window for 25 seconds, closes it, and writes any errors to the log. Add `throw` at the end to raise a test error in the window, or `shot` to save pictures of the window in both themes next to the log. Add `light` or `dark` to start in that theme without saving it. Use `--cli crash-test` to test the crash log.

## Files

- `src\fw.rs` creates, lists and removes the firewall rules through the Windows firewall COM interface (`INetFwPolicy2`).
- `src\catalog.rs` builds the lists of apps, Store apps, services and features, and holds the list of items that trigger a warning.
- `src\live.rs` measures each program's traffic and reads the open connections.
- `src\ui.rs` draws the window with standard Windows controls, and runs the self-test.
- `src\main.rs` holds the startup code.
- `src\cli.rs` holds the command-line mode.
- `src\log.rs` writes the error logs.
- `src\util.rs` holds small helpers for text, paths and the registry.
- `src\icons.rs` finds each row's icon: the program's own icon, the Store app's logo, or a Windows stock icon.
- `src\nettools.rs` runs the Network tools commands.
- `src\profile.rs` saves, checks and loads profiles.
- `src\theme.rs` holds the light and dark colours, saves your theme pick, and draws the smooth shapes.
- `src\whatis.rs` builds the What is this? window: signature check, file details and the lookup buttons.
- `set-icon.ps1` puts the logo into the exe after a build.
- `Assets\` holds the logo, its drawing script and the font.
- `build.rs` adds the manifest that tells Windows to ask for administrator rights.

## License

Block-Off's code is under the MIT License (see `LICENSE`). The Atkinson Hyperlegible font in `Assets\fonts` is under the SIL Open Font License (see `Assets\fonts\OFL.txt`).
