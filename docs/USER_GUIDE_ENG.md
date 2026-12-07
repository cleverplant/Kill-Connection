# NetInterfaceLock User Guide

`NetInterfaceLock` is a utility for Windows 10/11 (x64) that binds selected programs to a single allowed network interface (or to local `localhost` only) and completely blocks their egress through any other adapter, on a **fail-closed** basis.

---

## 1. Requirements and first launch

- **OS:** Windows 10 or Windows 11 (x64).
- **Privileges:** must be run as administrator (the utility requests UAC automatically on startup).
- **Additionally:** the **Self-Test** button uses the Windows built-in `C:\Windows\System32\curl.exe`.

### How to install and run
1. Copy the `NetInterfaceLock.exe` file (from the `publish\` folder) into a permanent directory, e.g. `C:\Tools\NetInterfaceLock\NetInterfaceLock.exe`.
   > **Important:** settings are stored in a `config.json` file next to `NetInterfaceLock.exe`. Do not run the utility from temporary folders or archives if you want to keep your configuration and autostart setting.
2. Launch `NetInterfaceLock.exe` and approve the User Account Control (UAC) prompt.
3. If, on launch, the program detects leftover filters from a previous incomplete self-test, it will clean them up automatically.

---

## 2. Tray and window status indication

The system tray icon and the colored status bar at the top of the window always show the current protection state:

| Color | Meaning | What happens to the protected programs' traffic |
|---|---|---|
| **Green** | Protection active, allowed adapter is `Up` (or "Loopback Only" mode is selected) | External traffic goes **only** through the selected adapter (in "Loopback Only" mode — only `127.0.0.1` / `::1`); all other adapters are blocked. |
| **Red** | Protection active, but the selected adapter is not set, not found, or disabled (`Down`), or a WFP error occurred | All external outbound traffic of the protected programs is **fully blocked** (fail-closed); local Loopback keeps working. |
| **Gray** | Protection disabled manually by the user, or an "Emergency Reset" was performed | `NetInterfaceLock` filters are removed, programs reach the network under normal OS rules. |

---

## 3. Step-by-step setup

### Step 1. Run "Self-Test" (recommended on first launch)
Click the **"Self-Test"** button at the bottom of the window:
- The utility temporarily applies an isolated test WFP rule only for the system `curl.exe`, and checks two scenarios:
  1. a local request to `127.0.0.1` succeeds (`HTTP 200`);
  2. an external outbound request to the test address `192.0.2.1` is instantly blocked by the WFP driver.
- The temporary test filters are automatically removed as soon as the test completes. Your working programs and network connections are not affected.

### Step 2. Choose the allowed network egress channel
In the **"Network Interfaces (allowed egress channel)"** block:
1. Choose a mode:
   - **Specific adapter** — click the desired row in the adapter table (the selected interface is marked with a `●` dot and bold text).
   - **Loopback Only (127.0.0.1 / ::1)** — use this for programs that should only talk to local services/gateways on this PC and must never reach outside at all.
2. The table shows:
   - the interface's **Name** and **Description**;
   - its **Status** (`Up`, `Down`, etc.);
   - **IPv6** (`On` / `Off`) — the diagnostic IPv6 binding status for this adapter;
   - **LUID** and **GUID** — the interface's system identifiers.
3. The **"Auto-rebind on LUID/GUID change"** option (enabled by default) will automatically restore the binding after a reboot or virtual adapter recreation (by its `GUID` or a unique `Name + Description` pair). If the system has two identical adapters with the same name and description at the same time, rebinding will not happen, for safety reasons.

### Step 3. Global protection options (optional)
At the top of the window, below the status bar, two additional toggles are available:
- **"Automatically protect the default browser"** (enabled by default):
  - when enabled, the utility detects the system's default `https` browser, shows its name and path under the checkbox, includes its executables (and MSIX package, if any) in protection, and automatically rebinds the rules if you change the default browser in Windows settings.
- **"Block external IPv6 for protected applications"** (disabled by default):
  - when enabled, blocks external IPv6 traffic of protected applications via WFP, without changing or resetting the network adapters' own settings; local traffic to `::1` and `::ffff:127.0.0.1` keeps working.

### Step 4. Add protected applications
In the **"Protected Applications"** block, use one of the buttons:
- **"From processes..."** — opens a list of currently running programs. When you select a process, the utility analyzes its entire tree (parent and child processes), install directory, and MSIX/AppContainer metadata, showing a preview of what will be added and which system components are excluded.
- **"Add .exe..."** — manually pick a single specific `.exe` file, without scanning its parent folder or subfolders.
- **"Add folder..."** — adds all non-system `.exe` files from the selected application folder (shared roots such as `C:\Windows`, `Program Files`, `Downloads` are blocked, to protect against accidentally blocking unrelated programs).

> **Security note:** system directories (`System32`, `SysWOW64`, `WinSxS`, `SystemApps`) and system/shared processes (`svchost.exe`, `conhost.exe`, `dllhost.exe`, `RuntimeBroker.exe`, `werfault.exe`, `explorer.exe`) are never allowed into the rules, so Windows itself is never disrupted.

### Step 5. Manage application groups
- The **checkbox next to a group** turns filtering for that specific program on or off, without removing it from the list.
- Expand a group (`+`) to see the `.exe` files it contains, its directory, `PackageFamilyName`, and `AppContainer SID`. A selected `.exe` can be removed individually via the **"Remove .exe"** button, the right-click context menu, or the `Delete` key.
- To the right of the group name, the live status is shown: **`Running: N processes`** or **`Not running`**.
- The **"Terminate processes"** button gracefully closes the windows of all processes in the selected group and, if needed, force-kills any remaining background processes (handy for resetting stale sockets after a rule change).

---

## 4. Autostart, minimizing to tray, and exiting

- **Autostart with Windows (no UAC prompt):** check the box in the bottom-left corner. The utility creates a `NetInterfaceLock` task in the Windows Task Scheduler with the highest privileges (`Highest`) and the `--minimized` argument. On sign-in it will launch straight into the system tray, with no UAC popup.
- **Closing the window (`×`):** minimizes the window to the tray — the program keeps watching for interface changes and MSIX package updates.
- **Exiting via the tray menu (right-click the icon → "Exit"):** closes the program's interface.
  > **Remember:** WFP rules are applied at the OS level with the `persistent` flag. If protection was enabled, the block will keep working even after `NetInterfaceLock.exe` is closed and after Windows reboots! To fully disable blocking, either uncheck **"Protection enabled"** or run an **"Emergency Reset"**.

---

## 5. Emergency Reset

If you need to instantly restore the system to its original state and remove all filters, sublayers, and providers created by the utility, click the red **"Emergency Reset"** button (in the main window or the tray menu) and confirm the action. Protection will switch to the disabled state (gray icon), and all `NetInterfaceLock` rules will be removed from the Windows Filtering Platform.

---

## 6. Troubleshooting common issues

- **A program can't reach the internet, and the tray icon is red:** the adapter you selected is currently disabled (`Down`), the cable/modem was unplugged, or no adapter is selected. Enable the correct interface, select the current adapter in the table, or temporarily uncheck "Protection enabled".
- **A new Electron/Node app can't see the local server at `127.0.0.1`:** make sure you're using an up-to-date build with IPv4-mapped IPv6 loopback support (`::ffff:127.0.0.0/104`) — it always allows local connections on both the IPv4 and IPv6 stacks.
- **The `config.json` file got corrupted:** on startup the utility automatically saves the corrupted file as a backup, `config.json.corrupt.<date>.bak`, loads the default settings, and shows a warning.
- **The application is still blocked after exiting the program:** that's how WFP persistent filtering works. Launch `NetInterfaceLock.exe` and uncheck "Protection enabled", or click "Emergency Reset".
