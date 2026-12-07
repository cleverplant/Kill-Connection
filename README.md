# NetInterfaceLock

**Native system-level Per-App Kill Switch (binding applications to a network interface) at the Windows kernel level (Windows Filtering Platform).**

**NetInterfaceLock** guarantees that your selected applications (AI clients, browsers, messengers, work utilities) can only reach the network **strictly through a designated virtual network adapter** (e.g. a VPN tunnel) or the local `Loopback`. If the tunnel drops, hangs, or the VPN client itself is closed — traffic from the protected applications is instantly blocked at the OS level, fully preventing a real IP address leak.

![NetInterfaceLock main window: protection active, FlClash adapter selected, list of protected applications](image/Screenshot_1.png)

![Windows network adapters: the FlClash virtual tunnel next to regular interfaces](image/Screenshot_2.png)

---

## Why this is needed, and how it differs from built-in Split Tunneling

Standard Split Tunneling and Kill Switch features built into VPN clients operate at the level of the client application itself. If the client crashes, restarts, or updates, protected applications can "leak" through for a few seconds and reach the network directly via your main Wi-Fi or Ethernet.

**NetInterfaceLock solves this at the Windows network stack level:**
* **Persistent kernel filters (`FWPM_FILTER_FLAG_PERSISTENT`):** rules are loaded directly into the Windows filtering engine (WFP) and keep protecting applications even after the utility itself is closed or the VPN client crashes.
* **IPv6 leak blocking:** dedicated protection against a common Windows pitfall where IPv4 traffic goes through the tunnel while IPv6 leaks out via the ISP.
* **Support for modern MSIX / Store apps:** automatically tracks package updates inside `WindowsApps` (e.g. Claude Desktop) and rebinds new executable paths without user intervention.
* **Auto-rebind on LUID/GUID change:** if the virtual adapter is recreated after a VPN client update and gets a new system identifier, the utility picks it up automatically via the native `NotifyIpInterfaceChange` subscription.

---

## ⚠️ Important requirement: TUN mode

**NetInterfaceLock** operates at the OS network interface level (L3/L4), not at the HTTP/SOCKS proxy level.

For it to work correctly, your VPN client (FlClash, Mihomo, v2rayN, AmneziaVPN, WireGuard, OpenVPN, etc.) **must have TUN mode enabled** (a virtual network adapter, e.g. `Meta Tunnel`, `Wintun`, `utun`).
> *If the client only uses **System Proxy** mode without a virtual adapter, protected applications will be completely blocked by the WFP rules.*

<img src="image/Screenshot_6.png" alt="Enabling TUN mode in the VPN client dashboard" width="420">

---

## Comparison with alternatives

| Characteristic | NetInterfaceLock | Built-in VPN Kill Switch | ForceBindIP (legacy) |
| :--- | :---: | :---: | :---: |
| **Operating level** | Windows kernel (WFP) | Client application | DLL injection into process |
| **Protection on VPN client crash** | ✅ Yes (fail-closed) | ❌ Often fails | ❌ No |
| **MS Store (MSIX) app support** | ✅ Yes (auto path updates) | ⚠️ Partial | ❌ Not supported |
| **OS-level IPv6 leak blocking** | ✅ Yes | ⚠️ Depends on client | ❌ No |
| **Impact on speed and latency** | None (native filter) | Minimal | High / unstable |

---

## Quick Start in 3 steps

1. **Enable TUN mode** in your VPN client and confirm that a virtual interface appears in the Windows adapter list (status `Up`).
2. **Launch `NetInterfaceLock.exe`** as administrator (to autostart later without a UAC prompt, just check the box at the bottom of the window).
3. **Configure protection:**
   * In the top table, select your virtual VPN adapter (e.g. `FlClash` / `Meta Tunnel`).
   * In the bottom list, add the applications you want to isolate (via *"From processes..."*, *"Add .exe..."*, or *"Add folder..."*).
   * Check **"Protection enabled"** and click **"Self-Test"** to confirm the WFP rules applied correctly.

*(If you ever need to instantly restore standard network access for all applications, the bottom-right **"Emergency Reset"** button fully clears the WFP filters.)*

---

## Tray Status Indication

The system tray icon always shows the actual protection state at a glance, without needing to open the app window:

![NetInterfaceLock icon in the Windows system tray](image/Screenshot_3.png)

| Color | Meaning | Traffic of protected applications |
| :--- | :--- | :--- |
| 🟢 Green | Protection active, allowed adapter is `Up` | Goes only through the selected adapter (or only `127.0.0.1` / `::1` in Loopback mode) |
| 🔴 Red | Protection active, but the adapter is not selected, not found, or `Down` | Fully blocked at the WFP level (fail-closed) |
| ⚪ Gray | Protection disabled manually, or an Emergency Reset was performed | Goes out to the network under normal OS rules |

The tray context menu (right-click the icon) provides quick actions: open the window, run an Emergency Reset, and exit — without having to restore the main window.

---

## Architecture and Security

The project is written in **C# (.NET 8 / Windows Forms)** with direct calls to the native Win64 API (`fwpuclnt.dll`, `iphlpapi.dll`, `Schedule.Service` COM), without launching hidden console utilities (`netsh`, `powershell`).

### WFP Rule Weight Hierarchy
* **Weight 15 (Highest priority):** Permits local `Loopback` traffic (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`), required for local IPC mechanisms in Electron/Node applications to work correctly.
* **Weight 10 (Allow channel):** Permits outbound traffic of protected binaries strictly through the `AllowedLUID` of the selected adapter (taking the external-IPv6-blocking setting into account).
* **Weight 1 (Block barrier):** Unconditionally blocks any outbound attempt through any other network interface, on a **fail-closed** basis.

### Built-in Safety Mechanisms
* **SystemBinaryGuard:** protects the user from accidentally blocking critical Windows system processes (`svchost.exe`, `csrss.exe`, `conhost.exe`, etc.).
* **PackageRefreshService:** background check every 30 seconds for MSIX packages — automatically adds new executables after Microsoft Store apps update.
* **Unit tests (`NetInterfaceLock.Tests`):** verify correct Win64 ABI struct alignment and adapter rebind logic in isolation from the live network stack.

---

## Disclaimer

This tool is intended solely for system administration, network resilience testing, and preventing accidental traffic leaks when working with corporate and personal virtual private networks.

---

# NetInterfaceLock

**English** | **[Русская версия (README_RU.md)](docs/README_RU.md)**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6)](#system-requirements)
[![Runtime](https://img.shields.io/badge/.NET-8.0%20WinForms-512BD4)](#building-from-source-and-testing)
[![Firewall](https://img.shields.io/badge/Engine-WFP%20fwpuclnt.dll-2EA44F)](#filtering-architecture)

A compact Windows 10/11 (x64) desktop utility that binds selected applications to a single designated network interface and strictly blocks their outbound traffic across all other adapters on a **fail-closed** basis using **Windows Filtering Platform (WFP)**.

---

## Table of Contents

- [Key Features](#key-features)
- [Filtering Architecture](#filtering-architecture)
- [System Requirements](#system-requirements)
- [Quick Start](#quick-start)
- [Building from Source and Testing](#building-from-source-and-testing)
- [Project Structure](#project-structure)
- [Security Model and Limitations](#security-model-and-limitations)
- [Documentation](#documentation)

---

## Key Features

- **Strict kernel-level fail-closed enforcement:** creates a dedicated persistent WFP provider and sublayer (`fwpuclnt.dll`) across both IPv4 and IPv6 layers (`ALE_AUTH_CONNECT_V4` / `ALE_AUTH_CONNECT_V6`). Newly plugged USB modems, mobile hotspots, and fallback NICs are blocked immediately with zero race-condition window.
- **Survives app exit and reboots:** WFP filters are registered with `FWPM_FILTER_FLAG_PERSISTENT`, keeping rules enforced even when the UI or background process is closed.
- **Loopback-Only mode:** isolates apps restricted exclusively to local IPC/gateways (`127.0.0.0/8`, `::1`, plus `::ffff:127.0.0.0/104` for dual-stack Electron/Node sockets) while blocking all external traffic.
- **IPv6 visibility & WFP-only blocking:** displays per-adapter IPv6 binding status (`GetAdaptersAddresses`) and provides a toggle to block external IPv6 for protected apps inside WFP without resetting or modifying adapter properties.
- **Safe virtual adapter rebinding:** stores `LUID`, `InterfaceGuid`, adapter name, and description; automatically rebinds after reboots or driver recreation via `InterfaceGuid` or strictly unique `Name + Description` without ever falling back to unrelated adapters.
- **Multi-process trees & MSIX support:** scans parent/child process trees, excludes critical OS binaries (`System32`, `SysWOW64`, `WinSxS`, `svchost.exe`, `conhost.exe`, etc.), binds AppContainer packages by SID (`ALE_PACKAGE_ID`), and refreshes non-system `.exe` paths inside updated Desktop Bridge MSIX directories.
- **Default browser auto-protection:** optional toggle to track the system default HTTPS browser (`UserChoice` / `AssocQueryStringW`) and automatically update rules when the default browser changes.
- **Zero console hacks:** manages WFP filters, adapter change notifications (`NotifyIpInterfaceChange`), and UAC-free autostart (`Schedule.Service` COM) purely through native Windows APIs.
- **Self-test & emergency reset:** built-in ephemeral WFP self-test (`FWPM_SESSION_FLAG_DYNAMIC`) using `curl.exe` and a one-click emergency reset that removes all utility rules from the OS.

---

## Filtering Architecture

For each protected target (`ALE_APP_ID` for executables or `ALE_PACKAGE_ID` for AppContainer SIDs), `NetInterfaceLock` builds weighted rules inside its isolated sublayer:

```mermaid
flowchart LR
    Out["Outbound Connection (V4 / V6)"] --> W15{"Weight 15: Loopback? (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104)"}
    W15 -- Yes --> AllowLoop["Permit"]
    W15 -- No --> Mode{"Mode = SelectedAdapter and adapter resolved?"}
    Mode -- Yes --> W10{"Weight 10: LUID == AllowedLUID? (V6 also checks !BlockExternalIpv6)"}
    W10 -- Yes --> AllowNic["Permit"]
    W10 -- No --> W1["Weight 1: Block All Outbound"]
    Mode -- No --> W1
    W1 --> Block["Block (Fail-Closed)"]
```

---

## System Requirements

- Windows 10 or Windows 11 (`x64`).
- Administrator privileges (requested via `requireAdministrator` manifest).
- To build from source: [.NET SDK 8.0+](https://dotnet.microsoft.com/) targeting `net8.0-windows` (the test project sets `<RollForward>Major</RollForward>` so unit tests also run on newer .NET runtimes).
- For the built-in **Self-Test** feature: inbox `C:\Windows\System32\curl.exe` (included in standard Windows 10/11).

---

## Quick Start

1. Build or obtain the self-contained single-file binary `NetInterfaceLock.exe` from `publish/`.
2. Place `NetInterfaceLock.exe` in a permanent folder (`config.json` is stored next to the executable).
3. Launch `NetInterfaceLock.exe` and approve the UAC prompt.
4. Click **Самопроверка** (Self-Test) to verify loopback permit and fail-closed WFP blocking on `curl.exe`.
5. Select the allowed adapter in **Сетевые интерфейсы** (or choose **Только Loopback**) and add applications via **Из процессов...**, **Добавить .exe...**, or **Добавить папку...**.

For step-by-step UI documentation, see the [User Guide (Russian)](docs/USER_GUIDE.md).

---

## Building from Source and Testing

### Build and Run Isolated Unit Tests

```powershell
dotnet build NetInterfaceLock.sln -c Release
dotnet test NetInterfaceLock.sln -c Release --no-restore
```

> **Note:** Automated unit tests cover config persistence, adapter rebind logic, WFP filter specification rules, Win64 ABI struct layouts, process/MSIX scanning, and coordinator state transitions using isolated mocks/fakes without modifying live WFP filters or OS network interfaces.

### Publish Single-File Self-Contained Executable

```powershell
dotnet publish src/NetInterfaceLock/NetInterfaceLock.csproj `
  -c Release `
  -r win-x64 `
  --self-contained true `
  -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -o publish
```

This produces a standalone `publish/NetInterfaceLock.exe` bundling the .NET 8 Windows Desktop runtime.

---

## Project Structure

```text
Kill-Connection/
├── .gitignore
├── NetInterfaceLock.sln
├── README.md                              # Main GitHub documentation (English, current file)
├── docs/
│   ├── README_RU.md                       # Russian README
│   ├── PROJECT_OVERVIEW.md                # Architecture, design decisions, and rationale (Russian)
│   └── USER_GUIDE.md                      # Step-by-step user guide (Russian)
├── src/
│   └── NetInterfaceLock/
│       ├── NetInterfaceLock.csproj
│       ├── app.manifest                   # requireAdministrator + longPathAware manifest
│       ├── Program.cs                     # Single-instance Mutex and startup entry point
│       ├── Resources/
│       │   └── NetInterfaceLock.ico       # Multi-resolution application icon (16/32/48/256 px)
│       ├── Core/
│       │   ├── Models/                    # AppConfig, AdapterIdentity, ProtectedAppGroup, NetworkInterfaceInfo, ProtectionState, TrafficMode
│       │   ├── AdapterRebindResolver.cs   # Safe adapter matching (LUID -> GUID -> unique Name+Description)
│       │   ├── ConfigService.cs           # Atomic config.json persistence and corruption backups
│       │   ├── DefaultBrowserDetector.cs  # System default HTTPS browser detection
│       │   ├── INetworkMonitorService.cs  # INetworkMonitorService and IDefaultBrowserDetector contracts
│       │   ├── IWfpEngineService.cs       # WFP engine abstraction
│       │   ├── NetworkMonitorService.cs   # GetAdaptersAddresses & NotifyIpInterfaceChange monitor
│       │   ├── PackageRefreshService.cs   # Background MSIX package and install directory refresh
│       │   ├── ProcessTerminator.cs       # Graceful WM_CLOSE -> Kill termination for app groups
│       │   ├── ProcessTreeScanner.cs      # Process tree, AppContainer SID, and MSIX family scanner
│       │   ├── ProtectionCoordinator.cs   # Central state machine synchronizing config, adapters, and WFP
│       │   ├── SelfTestService.cs         # Dynamic WFP session self-test via curl.exe
│       │   ├── SystemBinaryGuard.cs       # Guards OS directories and shared system binaries
│       │   ├── WfpEngineService.cs        # Transactional fwpuclnt.dll filter management
│       │   └── WfpFilterSpecBuilder.cs    # Deterministic IPv4/IPv6 WFP rule specification builder
│       ├── Interop/
│       │   ├── IpHlpApiNative.cs          # iphlpapi.dll P/Invoke definitions
│       │   ├── ProcessNative.cs           # Toolhelp, token, AppContainer, MSIX, AssocQueryStringW P/Invoke
│       │   ├── TaskSchedulerCom.cs        # Schedule.Service COM autostart integration
│       │   └── WfpNative.cs               # fwpuclnt.dll Win64 ABI structures & P/Invoke
│       └── UI/
│           ├── MainForm.cs                # Compact WinForms UI minimizing to system tray
│           ├── ProcessPickerForm.cs       # Process picker with live tree/MSIX preview
│           ├── TrayIconManager.cs         # System tray menu and status icon controller
│           └── TrayIconRenderer.cs        # Dynamic Green / Red / Gray tray icon rendering
└── tests/
    └── NetInterfaceLock.Tests/
        ├── NetInterfaceLock.Tests.csproj
        ├── AdapterRebindResolverTests.cs
        ├── ConfigServiceTests.cs
        ├── ProcessScannerTests.cs
        ├── SelfTestAndCoordinatorTests.cs
        └── WfpFilterSpecBuilderTests.cs
```

---

## Security Model and Limitations

- **OS binary exclusion:** `SystemBinaryGuard` rejects executables under `Windows\System32`, `SysWOW64`, `WinSxS`, `SystemApps`, the `Windows\` root, and shared system hosts (`svchost.exe`, `conhost.exe`, `dllhost.exe`, `RuntimeBroker.exe`, etc.). The only controlled exception is temporary dynamic-session rules for `curl.exe` during manual Self-Test runs.
- **Windows DNS Client (`dnscache`):** `svchost.exe` is intentionally never blocked so system-wide networking stays healthy; outbound traffic of the protected apps themselves is strictly blocked.
- **Full-Trust MSIX (Desktop Bridge):** non-AppContainer MSIX apps are matched by executable path inside `WindowsApps`. Paths update automatically every 30 seconds while `NetInterfaceLock` is running; updates occurring while the utility is closed are picked up on the next launch.

---

## Documentation

- [Русская версия README (`docs/README_RU.md`)](docs/README_RU.md)
- [Architecture & Design Overview (`docs/PROJECT_OVERVIEW.md`, Russian)](docs/PROJECT_OVERVIEW.md) · [English version](docs/PROJECT_OVERVIEW_ENG.md)
- [User Guide (`docs/USER_GUIDE.md`, Russian)](docs/USER_GUIDE.md) · [English version](docs/USER_GUIDE_ENG.md)
