# NetInterfaceLock Project Overview: What, How, and Why

## 1. Why this project was created (problem and goal)

Many Windows network applications (messengers, browsers, service clients, Electron/Node apps) automatically switch to any available internet exit if the primary channel (e.g. a VPN interface, Ethernet, or a dedicated modem) disconnects or reconnects. The standard Windows Firewall does not solve this reliably in a **fail-closed** model:

- In Windows Firewall, a `Block` rule always outweighs `Allow`, so the "allow only adapter X" model has to be emulated by denying *all other* interfaces.
- When a new USB modem or mobile hotspot connects, there is a race-condition window between the adapter appearing and the rules being updated — during that window the application can "leak" to the network.
- Modern applications often consist of a tree of child processes, or ship as **MSIX / Desktop Bridge** packages, where the folder path under `C:\Program Files\WindowsApps\...` changes on every version update.

**The goal of `NetInterfaceLock`** is to give Windows 10/11 x64 users a compact, self-contained tool that binds selected applications (and, optionally, the system default browser) strictly to a single allowed network interface (or to local `loopback` only), on a **fail-closed** basis: if the allowed adapter is disabled or disappears, traffic from the protected programs is immediately blocked at the OS kernel level, even if the utility itself is closed.

---

## 2. What was actually built (solution composition)

The project is implemented in **C# / .NET 8 (`net8.0-windows`, WinForms, `x64`)**, with no external NuGet dependencies in the main application and without launching `powershell.exe` / `cmd.exe` / `schtasks.exe` to manage the system.

### 2.1. Application modules (`src/NetInterfaceLock`)

| Area | Files | Purpose |
|---|---|---|
| Entry point and configuration | `Program.cs`, `app.manifest`, `Core/ConfigService.cs`, `Core/Models/*` | `requireAdministrator` manifest, single-instance control (`Mutex` + `EventWaitHandle`), atomic `config.json` write next to the `.exe` with backup on corruption. |
| Network adapters | `Interop/IpHlpApiNative.cs`, `Core/NetworkMonitorService.cs`, `Core/AdapterRebindResolver.cs` | Reads adapters via `GetAdaptersAddresses` (including the diagnostic `IP_ADAPTER_IPV6_ENABLED` flag), monitors `NotifyIpInterfaceChange` with a 150 ms debounce, safely re-binds on `LUID`/`GUID` change. |
| WFP filtering engine | `Interop/WfpNative.cs`, `Core/IWfpEngineService.cs`, `Core/WfpFilterSpecBuilder.cs`, `Core/WfpEngineService.cs` | Direct P/Invoke into `fwpuclnt.dll`: a dedicated persistent provider and sublayer, transactional filter synchronization on both the IPv4 and IPv6 layers. |
| Process, MSIX, and browser analysis | `Interop/ProcessNative.cs`, `Core/SystemBinaryGuard.cs`, `Core/ProcessTreeScanner.cs`, `Core/PackageRefreshService.cs`, `Core/DefaultBrowserDetector.cs`, `Core/ProcessTerminator.cs` | Walks the process tree, guards against system binaries, supports `PackageFamilyName` / AppContainer SID and Desktop Bridge MSIX, auto-detects the system default HTTPS browser, gracefully terminates a group's processes (`WM_CLOSE` → `Kill`). |
| Self-test and autostart | `Core/SelfTestService.cs`, `Interop/TaskSchedulerCom.cs` | Isolated WFP self-test in a dynamic session against the built-in `curl.exe`, scheduled task setup via the `Schedule.Service` COM API with `TASK_RUNLEVEL_HIGHEST` and `--minimized`. |
| Coordinator and WinForms UI | `Core/ProtectionCoordinator.cs`, `UI/MainForm.cs`, `UI/ProcessPickerForm.cs`, `UI/TrayIconManager.cs`, `UI/TrayIconRenderer.cs` | A single state machine, a compact window (minimizes to tray), an adapter table with an IPv6 indicator, an app-group tree with a live process counter, a programmatically-rendered 3-color tray icon. |

### 2.2. Isolated tests (`tests/NetInterfaceLock.Tests`)

A suite of **45 unit tests** built on `xUnit`:
- `ConfigServiceTests.cs` — serialization of all settings (including `ExcludedExecutablePaths`), behavior when `config.json` is missing or corrupted.
- `AdapterRebindResolverTests.cs` — rebinding by `LUID`, `InterfaceGuid`, a unique `Name + Description` pair, and strict refusal on ambiguity.
- `WfpFilterSpecBuilderTests.cs` — rule and weight computation for `SelectedAdapter`, `LoopbackOnly`, `BlockExternalIpv6`, a missing adapter, plus size/offset verification of the `WfpNative` and `IpHlpApiNative` Win64 structs.
- `ProcessScannerTests.cs` — blocking system directories/binaries, protection against scanning shared root directories, process tree traversal, single `.exe` addition without folder scanning (`CreateSingleExecutable`), honoring `ExcludedExecutablePaths`, path rebuilding on MSIX updates (including preserving old paths on an empty scan and keeping third-party `.exe` files outside the old package folder), browser command-line parsing.
- `SelfTestAndCoordinatorTests.cs` — evaluation of self-test probe results and `ProtectionCoordinator` checks (including adapter disable via the `InterfacesChanged` event, removing a single `.exe` from a group, thread-safe `StateChanged` invocation outside `_gate`, browser auto-protection, and `EmergencyReset`) against isolated stubs.

---

## 3. How it works, and why these choices were made

### 3.1. Windows Filtering Platform (WFP) rule architecture

Instead of Windows Firewall, native **WFP (`fwpuclnt.dll`)** was chosen, at the `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `FWPM_LAYER_ALE_AUTH_CONNECT_V6` layers:

- **Isolation:** dedicated persistent objects `MainProviderGuid` (`8E3B9C10-5F4A-4B8E-9C11-2D7A4E0B1001`) and `MainSubLayerGuid` (`8E3B9C10-5F4A-4B8E-9C11-2D7A4E0B1002`) are created, with a sublayer weight of `0x7FFF`. All updates happen inside a transaction (`FwpmTransactionBegin0` / `FwpmTransactionCommit0`), which rules out partially-applied rule sets.
- **Rule priority per target** (`ALE_APP_ID` for `.exe` files or `ALE_PACKAGE_ID` for AppContainer SIDs):
  1. **Weight `15` (`Permit` Loopback):**
     - on IPv4: `FWP_CONDITION_FLAG_IS_LOOPBACK` + the `127.0.0.0/8` subnet (in host byte order);
     - on IPv6: `FWP_CONDITION_FLAG_IS_LOOPBACK` + `::1/128`, plus a separate rule for `::ffff:127.0.0.0/104` (so that local IPC in Electron/Node and dual-stack sockets connecting to `127.0.0.1` via IPv4-mapped IPv6 is never blocked).
  2. **Weight `10` (`Permit` Allowed Adapter):** created only in `SelectedAdapter` mode, when the adapter is found in the system and its `NET_LUID` is known. This rule is not created on the IPv6 layer if **"Block external IPv6 for protected applications"** is enabled — this way external IPv6 is blocked without disabling the `TCP/IPv6` binding on the network adapters themselves.
  3. **Weight `1` (`Block` All Outbound):** an unconditional deny of outbound connections on both the V4 and V6 layers.
- **Resilience (fail-closed):** filters, the sublayer, and the provider are all created with `*_FLAG_PERSISTENT` flags, so protection keeps running inside BFE after the UI is closed, the process crashes, or Windows reboots. If the allowed adapter disappears or is disabled, the weight-`10` rule is either absent or cannot route traffic, and any new adapter (e.g. a freshly plugged USB modem) is instantly blocked by the weight-`1` rule, with no race-condition window.

### 3.2. Safe auto-rebinding of virtual adapters (`AdapterRebindResolver`)

Virtual and USB adapters can change their `LUID` (and sometimes `InterfaceGuid`) after a reboot or driver recreation. To avoid forcing the user to re-select the interface every time, while still preventing a leak through a similar-looking unrelated adapter:
1. First, an exact `LUID` match is sought (`Luid != 0`).
2. If `AutoRebindAdapter` is enabled, a search by unique `InterfaceGuid` is performed.
3. If the GUID has changed and `AllowNameDescriptionRebind` is enabled, an exact `Name + Description` pair match is checked — **rebinding is allowed only if exactly one such adapter is found**. If the system has two identical modems (`>= 2`), rebinding is rejected and the interface stays in a "not found" state (fail-closed).

### 3.3. Handling the process tree, MSIX, and the default browser

- **System guard (`SystemBinaryGuard`):** strictly forbids adding files from `%WINDIR%\System32`, `SysWOW64`, `WinSxS`, `SystemApps`, the `%WINDIR%\*` root, and system/shared processes (`conhost.exe`, `svchost.exe`, `dllhost.exe`, `runtimebroker.exe`, `werfault.exe`, `explorer.exe`, `curl.exe`, etc.). When walking the process tree, climbing to the parent stops at `explorer.exe`, `services.exe`, `svchost.exe`, `cmd.exe`, terminals, and system processes, and shared runtimes from unrelated directories (`dotnet.exe`, `msedgewebview2.exe`, etc.) are not auto-captured. Recursive scanning of shared roots such as `C:\`, `Program Files`, `WindowsApps`, `Downloads`, `AppData` is also forbidden.
- **MSIX and Desktop Bridge:** via `GetPackageFamilyName`, `TokenIsAppContainer`, `DeriveAppContainerSidFromAppContainerName`, and `FindPackagesByPackageFamily` / `GetPackagePathByFullName`, the utility obtains both the `AppContainerSid` (for `FWPM_CONDITION_ALE_PACKAGE_ID`) and the current package directory. For Desktop Bridge packages (running without AppContainer), every 30 seconds and at startup **all** non-system `.exe` files inside the new package version folder are rescanned: on an empty scan (e.g. due to ACLs) the previous paths are kept, and on a version update only the paths from the old `InstallDirectory` are replaced, while other binaries that still exist on disk are preserved.
- **Deadlock protection for UI notifications:** in `ProtectionCoordinator`, the `StateChanged` event is raised strictly after the `_gate` lock is released, which rules out a mutual deadlock between the background `InterfacesChanged` event and synchronous UI calls.
- **Default browser:** `DefaultBrowserDetector` reads the current `https` association (`UserChoice` → `ProgId` / `AssocQueryStringW`), extracts the `.exe` path, detects the browser's MSIX package if needed, scans the safe install folder, and — when the checkbox is enabled — automatically keeps the rules up to date if the default browser changes in the OS.

### 3.4. Isolated self-test, with no temporary `.exe` files

- `SelfTestService` uses a separate **dynamic WFP session** (`FWPM_SESSION_FLAG_DYNAMIC`) and separate GUIDs (`SelfTestProviderGuid` / `SelfTestSubLayerGuid`), so the OS automatically removes the test filters as soon as the handle is closed, on any failure; in addition, every time the utility starts it cleans up any "orphaned" test filters left over from a previous run.
- The built-in `C:\Windows\System32\curl.exe` is used as the test client (`UseShellExecute = false`, `CreateNoWindow = true`), with no temporary `.exe` files unpacked into `%TEMP%` (so as not to trigger antivirus heuristics).
- The check is deterministic and requires no access to the external internet:
  1. Verifying Loopback is permitted, via a temporary in-process `TcpListener` on `127.0.0.1`.
  2. Verifying external egress is blocked, against `http://192.0.2.1:80/` (RFC 5737 TEST-NET-1): with `Block All` active, WFP instantly rejects the `connect()` call with an access error (`Permission denied` / `WSAEACCES`), rather than waiting for a network timeout.

### 3.5. Limitations and verification status

- **System DNS client (`dnscache` / `svchost.exe`):** per the project requirements, the system `svchost.exe` process is not blocked. This means outbound traffic from the protected applications themselves is fully blocked when the allowed adapter goes down, but their calls into the system resolver may still trigger DNS queries made on behalf of `svchost.exe`.
- **Desktop Bridge MSIX while the utility is closed:** if a full-trust MSIX app (without AppContainer) updates its folder version inside `WindowsApps` while `NetInterfaceLock.exe` is completely closed, the `.exe` paths are updated the next time the utility launches.
- **Current verification status:** all **45 unit tests** pass against mocks and pure logic; the project has been successfully published as a standalone `publish/NetInterfaceLock.exe` (`161,762,392` bytes). Live `.exe` runs and real `fwpuclnt.dll` / `curl.exe` calls are not exercised by the automated tests.
