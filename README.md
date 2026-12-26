<p align="center">
  <img src="./cryptoveil.png" width="104" alt="CryptoVeil shield">
</p>

<h1 align="center">CryptoVeil</h1>

<p align="center">
  <strong>Real-time browser and endpoint security for Windows</strong>
</p>

<p align="center">
  <a href="#investigate-an-alert">Investigate an alert</a> ·
  <a href="#build-and-install">Build and install</a> ·
  <a href="#pair-a-browser">Pair a browser</a> ·
  <a href="#verify-live-events">Verify live events</a> ·
  <a href="#verify-the-evidence">Verify the evidence</a>
</p>

CryptoVeil puts browser warnings, process launches and file changes on one timeline. Analysts can trace an alert back to the events that triggered it, record their assessment and verify the signed evidence later.

**Windows x64** · App **v2.0.2** · Manifest V3 extension **v2.0.0** · [Verification status](#project-status)

## Investigate an alert

**Example:** The extension flags a suspicious site. Four minutes later, Word starts PowerShell on the same PC.

1. **Check the browser signal.** In **Browser Security → Website Risk Analysis**, review the flagged domain and the reasons behind its score.
2. **Inspect the process.** The [Office child-process rule](process_rules.json) matches `WINWORD.EXE` starting `powershell.exe`. The [MITRE ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/) tag identifies the behavior to investigate.
3. **Review the timeline.** The [correlation engine](agent/engines/correlation_engine.py) can link a browser warning to a process alert or a burst of high-entropy file writes on the same device within 15 minutes. Check the process ancestry: timing alone cannot show that the site launched PowerShell.
4. **Document the investigation.** In **Alerts and Events**, open the finding, select **Investigating**, add a note and choose **Save Assessment**. Select **View evidence path** to inspect the audit record.

## How it works

```mermaid
flowchart TD
    Browser["Chrome or Edge extension"] -->|Native Messaging| Host["Browser host"]
    Host -->|Named pipe| Agent("CryptoVeilAgent service")
    Sensors["Process, file and network sensors"] --> Agent
    Tray["Tray companion"] -->|Clipboard hash and timing| Agent
    Agent --> Live["Live events and SQLite replay"]
    Agent --> Audit["Hash chain and signed checkpoints"]
    Live --> UI["WebView2 dashboard"]
    Audit --> UI
    Audit --> Copy["Reference copy"]
    style Agent fill:#103354,stroke:#26a8c2,color:#ffffff,stroke-width:2px
    style Audit fill:#e5f7f4,stroke:#188678,color:#0d4740
```

The [Python service](agent/core/service_runtime.py) monitors the workstation in the background. The [Manifest V3 extension](extension/background.js) connects through a [native browser host](native_hosts/CryptoVeilBrowserHost/Program.cs). The [C# desktop app](native_hosts/CryptoVeilDesktop/Program.cs) receives updates over a Windows named pipe and requests missed events after reconnecting. The installed app needs no local web server.

## Dashboard

| Dashboard section | What to look for |
| --- | --- |
| **Overview** | Investigations that need attention, monitoring gaps and the latest sync. |
| **Browser Security** | Paired account, website risk, possible use of AI services (Shadow AI), and the `Secure`, `HttpOnly` and `SameSite` cookie attributes. |
| **Endpoint Security** | Process ancestry, file changes, rapid clipboard replacements and network connection patterns. |
| **Alerts and Events** | Search by filename or event ID. Filter by time, severity, source or status. |
| **Forensic Evidence** | Inspect a record, follow its [Merkle path](dashboard/js/merklePath.js) and compare daily seals. |
| **Reports** | Export a [daily report](agent/reports/report_generator.py) as PDF, CSV or JSON. Check the UTC cutoff and separate validation counts. |
| **Settings & Health** | Adjust monitored directories and exclusions, review sensor diagnostics and configure a reference destination. |

## Build and install

Already have `CryptoVeilSetup.exe`? Skip to step 3. To build from source, choose **Code → Download ZIP** and extract it, or clone this repository. The older `agent/server` HTTP code is [excluded from the Windows build](packaging/CryptoVeilAgent.spec).

1. **Prepare Windows x64.** Use 64-bit Python (3.11 or 3.12 recommended), [.NET Framework 4.8](https://dotnet.microsoft.com/en-us/download/dotnet-framework/net48) with `csc.exe`, the [WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) and [Inno Setup 6](https://jrsoftware.org/inno-setup/downloads). Open the folder that contains [requirements.txt](requirements.txt) and `packaging`.

   The runtime and SDK are separate. Download the stable [WebView2 SDK package](https://www.nuget.org/packages/Microsoft.Web.WebView2), extract the `.nupkg` as a ZIP and create `native_hosts\bin`. Copy these three files into it:

   | SDK folder | Files to copy |
   | --- | --- |
   | `lib\net462` | `Microsoft.Web.WebView2.Core.dll` and `Microsoft.Web.WebView2.WinForms.dll` |
   | `runtimes\win-x64\native` | `WebView2Loader.dll` |

2. **Build from the repository root** in PowerShell. The [build script](packaging/build_release.ps1) uses the active Python environment and recreates the staging and release folders.

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt pywin32 pyinstaller
   powershell -NoProfile -File .\packaging\build_release.ps1 -BuildInstaller
   ```

3. **Install and sign in.** Run the installer as administrator. A local build writes it to `build\release\CryptoVeilSetup.exe`. Open **Start → CryptoVeil**. Select **Enroll Admin** on first launch, or **Sign In** on an existing installation.

## Pair a browser

1. Go to **Browser Security → Extension Setup** and select Chrome or Edge.
2. Open `chrome://extensions` or `edge://extensions` in the browser profile you want to monitor. Enable **Developer mode**, select **Load unpacked**, and choose the installed extension folder shown by the app. The default is `C:\Program Files\CryptoVeil\extension`.
3. In CryptoVeil, select **Generate Pairing Challenge**. Within **120 seconds**, enter both the **Challenge ID** and the full **One-Time Code** in the extension popup. Select **Confirm**.
4. Check that **Current bridge** and the popup show **Connected**, the same masked account and the same pairing reference.

Browser events are scoped to the active pairing. Users with device access can review endpoint events before pairing.

**Data handling:** The [extension](extension/manifest.json) requests site and cookie access. Its audits report cookie attributes without cookie values. The tray companion sends clipboard hashes and timing. Event records can include domains, file paths and command lines.

## Verify live events

Check the installed service and files from PowerShell:

```powershell
Get-Service -Name CryptoVeilAgent
powershell -NoProfile -File "$env:ProgramFiles\CryptoVeil\verify_installation.ps1"
```

The service should show `Running`. Review the [installation checker](packaging/verify_installation.ps1) output for missing files or browser host registrations. Then confirm that events reach the dashboard:

| Action | Expected observation |
| --- | --- |
| Save `cv-check.txt` in the default watched folder, `C:\ProgramData\CryptoVeil\watch`. | Search **Alerts and Events → All events** for the filename. A routine save should appear as an observation, even when there are no alerts. |
| Close the dashboard window, save `cv-background.txt` in the same folder, then reopen CryptoVeil. | Find the second file with its original event time. Closing the window keeps the tray companion running. |
| Visit `https://example.org/` in the paired browser. | Check **Browser Security → Browser Events** for `example.org` and compare the site assessment with the popup. |

For missing files, check **Settings & Health → Sensor Configuration → Monitored Directories** and the exclusion list. For other gaps, use **Settings & Health → System Diagnostics**. Clipboard monitoring requires a signed-in tray session. Windows permissions can limit network visibility.

## Verify the evidence

Select a file event and open **View evidence path**. Its **record hash** covers the event, sequence number and previous record hash. It is not a checksum of the file's contents.

- **Record and link:** CryptoVeil recomputes the SHA-256 record hash and checks its link to the previous record.
- **Inclusion and signature:** By default, a batch of 25 records forms a [Merkle tree](agent/forensics/merkle_tree.py). The service signs the root with Ed25519. **Awaiting checkpoint** means the record is stored but its batch has not been signed yet. Once sealed, select **Verify proof** and check inclusion, signature and signer trust separately.
- **Daily seal:** The [audit logger](agent/forensics/audit_logger.py) links each UTC day’s seal to the preceding seal. Select **Verify Daily Seals** to check those links.

For a copy outside the workstation, configure a protected network share or HTTPS destination under **Settings & Health → Evidence Storage & Reference Copy Destination**. The default backup is local. A webhook status of **Sent** means the endpoint accepted the request. It does not verify the stored copy.

Integrity checks describe the stored records. They cannot establish that every event was captured or that a flagged action was malicious.

## Project status

The [v2.0.2 engineering notes](docs/BACKEND_PROGRESS.md) report 11 passing automated suites against the staged build. Verification of the installed application on Windows is **pending**. The [continuity check](packaging/run_continuity_check.py) runs in an isolated environment. Use the [live checks](#verify-live-events) above to assess your installation.
