# CryptoVeil v2 — User Operations & Verification Guide

**CryptoVeil: A Real-Time Browser and Endpoint Security Framework with Tamper-Evident Forensic Evidence**

---

## 1. Quick Start & Windows Installation Guide

CryptoVeil is built for standard Windows workstations (Windows 10/11) and designed to run smoothly on an 8 GB RAM laptop without requiring unnecessary administrator rights.

### Normal Windows User Startup (1-Click)
Double-click `start.bat` or `Install_CryptoVeil_App.bat` in the project root:
```powershell
.\start.bat
```
This automatic script:
1. Detects an existing Python 3.10+ installation.
2. Creates and activates an isolated virtual environment (`.venv`).
3. Installs dependencies from `requirements.txt`.
4. Creates a desktop shortcut with an icon (`CryptoVeil.lnk`).
5. Launches the **CryptoVeil Desktop SOC Operations Interface** window.

### Running Headless or In Browser
If you prefer to run the agent in the console and open the dashboard in your regular browser:
```bash
python desktop_app.py
```
Or with CLI server mode:
```bash
python run.py --server
```
Then navigate to: `http://127.0.0.1:8765/dashboard/index.html`.

---

## 2. Authenticated Local Bridge & Extension Setup

To protect local telemetry from unauthorized local websites or rogue processes, CryptoVeil generates a 256-bit cryptographically secure bridge token (`data/bridge_token.json`) protected with restricted file permissions (`0o600`).

### Chromium Extension (Chrome, Microsoft Edge, Brave)
1. Open your browser's extension management page:
   - Google Chrome: `chrome://extensions`
   - Microsoft Edge: `edge://extensions`
   - Brave: `brave://extensions`
2. Enable **Developer mode** (toggle in the top-right corner).
3. Click **Load unpacked** and select the `extension/` folder inside the `cryptoveil_v2` project directory.
4. Click the **CryptoVeil** icon in your browser toolbar to open the extension popup:
   - Check the **Bridge Token Pairing** indicator.
   - If not automatically paired, open the **⚙ Settings & Health** tab on the desktop dashboard, copy the **Bridge Token**, click **Pair / Update Token** in the extension popup, paste the token, and click **Pair Token**.
   - The popup status indicator will turn green: `🟢 Bridge Token Paired`.
5. Configure your in-page notification display preference:
   - `Medium & High Risk Sites Only` (Recommended): Displays security overlay alerts only when visiting suspicious or high-risk domains.
   - `Every Supported Website`: In-page overlay appears on every navigation.
   - `Extension Popup Only`: Restricts all risk scores and indicators to the extension popup with zero in-page DOM injection.

### In-Page Security & Risk Overlays
- When browsing, the extension performs real-time domain heuristics (checking encryption protocols, suspicious top-level domains, typosquat patterns, and API exfiltration).
- A non-intrusive **In-Page Security Card** appears in the top-right corner of web pages using an isolated Shadow DOM (`cryptoveil-risk-overlay-host`), displaying the site's security score, HTTPS status, and plain-English detection rationale.
- Privacy Guarantee: Sensitive input fields (`password`, auth tokens) are masked, and full clipboard contents and AI chat prompts are strictly omitted from logs.

---

## 3. Desktop SOC Interface Walkthrough

The interface is structured into eight operational sections plus a safe demonstration lab:

### A. Overview
- **Multi-Device Summary Metrics**: Connected workstations count, disconnected count, active correlated incidents, and evidence transfer failures.
- **Overall System Posture**: Displays live security health (`SECURE / MONITORING ACTIVE`, `INVESTIGATION REQUIRED`, `CRITICAL`), bridge connectivity (`127.0.0.1:8765`), and extension connection count.
- **Role-Based Operator Switcher**: Instant switching between `Administrator`, `Security Analyst`, and `Read-Only User` with dynamically enforced UI permissions.
- **Sensor Status Strip**: Immediate health indicators for Process Watcher, Entropy Burst, Clipboard Watcher, Network Engine, and Chromium MV3 Extension.
- **Important Recent Alerts**: High-severity and critical detections with detection reasons and timestamps.

### B. Devices (Multi-Device Workstation Inventory)
- **Workstation Inventory Table**: Monitored endpoints across the organization with Device ID (`DEV-...`), hostname, OS version, IP address, connection status, sensor health breakdown, and extension bridge connectivity.
- **Dynamic Offline Detection**: Automatically marks workstations as `OFFLINE` if no heartbeat is received within 60 seconds (never reports a disconnected device as healthy).
- **Device Enrollment Modal**: Click **"➕ Enroll Workstation"** to enroll new remote or local workstation agents.
- **Host Containment Controls**: Rapidly isolate compromised workstations from the inventory table.

### C. Browser Security
- **Browser & Extension Hub**: Automatically scans host user profiles across Chrome, Edge, and Brave.
- **1-Click Launch with Extension**: Launches selected browser profiles with the extension pre-attached.
- **Shadow AI Governance**: Live detection log of API requests directed to generative AI platforms, categorizing them into `Approved`, `Review Required`, or `Not Approved`.
- **Phishing & Typosquat Alerts**: Records suspicious navigation events with calculated trust scores and domain risk assessments.

### D. Endpoint Security
- **Interactive Process Graph**: Force-directed D3 process hierarchy showing parent-child relationships, process lineages, and suspicious MITRE flags.
- **Process Node Inspector**: Click any node in the graph to inspect PID, PPID, executable path, command-line arguments, and triggered techniques.
- **MITRE ATT&CK Matrix**: Live visual indicators of observed adversarial behaviors (e.g., T1055.012 Process Hollowing, T1070 Indicator Removal, T1486 Data Encrypted for Impact).
- **Sensor Cards**: Live metrics for File Entropy Burst (>7.0 Shannon entropy), native Win32 clipboard monitoring, C2 periodic beaconing (Coefficient of Variation < 0.15), and DGA domain anomalies.

### E. Alerts and Correlated Incidents
- **Cross-Boundary Incident Management**: Automatically correlates multi-stage attack progressions (e.g. browser navigation followed by payload execution and high-entropy file encryption within a 15-minute sliding window).
- **Clear Event Classifications**: Strictly distinguishes between observed events, suspicious indicators, confirmed incidents, and response actions.
- **Incident Investigation Modal**:
  - Full chronological multi-stage timeline.
  - Lifecycle state management (`New` → `Investigating` → `Resolved`).
  - Analyst assignment and notes thread.
  - Immutable incident audit history.
- **Real-Time Stream**: Live asynchronous event feed with device filtering, severity filters, search, and JSON modal inspection.
- **Simulated Event Badges**: Demonstration events are clearly tagged with `[SIMULATED]` badges so they are never confused with real incidents.

### F. Forensic Evidence & Tamper-Evident Ledger
- **RFC 6962 Domain-Separated Merkle Tree**: Every event is hashed with SHA-256 (`0x00` leaf prefix) and grouped into verifiable cryptographic checkpoints (`0x01` internal node prefix).
- **Ed25519 Asymmetric Digital Signatures**: Each checkpoint and daily seal is cryptographically signed using an Ed25519 private key.
- **Date-Wise Evidence Sealing**: Click **"📅 Seal Current Day Evidence"** to seal the day's events into a cryptographic record chained to the previous day via `prev_day_seal_hash`.
- **Inter-Day Chain Verification**: Click **"🔍 Verify Daily Seals Chain"** to confirm that calendar days form an unbroken blockchain-style ledger.
- **RFC 6962 Inclusion Proof Verifier**: Query any sequence number to generate an $O(\log n)$ cryptographic audit path and verify inclusion against the signed Merkle root.
- **Perceptual Tamper & Clean-Up Demo**:
  1. Click **"2. Attack: Modify Stored Evidence"** or **"3. Attack: Clean Up / Delete Evidence"**.
  2. Click **"1. Verify Cryptographic Integrity"**: The audit engine detects the modified hash or missing entry.
  3. A side-by-side **Perceptual Diff** highlights the differences between the local host record and the authentic off-host replica.
  4. Click **"4. 1-Click Restore from Off-Host"** to restore pristine records from off-host storage.

### G. Reports
- **24-Hour SOC Reports**: Automated daily executive reports summarizing overall posture, browser telemetry, endpoint anomalies, and forensic integrity.
- **Export Formats**: Working download options for **PDF**, **CSV**, and **JSON**.
- **Archive to Everyday Off-Host Storage**: Saves reports into permanent compliance directories.

### H. Settings & Health
- **Endpoint Sensor Configuration**: Adjust Shannon entropy thresholds (default 7.0 bits/byte), burst count thresholds (default 5 writes/min), and watched paths.
- **Authenticated Local Bridge Pairing**: View and copy the bridge token or trigger key rotation.
- **Off-Host Evidence Destination**:
  - `LOCAL_BACKUP`: Local Demonstration Backup on this computer (academic prototype default).
  - `REMOTE_WEBHOOK`: Genuine off-host transmission to an external HTTPS REST / SIEM ingest URL.
  - `NETWORK_SHARE`: Independent network storage volume via Windows UNC path (`\\server\share`).
  - **Test Destination Connection**: Verifies remote reachability and write permissions.
- **Organization Domain Policies**: Whitelist and blacklist management, in-page risk notification modes.
- **Shadow AI Service Governance**: Add and update AI service classification (`Approved`, `Review Required`, `Not Approved`).
- **Security Tool Integration (SIEM Export)**: Export events in ArcSight CEF (CEF:0), RFC 5424 Syslog, or normalized JSON proof bundles.
- **Endpoint Response & Network Isolation**: Contain compromised endpoints using Windows Advanced Firewall (`netsh advfirewall`) with mandatory analyst justification and audit trail.
- **Role-Based Access Control (RBAC) & Audit Trail**: Manage user accounts and view immutable administrative audit logs.

---

## 4. Safe Demonstration Suite (Contained Attack Simulations)

The **⚡ Safe Demo Mode** tab allows security teams and evaluators to benchmark detection latencies across 8 contained, non-destructive threat simulations:

| # | Simulation Name | Behavior Simulated | Detection Engine & Technique |
|---|---|---|---|
| 1 | **Ransomware Burst** | Rapidly writes high-entropy pseudo-random bytes to temp files in the watch folder | Filesystem Entropy Sensor (Shannon > 7.0, T1486) |
| 2 | **Clipboard Address Swap** | Performs rapid clipboard replacement (<50ms) with benign test addresses | Native Win32 Clipboard Watcher |
| 3 | **Anti-Forensic Command** | Spawns a harmless process echoing indicator removal syntax (`wevtutil cl`) | Process Watcher (Defense Evasion, T1070) |
| 4 | **MITRE Process Hollowing** | Emulates `svchost.exe` spawned from unauthorized parent `powershell.exe` | MITRE Engine DSL Rule (T1055.012) |
| 5 | **C2 Periodic Beaconing** | Emulates regular outbound network requests with low interval variance (CoV < 0.15) | Network Engine Statistical Analyzer |
| 6 | **DGA Domain Anomaly** | Evaluates algorithmically generated domains with high character entropy and low vowel ratios | Network Engine DGA Classifier |
| 7 | **Browser Phishing Site** | Simulates navigation to a typosquatted domain (`paypa1-secure-verification.top`) | Browser Extension Domain Risk Heuristic |
| 8 | **Shadow AI Exfiltration** | Emulates background API queries to unauthorized generative AI platforms | Browser Content Script & WebRequest Filter |

All demonstration events:
- Are marked with `is_simulated: true`.
- Display a visible `[SIMULATED]` tag in the event stream and modals.
- Include plain-English detection rationales.
- Report real-time detection latencies (typically 5 to 45 ms) in the Latency Benchmark Console.

---

## 5. Running Automated Unit Tests

To verify all cryptographic, sensor, multi-device, and architectural guarantees:
```powershell
python -m unittest discover tests
```
The test suite validates 69 tests across:
- RFC 6962 Merkle tree domain separation and inclusion proofs (`test_merkle.py`).
- Shannon entropy calculations and burst windowing (`test_entropy.py`).
- Native Win32 clipboard monitoring and hashing (`test_clipboard.py`).
- C2 beacon coefficient of variation and DGA classifiers (`test_network_engine.py`).
- Authenticated local bridge tokens and pairing registry (`test_bridge_auth.py`).
- Date-wise evidence sealing, inter-day links, and tamper detection (`test_daily_seals.py`).
- Off-host storage modes, genuine off-host verification, and connectivity tests (`test_offhost_store.py`, `test_offhost_evidence.py`).
- Process lineage tracking and MITRE ATT&CK DSL rules (`test_process_lineage.py`).
- Browser profile discovery and telemetry ingestion (`test_browser_profiles.py`).
- Multi-device registry, enrollment, heartbeats, and dynamic offline calculations (`test_device_registry.py`).
- Temporal cross-boundary correlation engine, multi-stage attack progressions, and incident lifecycles (`test_correlation_engine.py`).
- Role-based access control (RBAC), password hashing, administrative audit trail, SIEM formats (CEF:0/RFC 5424), and domain/AI policies (`test_rbac_integration.py`).
