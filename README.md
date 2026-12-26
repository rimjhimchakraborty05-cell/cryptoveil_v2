# CryptoVeil v2

**Real-Time Browser and Endpoint Security Framework with Tamper-Evident Forensic Evidence**

> **Research Prototype Scope**: CryptoVeil is a Windows-oriented research prototype that unifies Chrome Manifest V3 browser observations and local OS endpoint telemetry into a shared asynchronous event pipeline (`EventBroker`), preserving records with SHA-256 hash chaining, domain-separated RFC 6962 Merkle trees, and Ed25519 checkpoint commitments. Findings record both detection reasons and analytical limits rather than serving as standalone proof of compromise. Controlled end-to-end measurements of accuracy, latency, and resource use remain future work.

---

## Architecture Overview

```
Browser Extension (Chromium MV3: Chrome, Edge, Brave)
        ↓  (Authenticated Local Bridge Token: 127.0.0.1:8765)
FastAPI Local Agent & Async Event Broker (Pub/Sub)
        ↓
Endpoint Sensors & Detection Engines
  ├── Process Watcher & Anti-Forensic Detector
  ├── Shannon Entropy Burst Watchdog (Ransomware >7.0 bits/byte)
  ├── Native Win32 Clipboard Watcher (SHA-256 Clipper Detection)
  ├── Network Engine (C2 Periodic Beaconing CoV < 0.15 + DGA Classifier)
  └── MITRE ATT&CK DSL Rule Engine
        ↓
Cross-Boundary Temporal Correlation Engine
  └── Connects Browser Navigation → Dropped Downloads → Process Execution → Entropy Bursts
        ↓
Desktop SOC Dashboard (8 Sections + Safe Demo Mode)
  ├── A. Overview & Multi-Device Health Strip
  ├── B. Workstation Device Inventory & Dynamic Offline Detection (>60s)
  ├── C. Browser Security & Shadow AI Service Governance
  ├── D. Endpoint Security & D3.js Process Lineage Graph
  ├── E. Alerts, Real-Time Stream & Correlated Incident Timelines
  ├── F. Tamper-Evident Forensics & Perceptual Diff Lab
  ├── G. Daily SOC Reports (PDF, CSV, JSON Export)
  ├── H. Settings, RBAC Operator Roles, SIEM Export & Host Containment
  └── Safe Demonstration Suite (Contained Latency Benchmarking)
        ↓
Tamper-Evident Forensics & Off-Host Preservation
  ├── SHA-256 Hash Chaining
  ├── RFC 6962 Domain-Separated Merkle Trees & Inclusion Proofs
  ├── Ed25519 Asymmetric Digital Signatures
  ├── Date-Wise Evidence Sealing & Inter-Day Links (prev_day_seal_hash)
  └── Off-Host Evidence Preservation (Local Demo Backup vs Remote Webhook / UNC Share)
```

---

## Key Features

1. **Manifest V3 Browser Extension**:
   - Real-time website risk assessment with HTTPS encryption verification, suspicious top-level domain checks, and typosquat detection.
   - Non-intrusive in-page security overlay card rendered inside an isolated Shadow DOM (`cryptoveil-risk-overlay-host`), respecting user display policies (`Medium & High Risk Sites Only`, `Every Supported Website`, `Extension Popup Only`).
   - Shadow AI service governance classifying requests into `Approved`, `Review Required`, or `Not Approved`.
   - Sensitive field obfuscation & DOM masking; zero storage of full clipboard text, passwords, or AI chat prompts.
   - Dynamic user profile and signed-in email discovery across Google Chrome, Microsoft Edge, and Brave.

2. **Authenticated Local Bridge & Multi-Device Inventory**:
   - Cryptographically secure 256-bit bridge token (`data/bridge_token.json`) with restricted Windows file permissions (`0o600`).
   - Token-based handshake protecting WebSocket (`/ws/extension`) and REST endpoints from rogue local processes or untrusted web pages.
   - Workstation inventory managing local and enrolled remote endpoints (`data/devices.json`), heartbeats, and dynamic offline status calculation (>60 seconds).
   - On-demand bridge token rotation with client re-pairing enforcement.

3. **Multi-Sensor Endpoint Detection**:
   - **Process Watcher**: Spawning and termination telemetry, parent-child lineage tracking, and anti-forensic detection (`wevtutil cl`).
   - **Shannon Entropy Burst Sensor**: Rapid file modification analysis flagging high-entropy writes (>7.0 bits/byte) matching ransomware behavior.
   - **Native Win32 Clipboard Watcher**: Event-driven `AddClipboardFormatListener` capturing rapid address swaps (<50ms) matching crypto clippers while storing only SHA-256 hashes (never raw passwords or sensitive text).
   - **Network Anomaly Engine**: Statistical C2 periodic beaconing analysis (Coefficient of Variation < 0.15) and Shannon character entropy DGA classifiers.
   - **MITRE ATT&CK DSL Engine**: Human-readable JSON detection rules mapped to ATT&CK techniques (T1055.012, T1059.001, T1047, T1218, T1036, T1070, T1486).

4. **Cross-Boundary Temporal Correlation & Incident Management**:
   - Multi-stage attack progression correlation connecting browser downloads, process execution, and anomaly bursts into unified incident timelines.
   - Clear event distinction: strictly distinguishes between observed events, suspicious indicators, confirmed incidents, and executed response actions.
   - Full lifecycle management (`New` → `Investigating` → `Resolved`), analyst assignment, notes threads, and immutable audit logs (`data/incidents.json`, `data/incident_audit.jsonl`).

5. **Tamper-Evident Forensic Evidence**:
   - Sequential SHA-256 hash chaining: $H_n = \text{SHA-256}(\text{canonical}(E_n) \parallel H_{n-1})$.
   - Domain-separated Merkle trees (RFC 6962: `0x00` leaf prefix, `0x01` internal node prefix).
   - Asymmetric Ed25519 digital signatures on checkpoints and seals.
   - **Date-Wise Evidence Sealing**: Daily evidence batches sealed into immutable records cryptographically linked to the previous calendar day via `prev_day_seal_hash`.
   - **Off-Host Evidence Preservation**: Clear separation between `LOCAL_BACKUP` (local demonstration mirror) and genuine off-host destinations (`REMOTE_WEBHOOK` HTTPS SIEM / `NETWORK_SHARE` UNC storage).
   - **Tampering & Clean-Up Demo**: Demonstrates live detection of modified evidence records and anti-forensic log deletion with side-by-side perceptual diff comparison and 1-click restoration.

6. **Desktop SOC Dashboard (8 Functional Sections + Safe Demo Mode)**:
   - **Overview**: System posture, multi-device metrics strip, agent bridge health, extension status, mini-topology map, and important recent alerts.
   - **Devices**: Workstation inventory table, dynamic offline status, sensor health breakdown, and enrollment modal.
   - **Browser Security**: Profile discovery, 1-click launch, Shadow AI activity, and risk assessment alerts.
   - **Endpoint Security**: Interactive D3.js process lineage graph, node inspector, MITRE technique matrix, and sensor telemetry.
   - **Alerts & Incidents**: Real-time asynchronous event stream with device filtering, severity/source/simulation filters, search, and JSON modal inspection.
   - **Forensic Evidence**: Pipeline visualizer, active Merkle root display, daily seals timeline, RFC 6962 inclusion proof verifier, and perceptual tamper lab.
   - **Reports**: Daily SOC report viewer with working PDF, CSV, and JSON downloads.
   - **Settings & Health**: Configurable thresholds, bridge pairing tokens, destination modes with connection testing, organization domain policies, Shadow AI governance, SIEM export, host containment, and RBAC administration.
   - **Safe Demonstration Mode**: Contained, non-destructive test suite for 8 distinct threat types with real-time detection latency benchmarking.

7. **Security Tool Integration & Endpoint Response**:
   - Standard event export in ArcSight Common Event Format (CEF:0), structured RFC 5424 Syslog, and normalized JSON proof bundles.
   - Host network containment and reversal using Windows Advanced Firewall (`netsh advfirewall`) with mandatory analyst justification and audit trail.

8. **Role-Based Access Control (RBAC)**:
   - Three operational roles: `Administrator`, `Security Analyst`, and `Read-Only User`.
   - PBKDF2-HMAC-SHA256 password security, 256-bit session tokens, dynamic UI control gating, and immutable administrative audit logs (`data/admin_audit.jsonl`).

---

## Quick Start on Windows

### 1-Click Launch (Recommended)
Double-click `start.bat` or run:
```powershell
.\start.bat
```
The script will configure Python virtual environments, install dependencies, create a desktop shortcut, and launch the native desktop application.

### Manual Launch
```powershell
cd cryptoveil_v2
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python desktop_app.py
```

### Browser Extension Pairing
1. In Chrome or Edge, navigate to `chrome://extensions` or `edge://extensions`.
2. Toggle **Developer mode** on.
3. Click **Load unpacked** and select the `extension/` directory.
4. Click the CryptoVeil icon in the browser toolbar to verify pairing. If required, copy the bridge token from the dashboard's **Settings & Health** tab and click **Pair Token**.

---

## Safe Demonstration Suite

All demonstration triggers are completely contained and non-destructive. Demonstration events are tagged with `[SIMULATED]` and include clear detection rationales:

```bash
# Ransomware entropy burst
POST /api/simulations/run/sim_ransomware_burst

# Clipboard clipper swap
POST /api/simulations/run/sim_clipboard_hijack

# Anti-forensic indicator removal
POST /api/simulations/run/sim_anti_forensic

# MITRE process hollowing
POST /api/simulations/run/sim_mitre_hollowing

# C2 periodic beacon
POST /api/simulations/run/sim_c2_beacon

# DGA domain query
POST /api/simulations/run/sim_dga_detection

# Phishing domain threat
POST /api/simulations/run/sim_browser_threat

# Shadow AI API exfiltration
POST /api/simulations/run/sim_shadow_ai

# Execute all simulations
POST /api/simulations/run/sim_all
```

---

## Technical & Operational Scope

- **User-Mode Telemetry Boundaries**: Process lifecycle and network metadata rely on user-mode polling (`psutil`) without kernel drivers or deep packet inspection; clipboard transitions store SHA-256 hashes only.
- **Findings as Investigation Signals**: Behavioral rules (MITRE ATT&CK patterns, Shannon entropy, write bursts, hostname heuristics, timing CoV) record both reasons and known limits rather than proof of compromise.
- **Reference Copy Independence**: Daily evidence summaries can be compared with independently protected reference copies (external HTTPS webhook or UNC share); a directory on the monitored host alone does not provide such independence.
