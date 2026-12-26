# CryptoVeil v2 — Execution & User Guide
### Real-Time Browser and Endpoint Security Framework with Tamper-Evident Forensic Evidence

---

## 1. Overview

CryptoVeil is a unified, real-time cybersecurity framework designed to monitor workstation activity across browser and operating-system boundaries while preserving incident evidence in a cryptographically verifiable, tamper-evident ledger.

### Key Components
1. **Windows Endpoint Agent & Sensors**: Real-time process lifecycle watcher, parent-child lineage graph, clipboard rapid swap/hijack detection, filesystem Shannon entropy monitor (ransomware burst detection), and network C2/DGA anomaly detector.
2. **Chromium Extension (Manifest V3)**: Real-time website trust scoring, typosquatting interceptor, visual credential masking, DOM value obfuscation, and Shadow AI API egress monitoring.
3. **Authenticated Local Bridge & Async Event Broker**: Mutual token-authenticated ingestion over localhost (`127.0.0.1:8765/ws/extension`), schema validation, normalization, and pub/sub event distribution.
4. **Desktop SOC Dashboard**: Modern light-themed Operations Center with live process graph topology, active sensor health, threat alerts, dynamic rule management, and connected browser evidence feeds.
5. **Tamper-Evident Forensic Ledger**: SHA-256 canonical hash chaining (`H_n = SHA-256(canonical(E_n) || H_{n-1})`), RFC 6962 domain-separated Merkle trees, Ed25519 digital signatures, date-wise cryptographic sealing, and synchronous hash check-up audit trails.

---

## 2. How to Download & Run on Any Computer or Laptop

CryptoVeil is packaged as a portable, standalone application suite that runs on any modern Windows workstation (Windows 10, Windows 11, Windows Server 2019/2022).

### Prerequisites
- Any Windows PC or laptop (Windows 10, Windows 11, Windows Server).
- Optional: Python 3.10+ (only if running from source; if using the pre-compiled `CryptoVeil.exe`, **zero installation is required**).

### Step 1: Download & Extract
1. Download or copy the portable package: `CryptoVeil_Windows_v2.0.zip` (located in your folder or Downloads).
2. Right-click the `.zip` file and select **Extract All...** to any location on your device.

### Step 2: 1-Click Launch
Inside the folder, double-click:
```bat
start.bat
```
*What `start.bat` does automatically:*
- If the compiled standalone executable (`dist\CryptoVeil\CryptoVeil.exe`) is present, it launches it **instantly with zero dependencies**.
- If running from source, it auto-detects Python, auto-installs requirements on first run, and launches the desktop app.
- Launches CryptoVeil in a **dedicated, frameless native desktop window** using Microsoft Edge / Chrome Application Mode.
- Automatically creates a desktop shortcut (`CryptoVeil.lnk`) on your Desktop.

*Alternative Launchers:*
- **Direct Standalone Executable:** Double-click `dist\CryptoVeil\CryptoVeil.exe` (runs directly without any command prompt).
- **Silent Launcher (No command prompt):** Double-click `Launch_CryptoVeil.vbs`.
- **PowerShell Launcher:** Right-click `start.ps1` → **Run with PowerShell**.
- **Web Browser Access:** Navigate to `http://127.0.0.1:8765/dashboard/index.html`.

---

## 3. How to Install and Connect the Browser Extension

The companion extension monitors browser activity (visited sites, typosquatting, Shadow AI, credential forms) and streams security telemetry into CryptoVeil through the authenticated local bridge.

### Supported Browsers
- Google Chrome
- Microsoft Edge
- Brave Browser
- Opera / Vivaldi / Chromium

### Installation Steps
1. Open your browser and navigate to the Extensions manager:
   - **Chrome**: `chrome://extensions`
   - **Edge**: `edge://extensions`
   - **Brave**: `brave://extensions`
2. Enable **Developer mode** using the toggle switch in the top-right corner.
3. Click the **"Load unpacked"** button in the top-left toolbar.
4. Browse to and select the `extension` folder located inside your CryptoVeil folder:
   ```
   <Path_To_CryptoVeil>\extension
   ```
5. The **CryptoVeil Security** shield icon will appear in your browser's toolbar. Pin it for easy access.

### Extension Pairing & Status
- The extension automatically pairs with the companion agent via the local bridge token (`127.0.0.1:8765/ws/extension`).
- Open the extension popup by clicking the shield icon:
  - If it says **ONLINE (Connected)**, the extension is actively streaming.
  - If it says **Local Bridge Unpaired**, click **Pair Token**, paste the bridge token shown in the dashboard's Chrome Extension tab, and click **Save**.
- In the dashboard under the **Chrome Extension** tab, you will see your **Active Connected Browser Account** card displaying:
  - Connected Browser Account / Client ID
  - Connection Status (`● ACTIVE & STREAMING EVIDENCES`)
  - Browser Engine (e.g. Google Chrome MV3)
  - Bridge Authentication (`✓ 256-Bit Token Verified`)
  - Real-time Evidences stream table logging visited sites, trust scores, and ledger hashes.

---

## 4. Real-Time Actions & Verification Walkthrough

CryptoVeil runs live on your machine with actual operating system sensors and detection engines:

### 1. Process Lifecycle & Lineage Topology
- Launch an application (e.g. open `powershell.exe` or `notepad.exe`).
- Switch to the **Live Dashboard** or **Windows Sensors** tab in CryptoVeil.
- The **Live Process Topology** dynamically renders the new process node connected to its parent process in real time.
- Terminating the application immediately removes it from the active graph.

### 2. MITRE ATT&CK & Custom Detection Rules
- Try running an administrative command like:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass
  ```
- CryptoVeil's MITRE engine triggers rule **T1059.001 (Suspicious PowerShell Invocation)**.
- The alert appears instantly in the real-time observation stream, increments the threat counter, and highlights the rule in the **Threat Detection** tab.

### 3. Rapid Clipboard Hijack Detection
- Copy text rapidly or simulate automated crypto-wallet address replacement.
- The **ClipboardWatcher** Win32 listener detects rapid clipboard modification under 250ms and flags a `sensor.clipboard.swap` event.

### 4. Ransomware Filesystem Entropy Monitor
- The entropy sensor monitors local file activity using Shannon Entropy calculations (`H = -∑ p_i log2 p_i`).
- High-entropy file encryption bursts (>7.2 bits/byte) are immediately flagged under rule **T1486 (Data Encrypted for Impact)**.

### 5. Browser Threat & Shadow AI Interception
- Navigate to websites in your browser:
  - High-risk or typosquatted domains receive observable risk evaluations.
  - Accessing AI endpoints (e.g., OpenAI API or Claude API) is intercepted by the **Shadow AI Egress Monitor** and logged under the connected browser account.

### 6. Synchronous Cryptographic Hash Check-Up
- Navigate to the **Reports & Evidence** tab.
- Click **"Synchronous Hash Check-Up"**:
  - Automatically loads the previous day's sealed off-host anchor hash (`H_{n-1}`) and the current live audit trail hash (`H_n`).
  - Verifies the unbroken SHA-256 chain and Merkle root signature in real-time.
  - Displays: `SYNCHRONOUS CHECK-UP: VALID / UNBROKEN CHAIN ✓`.
- Click **"Generate Report Now"** or download daily SOC reports in **PDF, CSV, or JSON** format.

### 7. Administrator Role Management
- To manage detection rules (create, toggle, or delete rules):
  - In the top header role switcher, select **Admin (`cryptoveil14@gmail.com`)**.
  - Click **"Create Detection Rule"** to add custom process patterns, regex matching, or MITRE IDs.
  - Regular user accounts (`analyst@enterprise.corp`) operate in read-only mode and are prevented by RBAC guards from modifying rules.

---

## 5. Stopping or Uninstalling CryptoVeil

- To close the application, simply close the desktop window.
- If running from a terminal, press `Ctrl + C`.
- To completely remove CryptoVeil, remove the extension from `chrome://extensions` and delete the folder. No registry or system modifications remain.

