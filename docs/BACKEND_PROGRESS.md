# CryptoVeil v2 — Implementation & Verification Progress (`v2.0.2`)

**Current Build:** `2.0.2` (`UI-v2-Pipe-Build-2.0.2`) · Zero-TCP Architecture (`WebView2` + Windows SCM Service `CryptoVeilAgent` + Named Pipe v2 + Chrome/Edge Native Messaging)  
**Latest Release Installer (`v2.0.2`):** `build\release\CryptoVeilSetup.exe` (`C4592DEF2B33D945823AF9278B0938593115866303976458EDE477D5DB04AFAC`, `29.36 MB`, Unsigned / Authenticode `NotSigned`)  
**Matching Extension Archive:** `build\release\cryptoveil_extension_v2.0.0.zip` (`35E1908AC3D895A51316C127CD1F9D87081C93BE815A2ABB7632F8D6CC7477B0`)  
**Preserved Prior `v2.0.1` Rollback Installer:** `build\rollback\CryptoVeilSetup_prev_E5363436.exe`

---

## Completed Engineering Milestones

* **Phases 0–11 (`v2.0.0`–`v2.0.1`):** Zero-TCP architecture (`CryptoVeilDesktop.exe`, `CryptoVeilAgent.exe`, `\\.\pipe\CryptoVeilAgentV2`, `CryptoVeilBrowserHost.exe` pinned to `dhcgmnnjbcoienkjdgfijfdlpipfolco`), desktop startup failure/Retry UI, `WaitNamedPipe` guard (`231`/`2`/`121`), per-process `HostSessionId` stale-disconnect protection, `(kind, path)` file action preservation, instant `bridge_state_changed` pipe pushes, companion sleep/exit/logout lifecycle tracking, scoped `forensics.offhost_evidences`, and authenticated read-only `system.diagnostic_snapshot` inside **Settings → System Health**.
* **Phase 12 (`v2.0.2`):**
  - **Distinguished Scheduled vs. Manual Reports (`agent/reports/report_generator.py`, `agent/reports/scheduler.py`, `agent/reports/store.py`, `dashboard/js/dashboard.js`):** Added explicit `generation_mode` (`"scheduled"` vs `"manual"`) persisted in report JSON summaries and rendered cleanly in **Reports** preview & history list (`Scheduled UTC Rollover` vs `Manual Snapshot`).
  - **Release Parity Manifest & Refreshed Installation Checker (`packaging/build_release.ps1`, `packaging/verify_installation.ps1`):** Emitted `release_manifest.json` inside staged & installed `CryptoVeil\` containing exact `2.0.2` (`UI-v2-Pipe-Build-2.0.2`) SHA-256 checksums across executables, UI assets, extension files, and host manifests; updated `verify_installation.ps1` to validate installed files against both embedded `release_manifest.json` and optional `-ReferenceDir` staging.
  - **Verified on `v2.0.2` (`C4592DEF...`):** All 11 automated suites (`verify_phase10_paths.py`, `verify_phase7_live_demo.py`, `verify_phase4_workflows.py`, `verify_followup.py`, `verify_cookie_ui.py`, `verify_pass0..4`, `verify_phase3_network_and_build.py`) passed (`accept_to_visible_row_ms p95 = 55.27 ms`, `replay = 7.1 ms`, `misses = 0`, `duplicates = 0`), and `verify_installation.ps1` passed on `build\staging\CryptoVeil` (`rc=0`) while failing cleanly on the stale host `C:\Program Files\CryptoVeil\` (`rc=2`).

---

## Remaining Installed Windows Verification (`UNVERIFIED`)

Because no `CV-Check-*.txt`, `CV-Observe-*.txt`, or `CV-Features-*.txt` desktop reports exist, `C:\Program Files\CryptoVeil\` still holds pre-Phase 6/7 `2.0.0` binaries (`BF94F5C1...`), and the IDE sandbox denies SCM/Start shortcut/`GetExtendedTcpTable` (`win_rc=5`), installed checks on `v2.0.2` remain **Not run (`UNVERIFIED`)**.
