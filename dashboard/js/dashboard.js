/**
 * dashboard.js — CryptoVeil Desktop Security Operations Center Controller
 *
 * Security & Scope Model:
 *   - Uses CryptoVeilBridgeScope for strict single-binding session authority.
 *   - Fails closed on browser/account views unless server verifies exact binding.
 *   - Never queries unscoped shared endpoints (/api/browser/connected_clients,
 *     /api/browser/profiles, /api/auth/status, /api/events, /ws/dashboard).
 *   - Separates device telemetry ("Device evidence") from browser account activity.
 *   - Uses CryptoVeilMerklePath for Web Crypto RFC 6962 evidence path inspection.
 */
'use strict';

(() => {
  const MAX_EVENTS = 300;
  const STALE_THRESHOLD_MS = 15000;

  const SECTION_TITLES = {
    overview:  'Overview',
    browser:   'Browser Security',
    endpoint:  'Endpoint Security',
    alerts:    'Alerts and Events',
    forensics: 'Forensic Evidence',
    reports:   'Reports',
    settings:  'Settings and System Health',
  };

  const state = {
    activeSection: 'overview',
    activeBrowserSubtab: 'b-overview',
    activeEndpointSubtab: 'e-process',
    inFlight: new Set(),

    scopedEvents: [],
    deviceEvents: [],
    seenEventIds: new Set(),
    eventById: new Map(),
    incidentsById: new Map(),
    incidentsByEventId: new Map(),
    unsavedNoteDrafts: new Map(),
    selectedBrowserEventId: null,
    activeDrawerEvent: null,

    alertsSubtab: 'investigations',
    newAlertsPendingCount: 0,
    forensicsReturnContext: null,
    forensicsIncidentEvents: [],
    pipeConnected: true,
    pipeError: '',
    appVersion: '2.0.2',
    uiBundleId: 'UI-v2-Pipe-Build-2.0.2',

    unreadNotifs: [],
    unreadCount: 0,

    sensorsData: null,
    statusData: null,
    activeProcesses: [],
    processGraph: { nodes: [], edges: [] },
    graphSvg: null,
    graphZoom: null,

    installedBrowsers: [],
    selectedBrowserId: 'chrome',

    rules: [],
    selectedRuleCategory: 'all',

    selectedReportDate: null,
    reportsList: [],
    activeBlobUrls: [],

    currentUser: null,
    settingsOriginal: {
      entropy_threshold: '7.2',
      burst_count_threshold: '8',
      destination_type: 'LOCAL_BACKUP',
      remote_url: '',
      network_share_path: '',
    },
    dirtySensors: false,
    dirtyStorage: false,

    forensics: {
      chain: 'Pending Verification',
      merkle: 'Pending Verification',
      sig: 'Pending Verification',
      daily: 'Pending Verification',
      transfer: 'Verification Unavailable',
      transferHint: 'Local backup alone is not host-independent',
      lastVerif: 'Not Verified',
    },

    lastLoadedBindingId: null,
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? '').replace(/[&<>"']/g, ch => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[ch]));
  }

  function formatTime(ts) {
    if (!ts) return 'Unavailable';
    const d = typeof ts === 'number'
      ? new Date(ts > 1e12 ? ts : ts * 1000)
      : new Date(ts);
    return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString();
  }

  function formatDateTime(ts) {
    if (!ts) return 'Unavailable';
    const d = typeof ts === 'number'
      ? new Date(ts > 1e12 ? ts : ts * 1000)
      : new Date(ts);
    return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString();
  }

  function setBadge(el, text, tone = 'neutral') {
    if (!el) return;
    el.textContent = text;
    el.className = `badge ${tone}`;
  }

  function toast(msg) {
    const stack = $('toast-stack');
    if (!stack) return;
    const item = document.createElement('div');
    item.className = 'toast-item';
    item.textContent = msg;
    stack.appendChild(item);
    setTimeout(() => item.remove(), 4200);
  }

  function isBrowserScopeReady() {
    const snap = bridgeScope.getSnapshot();
    return Boolean(snap.authenticated && snap.bindingId && snap.scopes.browser);
  }

  function isDeviceScopeAllowed() {
    const snap = bridgeScope.getSnapshot();
    if (snap.authenticated || snap.userAuthenticated) return Boolean(snap.scopes.device);
    return snap.status === 'transport_only';
  }

  function getAuthHeaders() {
    return { 'Content-Type': 'application/json' };
  }

  function isAdminUser() {
    return Boolean(state.currentUser?.is_admin);
  }

  async function apiFetchJson(key, path, options = {}) {
    if (key && state.inFlight.has(key)) return null;
    if (!window.CryptoVeilNative || typeof window.CryptoVeilNative.apiRequest !== 'function') {
      const err = new Error('Native Desktop pipe bridge unavailable');
      err.status = 503;
      throw err;
    }
    if (key) state.inFlight.add(key);
    try {
      const res = await window.CryptoVeilNative.apiRequest(path, options);
      if (!res.ok) {
        let detail = `Error ${res.status}`;
        try {
          const errJson = await res.json();
          if (errJson.detail) detail = errJson.detail;
        } catch (_) {}
        const err = new Error(detail);
        err.status = res.status;
        throw err;
      }
      return await res.json();
    } finally {
      if (key) state.inFlight.delete(key);
    }
  }

  // ── Strip Private/Cross-Account Keys Before Display ─────────────────────
  function stripCrossAccountFields(ev) {
    if (!ev || typeof ev !== 'object') return ev;
    const clean = { ...ev };
    delete clean.user_email;
    delete clean.account_id;
    delete clean.client_id;
    delete clean.token;
    return clean;
  }

  // ── Merkle Path & Scoped Bridge Controllers ─────────────────────────────
  const merklePath = window.CryptoVeilMerklePath.createMerklePathController({});

  const bridgeScope = window.CryptoVeilBridgeScope.createBridgeScopeController({
    onClearSensitive: clearAllSensitiveUiState,
    onStateChange: (snap, meta) => {
      updateBridgeAndHeaderUi(snap);
      if (snap.authenticated && snap.bindingId && snap.bindingId !== state.lastLoadedBindingId) {
        state.lastLoadedBindingId = snap.bindingId;
        loadScopedBrowserActivity();
      }
      if (meta?.cleared) {
        renderAllViews();
      }
    },
    onScopedEvent: (rawEv, eventEpoch) => {
      if (eventEpoch !== bridgeScope.getEpoch()) return;
      if (rawEv.topic === 'forensics.checkpoint' || rawEv.topic === 'forensics.checkpoint.sealed') {
        merklePath.onCheckpointNotification();
        if (state.activeSection === 'forensics') refreshForensicsSection();
        return;
      }
      const ev = stripCrossAccountFields(rawEv);
      if (ingestScopedOrDeviceEvent(ev, true)) {
        renderAllViews();
        if (isDeviceScopeAllowed() && state.activeSection === 'forensics') {
          merklePath.setItems(getEligibleMerkleEvents());
        }
      }
    },
  });

  function clearAllSensitiveUiState() {
    state.lastLoadedBindingId = null;
    state.scopedEvents = [];
    state.deviceEvents = [];
    latestStreamCursor = 0;
    state.seenEventIds.clear();
    state.eventById.clear();
    state.incidentsById.clear();
    state.incidentsByEventId.clear();
    state.unsavedNoteDrafts.clear();
    state.newAlertsPendingCount = 0;
    state.forensicsReturnContext = null;
    state.forensicsIncidentEvents = [];
    state.selectedBrowserEventId = null;
    state.selectedCookieDomain = null;
    state.activeDrawerEvent = null;
    state.unreadNotifs = [];
    state.unreadCount = 0;
    state.reportsList = [];
    state.selectedReportDate = null;

    for (const url of state.activeBlobUrls) {
      try { URL.revokeObjectURL(url); } catch (_) {}
    }
    state.activeBlobUrls = [];

    closeDrawer();
    if ($('notifications-popover')) $('notifications-popover').style.display = 'none';
    if ($('br-selected-reason')) $('br-selected-reason').style.display = 'none';
    renderNotifications();
    merklePath.resetAll();
  }

  // ── Header & Current Bridge UI Updates ──────────────────────────────────
  function pillToneForBridgeState(st) {
    if (st === 'connected') return 'ok';
    if (st === 'reconnecting' || st === 'pair_required' || st === 'transport_only' || st === 'connecting') return 'warn';
    if (st === 'disconnected' || st === 'account_scope_unavailable') return 'danger';
    return 'neutral';
  }

  function updateBridgeAndHeaderUi(snap) {
    const agentPill = $('agent-conn-pill');
    const agentText = $('agent-conn-text');
    const extPill   = $('ext-conn-pill');
    const extText   = $('ext-conn-text');
    const syncEl    = $('last-sync-text');
    const staleEl   = $('stale-banner');
    const staleTxt  = $('stale-banner-text');

    const agentReachable = state.pipeConnected && snap.status !== 'disconnected';
    if (agentPill && agentText) {
      agentPill.className = `status-pill ${agentReachable ? 'ok' : 'danger'}`;
      agentText.textContent = agentReachable ? 'Agent: Reachable' : 'Agent: Disconnected';
    }

    const tone = pillToneForBridgeState(snap.status);
    if (extPill && extText) {
      extPill.className = `status-pill ${tone}`;
      extText.textContent = snap.status === 'connected' && snap.pairRef
        ? `Bridge: Connected (${snap.pairRef})`
        : `Bridge: ${snap.statusLabel}`;
    }

    if (syncEl) {
      let tzTag = 'Local';
      try {
        tzTag = Intl.DateTimeFormat(undefined, { timeZoneName: 'short' }).formatToParts(new Date())
          .find(p => p.type === 'timeZoneName')?.value || 'Local';
      } catch (_) {}
      syncEl.textContent = snap.authenticated && snap.lastSync
        ? `Last sync: ${formatTime(snap.lastSync)} ${tzTag}`
        : 'Last sync: Unavailable';
    }

    if (staleEl && staleTxt) {
      const stale = !state.pipeConnected
        || snap.status === 'disconnected'
        || snap.status === 'reconnecting'
        || (snap.authenticated && snap.lastSync && (Date.now() - snap.lastSync > STALE_THRESHOLD_MS));
      staleEl.style.display = stale ? 'flex' : 'none';
      const baseMsg = !state.pipeConnected ? 'Agent disconnected. Waiting for reconnection.' : (snap.reasonMessage || 'Agent disconnected. Waiting for reconnection.');
      staleTxt.textContent = ((!state.pipeConnected || snap.status === 'disconnected') && state.pipeError)
        ? `${baseMsg} (${state.pipeError})`
        : baseMsg;
    }

    // Header binding chip (never raw email or client ID)
    if ($('header-user-email')) {
      $('header-user-email').textContent = snap.authenticated && snap.maskedAccount
        ? snap.maskedAccount
        : snap.statusLabel;
    }
    if ($('header-user-role')) {
      $('header-user-role').textContent = snap.authenticated && snap.pairRef ? `Pair ${snap.pairRef}` : '—';
      $('header-user-role').className = `role-badge ${snap.authenticated ? 'admin' : ''}`;
    }

    // Current bridge card in Browser Security
    const cardState = $('cur-bridge-state');
    if (cardState) {
      cardState.className = `status-pill ${tone}`;
      cardState.innerHTML = `<span class="status-dot"></span><span>${escapeHtml(snap.statusLabel)}</span>`;
    }

    if ($('cur-bridge-account')) {
      $('cur-bridge-account').textContent = snap.authenticated && snap.maskedAccount
        ? snap.maskedAccount
        : 'Account scope unavailable';
    }

    if ($('cur-bridge-meta')) {
      if (snap.authenticated) {
        const parts = [snap.browserName || 'Browser'];
        if (snap.pairRef) parts.push(`Pair ${snap.pairRef}`);
        if (snap.lastHeartbeat || snap.lastSync) parts.push(`Last sync ${formatTime(snap.lastHeartbeat || snap.lastSync)}`);
        $('cur-bridge-meta').textContent = parts.join(' · ');
      } else {
        $('cur-bridge-meta').textContent = snap.reasonMessage || 'Pairing verification required.';
      }
    }

    const actBtn = $('btn-bridge-action');
    if (actBtn) {
      if (snap.authenticated && snap.unpairSupported) {
        actBtn.style.display = 'inline-flex';
        actBtn.textContent = 'Disconnect';
        actBtn.dataset.mode = 'unpair';
      } else if (!snap.authenticated && snap.pairSupported) {
        actBtn.style.display = 'inline-flex';
        actBtn.textContent = 'Pair this browser';
        actBtn.dataset.mode = 'pair';
      } else {
        actBtn.style.display = 'none';
      }
    }

    const setupPairBtn = $('btn-setup-pair');
    const setupPairNote = $('setup-pair-note');
    if (setupPairBtn && setupPairNote) {
      setupPairBtn.style.display = snap.pairSupported && !snap.authenticated ? 'inline-flex' : 'none';
      setupPairNote.textContent = snap.authenticated
        ? `Verified binding active (${snap.browserName}${snap.pairRef ? ` · Pair ${snap.pairRef}` : ''}).`
        : snap.pairSupported
          ? 'Click Pair this browser to initiate server-verified binding.'
          : 'Awaiting server-authenticated pairing endpoint (Phase 2).';
    }

    // Overview health row for Browser Extension
    const healthExt = $('health-ext');
    if (healthExt) {
      setBadge(healthExt, snap.statusLabel, snap.status === 'connected' ? 'ok' : tone === 'danger' ? 'critical' : 'warn');
    }

    // Settings summary
    if ($('set-active-user')) {
      $('set-active-user').textContent = snap.authenticated && snap.maskedAccount ? snap.maskedAccount : 'Account scope unavailable';
    }
    if ($('set-bridge-summary')) {
      $('set-bridge-summary').innerHTML = snap.authenticated
        ? `<div><strong>${escapeHtml(snap.maskedAccount)}</strong> · ${escapeHtml(snap.browserName)}${snap.pairRef ? ` · Pair ${escapeHtml(snap.pairRef)}` : ''}</div>
           <div class="muted-sm">State: ${escapeHtml(snap.statusLabel)}</div>`
        : `<div class="muted-sm">${escapeHtml(snap.reasonMessage || 'Account-specific activity unavailable. Pairing verification required.')}</div>`;
    }
  }

  // ── Navigation ──────────────────────────────────────────────────────────
  function switchSection(sectionId) {
    if (!SECTION_TITLES[sectionId]) return;
    state.activeSection = sectionId;

    document.querySelectorAll('#sidebar-nav .nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.section === sectionId);
    });
    document.querySelectorAll('.view-section').forEach(sec => {
      sec.classList.toggle('active', sec.id === `sec-${sectionId}`);
    });

    const heading = $('header-section-title');
    if (heading) heading.textContent = SECTION_TITLES[sectionId];
    $('app-shell')?.classList.remove('mobile-nav-open');

    if (sectionId === 'browser') refreshBrowserSection();
    else if (sectionId === 'endpoint') refreshEndpointSection();
    else if (sectionId === 'forensics') refreshForensicsSection();
    else if (sectionId === 'reports') loadReportsList();
    else if (sectionId === 'settings') refreshSettingsSection();
  }

  function setupNavigation() {
    document.querySelectorAll('#sidebar-nav .nav-item').forEach(btn => {
      btn.addEventListener('click', () => switchSection(btn.dataset.section));
    });
    $('btn-toggle-sidebar')?.addEventListener('click', () => $('app-shell')?.classList.toggle('sidebar-collapsed'));
    $('btn-mobile-menu')?.addEventListener('click', () => $('app-shell')?.classList.toggle('mobile-nav-open'));
    $('sidebar-backdrop')?.addEventListener('click', () => $('app-shell')?.classList.remove('mobile-nav-open'));

    document.querySelectorAll('#browser-subtabs .subtab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const sub = btn.dataset.subtab;
        state.activeBrowserSubtab = sub;
        document.querySelectorAll('#browser-subtabs .subtab-btn').forEach(b => b.classList.toggle('active', b === btn));
        document.querySelectorAll('#sec-browser .subtab-pane').forEach(p => p.classList.toggle('active', p.id === `subtab-${sub}`));
        if (sub === 'b-setup') loadInstalledBrowsers();
      });
    });

    document.querySelectorAll('#endpoint-subtabs .subtab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const sub = btn.dataset.subtab;
        state.activeEndpointSubtab = sub;
        document.querySelectorAll('#endpoint-subtabs .subtab-btn').forEach(b => b.classList.toggle('active', b === btn));
        document.querySelectorAll('#sec-endpoint .subtab-pane').forEach(p => p.classList.toggle('active', p.id === `subtab-${sub}`));
        if (sub === 'e-process') {
          loadActiveProcesses();
          if ($('proc-graph-wrapper')?.style.display !== 'none') loadProcessGraph();
        }
      });
    });

    $('btn-ov-all-alerts')?.addEventListener('click', () => {
      setAlertsSubtab('investigations');
      switchSection('alerts');
    });
    $('btn-ov-open-history')?.addEventListener('click', () => {
      setAlertsSubtab('all');
      switchSection('alerts');
    });
    document.querySelectorAll('#alerts-subtabs .subtab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        setAlertsSubtab(btn.dataset.alertTab || 'investigations');
      });
    });
    $('btn-alerts-new-items')?.addEventListener('click', () => {
      state.newAlertsPendingCount = 0;
      renderAlertsTable();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
    $('btn-forensics-back')?.addEventListener('click', () => {
      const ctx = state.forensicsReturnContext;
      state.forensicsReturnContext = null;
      if ($('btn-forensics-back')) $('btn-forensics-back').style.display = 'none';
      if (!ctx) return switchSection('alerts');
      if (ctx.alertsSubtab) setAlertsSubtab(ctx.alertsSubtab);
      switchSection(ctx.section || 'alerts');
      if (ctx.scrollY) window.scrollTo(0, ctx.scrollY);
      if (ctx.eventId) openDrawerByEventId(ctx.eventId);
    });
    $('btn-retry-connection')?.addEventListener('click', async () => {
      state.pipeConnected = true;
      await bridgeScope.refreshBinding();
      await subscribeAndSyncPipe();
      await refreshNonAccountHealth();
      updateBridgeAndHeaderUi(bridgeScope.getSnapshot());
      renderAllViews();
    });
    $('btn-goto-ext-setup')?.addEventListener('click', () => {
      switchSection('browser');
      document.querySelector('#browser-subtabs .subtab-btn[data-subtab="b-setup"]')?.click();
    });

    $('btn-bridge-action')?.addEventListener('click', async (e) => {
      const mode = e.currentTarget.dataset.mode;
      if (mode === 'unpair') await bridgeScope.unpairCurrentBridge();
      else if (mode === 'pair') {
        switchSection('browser');
        document.querySelector('#browser-subtabs .subtab-btn[data-subtab="b-setup"]')?.click();
      }
    });
  }

  // ── Event Classification & Scoped Ingestion ─────────────────────────────
  function isBrowserEventRecord(ev) {
    const t = String(ev.topic || ev.event_type || '').toLowerCase();
    const s = String(ev.source || '').toLowerCase();
    return s === 'browser' || t.startsWith('browser');
  }

  function classifyEvent(ev) {
    if (ev.is_simulated) return { key: 'validation', label: 'Validation Event', tone: 'info' };
    const topic = String(ev.topic || '').toLowerCase();
    const sev = String(ev.severity || 'info').toLowerCase();
    const kind = String(ev.event_kind || ev.event_type || '').toLowerCase();

    if (topic.includes('mitre') || topic.includes('antiforensic') || topic.includes('clipboard.swap')) {
      return { key: 'incident', label: 'Confirmed Incident', tone: 'critical' };
    }
    if (sev === 'critical' || sev === 'high' || topic.includes('c2') || topic.includes('dga')
        || ev.burst_triggered || kind === 'site_warning' || kind === 'cookie_mitigation') {
      return { key: 'suspicious', label: 'Suspicious Indicator', tone: 'warn' };
    }
    if (sev === 'medium' || kind.includes('shadow_ai')) {
      return { key: 'suspicious', label: 'Suspicious Indicator', tone: 'warn' };
    }
    return { key: 'observation', label: 'Observation', tone: 'neutral' };
  }

  function getEventTitle(ev) {
    const topic = String(ev.topic || ev.event_type || '');
    if (ev.mitre_name) return `${ev.mitre_name}${ev.mitre_id ? ` (${ev.mitre_id})` : ''}`;
    if (topic === 'sensor.filesystem.entropy') return `File ${ev.event_kind || 'activity'}: ${ev.file_path ? window.CryptoVeilMerklePath.basenameOnly(ev.file_path) : 'file'}`;
    if (topic === 'browser.telemetry' || isBrowserEventRecord(ev)) {
      const kind = String(ev.event_kind || 'site_visit').replace(/_/g, ' ');
      return `${kind}: ${ev.hostname || 'authorized domain'}`;
    }
    if (topic === 'sensor.process.spawned') return `Process started: ${ev.process_name || ev.name || 'process'} (PID ${ev.pid ?? '—'})`;
    if (topic === 'sensor.process.terminated') return `Process terminated: ${ev.process_name || ev.name || 'process'}`;
    if (topic === 'sensor.clipboard.swap') return 'Suspected rapid clipboard replacement';
    if (topic === 'sensor.clipboard.changed') return 'Clipboard transition recorded';
    if (topic === 'engine.network.c2') return `Periodic beacon indicator: ${ev.remote_addr || 'endpoint'}`;
    if (topic === 'engine.network.dga') return `High-entropy domain indicator: ${ev.hostname || 'domain'}`;
    if (topic === 'sensor.network.connection') return `Network connection: ${ev.remote_addr || ev.hostname || 'endpoint'}`;
    if (ev.detection_title) return ev.detection_title;
    return ev.description || topic || 'Security observation';
  }

  function ingestScopedOrDeviceEvent(raw, isLive = false) {
    if (!raw || typeof raw !== 'object') return false;
    const snap = bridgeScope.getSnapshot();
    const ev = stripCrossAccountFields(raw.event && typeof raw.event === 'object' ? raw.event : raw);

    const isBrowser = isBrowserEventRecord(ev);
    if (isBrowser) {
      if (!isBrowserScopeReady()) return false;
      if (ev.binding_id && ev.binding_id !== snap.bindingId) return false;
    } else {
      if (!isDeviceScopeAllowed()) return false;
    }

    const id = ev.event_id || `${ev.topic || 'ev'}-${ev.timestamp || Date.now()}-${ev.seq ?? ''}-${ev.pid || ''}-${ev.hostname || ''}`;
    const dedupKey = `${isBrowser ? (snap.bindingId || 'browser') : 'device'}::${id}`;
    if (state.seenEventIds.has(dedupKey)) return false;

    const normalized = { ...ev, event_id: id, _dedupKey: dedupKey };
    state.seenEventIds.add(dedupKey);
    state.eventById.set(id, normalized);

    if (isBrowser) {
      state.scopedEvents.unshift(normalized);
      if (state.scopedEvents.length > MAX_EVENTS) {
        const rem = state.scopedEvents.pop();
        if (rem?.event_id) { state.seenEventIds.delete(rem._dedupKey || rem.event_id); state.eventById.delete(rem.event_id); }
      }
    } else {
      state.deviceEvents.unshift(normalized);
      if (state.deviceEvents.length > MAX_EVENTS) {
        const rem = state.deviceEvents.pop();
        if (rem?.event_id) { state.seenEventIds.delete(rem._dedupKey || rem.event_id); state.eventById.delete(rem.event_id); }
      }
    }

    const sev = String(normalized.severity || 'info').toLowerCase();
    if (isLive && (sev === 'critical' || sev === 'high' || sev === 'medium')) {
      state.unreadNotifs.unshift(normalized);
      if (state.unreadNotifs.length > 20) state.unreadNotifs.pop();
      state.unreadCount = Math.min(state.unreadCount + 1, 99);
      renderNotifications();
    }
    return true;
  }

  function getAuthorizedVisibleEvents() {
    // Strictly returns only streams the current session is authorized to read
    const list = [];
    if (isBrowserScopeReady()) list.push(...state.scopedEvents);
    if (isDeviceScopeAllowed()) list.push(...state.deviceEvents);
    list.sort((a, b) => (Number(b.timestamp) || 0) - (Number(a.timestamp) || 0));
    return list;
  }

  function getEligibleMerkleEvents() {
    return getAuthorizedVisibleEvents();
  }

  function renderNotifications() {
    const badge = $('notif-badge');
    const list  = $('notif-list');
    if (badge) {
      badge.style.display = state.unreadCount > 0 ? 'inline-flex' : 'none';
      badge.textContent = String(state.unreadCount);
    }
    if (!list) return;
    if (state.unreadNotifs.length === 0) {
      list.innerHTML = '<div class="empty-msg">No unread notifications.</div>';
      return;
    }
    list.innerHTML = state.unreadNotifs.slice(0, 8).map(ev => `
      <button type="button" class="related-btn" data-event-id="${escapeHtml(ev.event_id)}">
        <div style="display:flex;justify-content:space-between;gap:6px;">
          <strong style="font-size:12px;">${escapeHtml(getEventTitle(ev))}</strong>
          <span class="badge ${escapeHtml((ev.severity || 'info').toLowerCase())}">${escapeHtml((ev.severity || 'info').toUpperCase())}</span>
        </div>
        <div class="muted-sm">${escapeHtml(formatTime(ev.timestamp))}</div>
      </button>
    `).join('');
  }

  // ── Scoped Browser Data & Device Polling ────────────────────────────────
  async function loadScopedBrowserActivity() {
    if (!isBrowserScopeReady()) {
      renderBrowserSection();
      return;
    }
    const callEpoch = bridgeScope.getEpoch();
    const res = await bridgeScope.fetchScopedActivity(120);
    if (callEpoch !== bridgeScope.getEpoch() || res.stale) return;

    if (res.authorized) {
      let added = 0;
      for (const raw of res.events) {
        if (ingestScopedOrDeviceEvent(raw, false)) added += 1;
      }
      if (added === 0 && state.scopedEvents.length > 0) return;
    }
    renderAllViews();
  }

  function setAlertsSubtab(tab) {
    state.alertsSubtab = tab === 'all' ? 'all' : 'investigations';
    document.querySelectorAll('#alerts-subtabs .subtab-btn').forEach(b => {
      b.classList.toggle('active', b.dataset.alertTab === state.alertsSubtab);
    });
    if ($('alerts-view-title')) {
      $('alerts-view-title').textContent = state.alertsSubtab === 'investigations' ? 'Investigations' : 'All events';
    }
    if ($('alerts-view-desc')) {
      $('alerts-view-desc').textContent = state.alertsSubtab === 'investigations'
        ? 'Actionable incidents and rule findings requiring analyst triage, notes, and evidence verification.'
        : 'Full chronological event stream distinguishing routine observations, suspicious indicators, and validation tests.';
    }
    renderAlertsTable();
  }

  function getCaseStatusForEvent(ev) {
    const cid = ev.incident_id || ev.evidence?.incident_id || ev.event_id;
    const inc = (cid && state.incidentsById.get(cid)) || state.incidentsByEventId.get(ev.event_id);
    return inc?.status || ev.status || 'New';
  }

  function isActionableEvent(ev) {
    if (!ev || ev.is_simulated) return false;
    const sev = String(ev.severity || '').toLowerCase();
    const cls = classifyEvent(ev);
    return Boolean(
      ev.incident_id
      || ev.mitre_id
      || cls.key !== 'observation'
      || sev === 'critical'
      || sev === 'high'
      || sev === 'medium'
    );
  }

  async function refreshIncidentsCache() {
    if (!isBrowserScopeReady() && !isDeviceScopeAllowed()) return;
    try {
      const data = await apiFetchJson('incidents-cache', '/incidents');
      const list = data?.incidents || [];
      state.incidentsById.clear();
      state.incidentsByEventId.clear();
      for (const inc of list) {
        const cid = inc.incident_id || inc.case_id;
        if (cid) state.incidentsById.set(cid, inc);
        for (const eid of (inc.event_ids || inc.linked_event_ids || [])) {
          state.incidentsByEventId.set(eid, inc);
        }
      }
    } catch (_) {}
  }

  async function refreshNonAccountHealth() {
    const snap = bridgeScope.getSnapshot();
    if (snap.status === 'disconnected') return;
    try {
      const [sensorsRes, statusRes, netRes] = await Promise.allSettled([
        isDeviceScopeAllowed() ? apiFetchJson('sys-sensors', '/system/sensors') : Promise.resolve(null),
        apiFetchJson('sys-status', '/status'),
        apiFetchJson('sys-net-info', '/system/network_info'),
        refreshIncidentsCache(),
      ]);
      if (sensorsRes.status === 'fulfilled' && sensorsRes.value) state.sensorsData = sensorsRes.value;
      if (statusRes.status === 'fulfilled' && statusRes.value) state.statusData = statusRes.value;
      if (netRes.status === 'fulfilled' && netRes.value && $('sidebar-host-chip')) {
        $('sidebar-host-chip').textContent = `${netRes.value.hostname || 'workstation'} · ${netRes.value.transport || 'Named Pipe'}`;
      }
    } catch (_) {}
    renderOverview();
    if (state.activeSection === 'endpoint') renderEndpointSensorsViews();
    if (state.activeSection === 'alerts') renderAlertsTable();
  }

  // ── Overview Rendering (Task-Oriented: Needs Investigation + Gaps + Activity) ──
  function renderOverview() {
    const snap = bridgeScope.getSnapshot();
    const reachable = state.pipeConnected && snap.status !== 'disconnected';
    const visibleEvents = getAuthorizedVisibleEvents();

    // Build deduplicated open investigation queue (explicit incident membership prevents double counting)
    const sevRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
    const seenCases = new Set();
    const openQueue = [];
    for (const ev of visibleEvents) {
      if (!isActionableEvent(ev)) continue;
      const caseKey = ev.incident_id || ev.evidence?.incident_id || ev.event_id;
      if (seenCases.has(caseKey)) continue;
      seenCases.add(caseKey);
      const caseStatus = getCaseStatusForEvent(ev);
      if (caseStatus === 'Resolved' || caseStatus === 'False Positive') continue;
      openQueue.push({ ev, caseKey, caseStatus });
    }
    openQueue.sort((a, b) => {
      const dSev = (sevRank[String(b.ev.severity || '').toLowerCase()] || 0) - (sevRank[String(a.ev.severity || '').toLowerCase()] || 0);
      if (dSev !== 0) return dSev;
      return (Number(b.ev.timestamp) || 0) - (Number(a.ev.timestamp) || 0);
    });

    const openBadge = $('ov-open-count-badge');
    if (openBadge) {
      if (!reachable || (!isBrowserScopeReady() && !isDeviceScopeAllowed())) {
        setBadge(openBadge, 'Unavailable', 'neutral');
      } else {
        setBadge(openBadge, `${openQueue.length} open`, openQueue.length > 0 ? 'warn' : 'ok');
      }
    }

    const recentEl = $('ov-recent-alerts');
    if (recentEl) {
      if (!reachable) {
        recentEl.innerHTML = `<div class="empty-msg">Agent disconnected. Waiting for reconnection.${state.pipeError ? ` (${escapeHtml(state.pipeError)})` : ''} <button type="button" class="btn btn-secondary btn-xs" id="btn-ov-retry-conn" style="margin-left:8px;">Retry</button></div>`;
        $('btn-ov-retry-conn')?.addEventListener('click', () => $('btn-retry-connection')?.click());
      } else if (!isBrowserScopeReady() && !isDeviceScopeAllowed() && openQueue.length === 0) {
        recentEl.innerHTML = '<div class="empty-msg">Sign in or pair browser to view authorized findings.</div>';
      } else if (openQueue.length === 0) {
        recentEl.innerHTML = isBrowserScopeReady()
          ? '<div class="empty-msg"><strong>No open alerts</strong> — No unresolved findings in authorized scope.</div>'
          : '<div class="empty-msg"><strong>No open endpoint alerts</strong> — Pair a browser in Extension Setup to include website findings.</div>';
      } else {
        recentEl.innerHTML = openQueue.slice(0, 5).map(({ ev, caseStatus }) => {
          const sev = String(ev.severity || 'medium').toLowerCase();
          const target = ev.file_path
            ? window.CryptoVeilMerklePath.basenameOnly(ev.file_path)
            : (ev.hostname || ev.process_name || getEventTitle(ev));
          const reason = ev.detection_reason || getEventTitle(ev);
          const srcLbl = isBrowserEventRecord(ev) ? 'This browser' : 'Device evidence';
          const statusTone = caseStatus === 'Investigating' ? 'info' : 'neutral';
          return `
            <div class="alert-feed-item">
              <div class="alert-feed-main">
                <div class="alert-feed-title">${escapeHtml(target)} <span class="badge ${statusTone}">${escapeHtml(caseStatus)}</span></div>
                <div class="alert-feed-meta">${escapeHtml(reason)} · ${escapeHtml(srcLbl)} · ${escapeHtml(formatTime(ev.timestamp))}</div>
              </div>
              <span class="badge ${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span>
              <button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button>
            </div>
          `;
        }).join('');
      }
    }

    // Monitoring gaps panel
    const gapsEl = $('ov-health-list');
    const gapsBadge = $('ov-gaps-badge');
    const s = state.sensorsData;
    const gaps = [];
    if (!reachable) {
      gaps.push({
        badgeId: 'health-net',
        badgeLabel: 'Disconnected',
        source: 'CryptoVeilAgent Service',
        lastSuccess: 'Not connected',
        missing: state.pipeError ? `Named pipe unavailable (${state.pipeError}).` : 'Named pipe offline; local live telemetry cannot reach dashboard.',
        actionLabel: 'Diagnostics',
        action: 'diag',
        tone: 'critical',
      });
    } else {
      if (!isBrowserScopeReady()) {
        gaps.push({
          badgeId: 'health-ext',
          badgeLabel: snap.statusLabel || 'Not Paired',
          source: 'Browser extension',
          lastSuccess: snap.lastSync ? formatTime(snap.lastSync) : 'Not paired',
          missing: 'Website risk, Shadow AI, and cookie inspection unavailable until this browser profile is paired.',
          actionLabel: 'Pair Browser',
          action: 'pair',
          tone: 'warn',
        });
      }
      if (isDeviceScopeAllowed() && s) {
        const checkSensor = (key, badgeId, label, fallbackMissing) => {
          const obj = s[key];
          const stUp = String(obj?.status || 'UNAVAILABLE').toUpperCase();
          if (stUp !== 'ACTIVE' && stUp !== 'RUNNING' && stUp !== 'QUIET_HEALTHY') {
            const lbl = stUp === 'DEGRADED' ? 'Degraded' : (stUp === 'UNAVAILABLE' || stUp === 'STOPPED' || stUp === 'UNAVAILABLE_IN_SERVICE_SESSION') ? 'Unavailable' : (obj?.status || 'Unavailable');
            gaps.push({
              badgeId,
              badgeLabel: lbl,
              source: label,
              lastSuccess: obj?.last_successful_scan ? formatTime(obj.last_successful_scan) : 'No scan recorded',
              missing: obj?.last_error || obj?.limitation || fallbackMissing,
              actionLabel: 'Diagnostics',
              action: 'diag',
              tone: stUp === 'DEGRADED' ? 'warn' : 'neutral',
            });
          }
        };
        checkSensor('process_sensor', 'health-proc', 'Process sensor', 'Process creation monitoring inactive.');
        checkSensor('filesystem_sensor', 'health-file', 'File activity sensor', 'Watched-folder entropy checks inactive.');
        checkSensor('clipboard_sensor', 'health-clip', 'Clipboard sensor', 'Interactive desktop tray session not reporting clipboard transitions.');
        checkSensor('network_sensor', 'health-net', 'Network sensor', 'TCP connection metadata enumeration unavailable.');
      } else if (isDeviceScopeAllowed() && !s) {
        gaps.push({
          badgeId: 'health-net',
          badgeLabel: 'Unavailable',
          source: 'Endpoint Windows sensors',
          lastSuccess: 'Not queried yet',
          missing: 'Sensor health telemetry is pending or failed to respond.',
          actionLabel: 'Diagnostics',
          action: 'diag',
          tone: 'warn',
        });
      } else if (!isDeviceScopeAllowed()) {
        gaps.push({
          badgeId: 'health-proc',
          badgeLabel: 'Auth Required',
          source: 'Endpoint device telemetry',
          lastSuccess: 'Authorization required',
          missing: 'Sign in with an authorized CryptoVeil account to inspect Windows sensor coverage.',
          actionLabel: 'Sign In',
          action: 'auth',
          tone: 'warn',
        });
      }
    }

    if (gapsBadge) {
      setBadge(gapsBadge, gaps.length === 0 ? 'All Checked' : `${gaps.length} gap${gaps.length === 1 ? '' : 's'}`, gaps.length === 0 ? 'ok' : 'warn');
    }
    if (gapsEl) {
      if (gaps.length === 0) {
        gapsEl.innerHTML = `<div class="healthy-summary-line"><span>Checked sources active: <strong>Process</strong>, <strong>Filesystem</strong>, <strong>Clipboard</strong>, <strong>Network</strong>, and <strong>Browser bridge</strong> (${escapeHtml(snap.browserName || 'Paired')}).</span></div>`;
      } else {
        gapsEl.innerHTML = gaps.map(g => `
          <div class="ov-gap-row ${escapeHtml(g.tone)}">
            <div style="flex:1;min-width:0;">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-weight:600;font-size:13px;color:var(--primary);">
                <span>${escapeHtml(g.source)}</span>
                <span class="badge ${escapeHtml(g.tone)}"${g.badgeId ? ` id="${escapeHtml(g.badgeId)}"` : ''}>${escapeHtml(g.badgeLabel)}</span>
                <span class="muted-sm">· Last OK: ${escapeHtml(g.lastSuccess)}</span>
              </div>
              <div class="muted-sm">${escapeHtml(g.missing)}</div>
            </div>
            <button type="button" class="btn btn-secondary btn-xs" data-gap-action="${escapeHtml(g.action)}">${escapeHtml(g.actionLabel)}</button>
          </div>
        `).join('');
      }
    }

    renderOverviewActivityChart(visibleEvents);

    // Recent routine/real observations with evidence links
    const obsEl = $('ov-recent-observations');
    if (obsEl) {
      const obsRows = visibleEvents.filter(ev => !ev.is_simulated).slice(0, 5);
      obsEl.innerHTML = obsRows.length === 0
        ? ''
        : `<div class="muted-sm" style="font-weight:600;">Latest observed records</div>` + obsRows.map(ev => {
            const target = ev.file_path
              ? window.CryptoVeilMerklePath.basenameOnly(ev.file_path)
              : (ev.hostname || ev.process_name || getEventTitle(ev));
            return `
              <div class="ov-obs-row">
                <span><strong>${escapeHtml(target)}</strong> · <span class="muted-sm">${escapeHtml(isBrowserEventRecord(ev) ? 'Browser' : 'Device evidence')} · ${escapeHtml(formatTime(ev.timestamp))}</span></span>
                <button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button>
              </div>
            `;
          }).join('');
    }
  }

  function updateSensorBadge(elId, rawStatus) {
    const el = $(elId);
    if (!el) return;
    if (!rawStatus) {
      setBadge(el, 'Unavailable', 'neutral');
      return;
    }
    const up = String(rawStatus).toUpperCase();
    if (up === 'ACTIVE' || up === 'RUNNING') setBadge(el, 'Active', 'ok');
    else if (up === 'QUIET_HEALTHY') setBadge(el, 'Quiet (Healthy)', 'ok');
    else if (up === 'UNAVAILABLE' || up === 'STOPPED' || up === 'UNAVAILABLE_IN_SERVICE_SESSION') setBadge(el, 'Unavailable', 'neutral');
    else if (up === 'DEGRADED') setBadge(el, 'Degraded', 'warn');
    else setBadge(el, rawStatus, 'warn');
  }

  function renderOverviewActivityChart(visibleEvents) {
    const chartEl = $('ov-activity-chart');
    const sumEl   = $('ov-activity-summary');
    if (!chartEl || !sumEl) return;

    if (!isBrowserScopeReady() && !isDeviceScopeAllowed()) {
      chartEl.innerHTML = '<div class="empty-msg">Account-specific activity unavailable. Pairing verification required.</div>';
      sumEl.textContent = 'Activity chart withheld until scope is authorized.';
      return;
    }
    if (visibleEvents.length === 0) {
      chartEl.innerHTML = '<div class="empty-msg">No recorded activity available yet.</div>';
      sumEl.textContent = isBrowserScopeReady()
        ? 'Waiting for scoped browser or authorized device events.'
        : 'Browser telemetry withheld until pairing is verified; no device events yet.';
      return;
    }

    const buckets = new Map();
    let totalBrowser = 0;
    let totalDevice  = 0;

    for (const ev of visibleEvents) {
      const d = new Date((ev.timestamp || Date.now() / 1000) * (ev.timestamp > 1e12 ? 1 : 1000));
      const lbl = `${String(d.getHours()).padStart(2, '0')}:${String(Math.floor(d.getMinutes() / 15) * 15).padStart(2, '0')}`;
      if (!buckets.has(lbl)) buckets.set(lbl, { browser: 0, endpoint: 0 });
      const b = buckets.get(lbl);
      if (isBrowserEventRecord(ev)) { b.browser++; totalBrowser++; }
      else { b.endpoint++; totalDevice++; }
    }

    const entries = Array.from(buckets.entries()).slice(0, 8).reverse();
    const maxVal = Math.max(1, ...entries.flatMap(([, v]) => [v.browser, v.endpoint]));
    chartEl.innerHTML = `<div class="activity-bars">${entries.map(([lbl, v]) => `
      <div class="act-bucket">
        <div class="act-cols">
          <div class="act-bar browser" style="height:${Math.max(v.browser ? 6 : 2, Math.round((v.browser / maxVal) * 100))}%;"></div>
          <div class="act-bar endpoint" style="height:${Math.max(v.endpoint ? 6 : 2, Math.round((v.endpoint / maxVal) * 100))}%;"></div>
        </div>
        <span class="act-lbl">${escapeHtml(lbl)}</span>
      </div>
    `).join('')}</div>`;
    sumEl.textContent = isBrowserScopeReady()
      ? `Scoped activity: ${totalBrowser} browser event(s) · ${totalDevice} device event(s).`
      : `Device evidence only: ${totalDevice} event(s) (browser account scope unavailable).`;
  }

  // ── Browser Security Views (Strictly Single Binding) ────────────────────
  function refreshBrowserSection() {
    renderBrowserSection();
    if (state.activeBrowserSubtab === 'b-setup') loadInstalledBrowsers();
  }

  function classifyTrustScore(score) {
    if (score === null || score === undefined || Number.isNaN(Number(score))) {
      return { label: 'Unknown / Not Assessed', tone: 'neutral' };
    }
    const n = Number(score);
    if (n >= 80) return { label: 'Low Risk', tone: 'ok' };
    if (n >= 50) return { label: 'Medium Risk', tone: 'warn' };
    return { label: 'High Risk', tone: 'critical' };
  }

  function renderBrowserSection() {
    const snap = bridgeScope.getSnapshot();
    const ready = isBrowserScopeReady();
    const badge = $('br-conn-badge');
    setBadge(badge, snap.statusLabel, pillToneForBridgeState(snap.status));

    const actContainer = $('this-browser-activity');
    const inlineTxt = $('cur-bridge-latest-inline');
    const inlineTime = $('cur-bridge-latest-time');
    const curSite = $('br-current-site');
    const lastEvEl = $('br-last-event');
    const alertsEl = $('br-recent-alerts');
    const reasonBox = $('br-selected-reason');

    if (!ready) {
      const failMsg = 'Account-specific activity unavailable. Pairing verification required.';
      if (actContainer) actContainer.innerHTML = `<div class="empty-msg">${failMsg}</div>`;
      if (inlineTxt) inlineTxt.textContent = failMsg;
      if (inlineTime) inlineTime.textContent = '—';
      if (curSite) curSite.innerHTML = `<div class="empty-msg">${failMsg}</div>`;
      if (lastEvEl) lastEvEl.textContent = 'Last received browser event: Unavailable';
      if (alertsEl) alertsEl.innerHTML = `<div class="empty-msg">${failMsg}</div>`;
      if (reasonBox) reasonBox.style.display = 'none';
      renderBrowserSubTablesUnavailable(failMsg);
      return;
    }

    const events = state.scopedEvents;
    const latest = events[0] || null;
    if (inlineTxt) {
      inlineTxt.textContent = latest
        ? `${latest.hostname || 'Site'} · ${String(latest.event_kind || 'site_visit').replace(/_/g, ' ')}`
        : 'No activity recorded for this binding yet.';
    }
    if (inlineTime) inlineTime.textContent = latest ? formatTime(latest.timestamp) : '—';

    if (actContainer) {
      if (events.length === 0) {
        actContainer.innerHTML = '<div class="empty-msg">No activity recorded for this browser binding yet.</div>';
      } else {
        actContainer.innerHTML = `
          <table class="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Domain</th>
                <th>Event</th>
                <th>Status</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              ${events.slice(0, 60).map(ev => {
                const cls = classifyTrustScore(ev.trust_score);
                const selected = state.selectedBrowserEventId === ev.event_id;
                return `
                  <tr class="bridge-activity-row ${selected ? 'selected' : ''}" data-select-br-ev="${escapeHtml(ev.event_id)}">
                    <td class="mono">${escapeHtml(formatTime(ev.timestamp))}</td>
                    <td><strong>${escapeHtml(ev.hostname || '—')}</strong></td>
                    <td>${escapeHtml(String(ev.event_kind || 'site_visit').replace(/_/g, ' '))}</td>
                    <td><span class="badge ${cls.tone}">${cls.label}</span></td>
                    <td><button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">View Details</button></td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        `;
      }
    }

    // Selected reason strip under "This browser's activity"
    if (reasonBox) {
      const selEv = events.find(x => x.event_id === state.selectedBrowserEventId) || latest;
      if (selEv && (selEv.detection_reason || selEv.detail?.reasons?.length)) {
        reasonBox.style.display = 'block';
        const reason = selEv.detection_reason || selEv.detail.reasons.join('; ');
        reasonBox.textContent = `Selected (${selEv.hostname || 'event'}): ${reason}`;
      } else {
        reasonBox.style.display = 'none';
      }
    }

    if (curSite) {
      const siteEv = events.find(x => x.hostname);
      if (!siteEv) {
        curSite.innerHTML = '<div class="empty-msg">No website assessment recorded for this binding yet.</div>';
      } else {
        const cls = classifyTrustScore(siteEv.trust_score);
        curSite.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <strong style="font-size:15px;">${escapeHtml(siteEv.hostname)}</strong>
            <span class="badge ${cls.tone}">${cls.label}</span>
          </div>
          <div class="muted-sm" style="margin-top:6px;">
            Trust Score: <strong>${siteEv.trust_score ?? 'Unknown'}</strong>/100 (higher is safer) · ${escapeHtml(formatTime(siteEv.timestamp))}
          </div>
          ${siteEv.detection_reason ? `<div class="muted-sm" style="margin-top:5px;">${escapeHtml(siteEv.detection_reason)}</div>` : ''}
        `;
      }
    }

    if (lastEvEl) {
      lastEvEl.textContent = latest
        ? `Last received browser event: ${formatDateTime(latest.timestamp)} (${latest.hostname || 'event'})`
        : 'Last received browser event: None';
    }

    if (alertsEl) {
      const brAlerts = events.filter(ev => {
        const s = String(ev.severity || '').toLowerCase();
        return s === 'critical' || s === 'high' || s === 'medium' || String(ev.event_kind || '').includes('warning');
      });
      alertsEl.innerHTML = brAlerts.length === 0
        ? '<div class="empty-msg">No browser security alerts recorded for this binding.</div>'
        : brAlerts.slice(0, 6).map(ev => `
            <div class="alert-feed-item">
              <div class="alert-feed-main">
                <div class="alert-feed-title">${escapeHtml(getEventTitle(ev))}</div>
                <div class="alert-feed-meta">${escapeHtml(formatTime(ev.timestamp))}</div>
              </div>
              <button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">View Details</button>
            </div>
          `).join('');
    }

    renderBrowserSubTablesScoped(events);
  }

  function renderBrowserSubTablesUnavailable(msg) {
    if ($('br-risk-tbody')) $('br-risk-tbody').innerHTML = `<tr><td colspan="6" class="empty-cell">${escapeHtml(msg)}</td></tr>`;
    if ($('br-ai-tbody')) $('br-ai-tbody').innerHTML = `<tr><td colspan="5" class="empty-cell">${escapeHtml(msg)}</td></tr>`;
    if ($('br-cookie-site-pills')) $('br-cookie-site-pills').innerHTML = '';
    if ($('br-cookie-assessment-root')) $('br-cookie-assessment-root').innerHTML = `<div class="empty-msg">${escapeHtml(msg)}</div>`;
    if ($('br-events-tbody')) $('br-events-tbody').innerHTML = `<tr><td colspan="6" class="empty-cell">${escapeHtml(msg)}</td></tr>`;
  }

  function renderBrowserSubTablesScoped(events) {
    const riskTbody = $('br-risk-tbody');
    const riskQuery = ($('br-risk-search')?.value || '').trim().toLowerCase();
    if (riskTbody) {
      const byDomain = new Map();
      for (const ev of events) {
        if (!ev.hostname) continue;
        if (riskQuery && !ev.hostname.toLowerCase().includes(riskQuery)) continue;
        if (!byDomain.has(ev.hostname)) byDomain.set(ev.hostname, ev);
      }
      const rows = Array.from(byDomain.values());
      riskTbody.innerHTML = rows.length === 0
        ? '<tr><td colspan="6" class="empty-cell">No website risk records for this binding.</td></tr>'
        : rows.map(ev => {
            const cls = classifyTrustScore(ev.trust_score);
            const httpsVal = ev.detail?.isHttps ?? ev.isHttps;
            const httpsText = httpsVal === true ? 'HTTPS' : httpsVal === false ? 'HTTP (Insecure)' : 'Unknown';
            const reasons = ev.detail?.reasons?.length ? ev.detail.reasons.join('; ') : (ev.detection_reason || 'None supplied');
            return `
              <tr>
                <td><strong>${escapeHtml(ev.hostname)}</strong></td>
                <td>${ev.trust_score !== undefined && ev.trust_score !== null ? `${ev.trust_score}/100` : 'Unknown'}</td>
                <td><span class="badge ${cls.tone}">${cls.label}</span></td>
                <td>${escapeHtml(httpsText)}</td>
                <td>${escapeHtml(reasons)}</td>
                <td>${escapeHtml(formatTime(ev.timestamp))}</td>
              </tr>
            `;
          }).join('');
    }

    const aiTbody = $('br-ai-tbody');
    if (aiTbody) {
      const aiEvents = events.filter(ev => String(ev.event_kind || '').toLowerCase().includes('shadow_ai'));
      aiTbody.innerHTML = aiEvents.length === 0
        ? '<tr><td colspan="5" class="empty-cell">No Shadow AI service activity observed for this binding.</td></tr>'
        : aiEvents.map(ev => `
            <tr>
              <td>${escapeHtml(formatTime(ev.timestamp))}</td>
              <td><code>${escapeHtml(ev.detail?.aiDomain || ev.hostname || 'Unknown')}</code></td>
              <td>${escapeHtml(ev.event_kind === 'shadow_ai_iframe' ? 'Embedded AI iframe' : 'AI endpoint request')}</td>
              <td>${escapeHtml(ev.detection_reason || 'Observable AI service connection; no payload inspected')}</td>
              <td><button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button></td>
            </tr>
          `).join('');
    }

    const cookieRoot = $('br-cookie-assessment-root');
    const cookiePills = $('br-cookie-site-pills');
    if (cookieRoot && window.CryptoVeilCookieUI) {
      const snap = bridgeScope.getSnapshot();
      const cEvents = events.filter(ev => String(ev.event_kind || '').toLowerCase().includes('cookie'));
      const byDomain = new Map();
      for (const ev of cEvents) {
        const dom = window.CryptoVeilCookieUI.sanitizeDomainOnly(ev.hostname || ev.detail?.domain);
        if (dom && dom !== 'Not available' && !byDomain.has(dom)) byDomain.set(dom, ev);
      }
      const domains = Array.from(byDomain.keys());
      if (cookiePills) {
        cookiePills.innerHTML = domains.slice(0, 5).map(dom => `
          <button type="button" class="btn btn-secondary btn-xs ${dom === state.selectedCookieDomain ? 'btn-primary' : ''}" data-ck-domain="${escapeHtml(dom)}">${escapeHtml(dom)}</button>
        `).join('');
        cookiePills.querySelectorAll('[data-ck-domain]').forEach(btn => {
          btn.addEventListener('click', () => {
            state.selectedCookieDomain = btn.dataset.ckDomain;
            renderBrowserSection();
          });
        });
      }

      const activeDom = (state.selectedCookieDomain && byDomain.has(state.selectedCookieDomain))
        ? state.selectedCookieDomain
        : domains[0];
      const activeCookieEv = activeDom ? byDomain.get(activeDom) : null;
      const syncLabel = snap.statusLabel || 'Not available';
      const model = window.CryptoVeilCookieUI.normalizeCookieAssessment(activeCookieEv, {
        domain: activeDom || 'Not available',
        defaultStatus: activeCookieEv ? undefined : 'No matching cookies',
        agentSyncStatus: syncLabel,
        monitoredContext: activeCookieEv ? 'Verified browser binding' : 'Not available',
        emptyReason: 'No cookie assessment telemetry recorded for this browser binding yet.',
      });
      window.CryptoVeilCookieUI.renderDashboardCookieAssessment(cookieRoot, model);
    }

    const evTbody = $('br-events-tbody');
    const evQ = ($('br-events-search')?.value || '').trim().toLowerCase();
    if (evTbody) {
      const filtered = events.filter(ev => !evQ || `${ev.hostname || ''} ${ev.event_kind || ''} ${ev.detection_reason || ''}`.toLowerCase().includes(evQ));
      const snap = bridgeScope.getSnapshot();
      evTbody.innerHTML = filtered.length === 0
        ? '<tr><td colspan="6" class="empty-cell">No matching browser events for this binding.</td></tr>'
        : filtered.map(ev => {
            const cls = classifyTrustScore(ev.trust_score);
            return `
              <tr>
                <td>${escapeHtml(formatTime(ev.timestamp))}</td>
                <td>${escapeHtml(snap.maskedAccount || 'Current binding')}</td>
                <td><span class="badge neutral">${escapeHtml((ev.event_kind || 'event').replace(/_/g, ' '))}</span></td>
                <td><code>${escapeHtml(ev.hostname || '—')}</code></td>
                <td><span class="badge ${cls.tone}">${cls.label}</span></td>
                <td><button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">View Details</button></td>
              </tr>
            `;
          }).join('');
    }
  }

  // ── Guided Extension Setup (No Account Enumeration, No Exposed Tokens) ──
  async function loadInstalledBrowsers() {
    const grid = $('setup-browser-grid');
    try {
      const data = await apiFetchJson('installed-browsers', '/browser/installed');
      if (!data) return;
      // Only read non-sensitive browser application availability & extension folder path
      state.installedBrowsers = Array.isArray(data.browsers) ? data.browsers : [];
      if ($('setup-ext-path') && data.extension_path) $('setup-ext-path').value = data.extension_path;

      if (grid) {
        grid.innerHTML = state.installedBrowsers.map(b => `
          <button type="button" class="browser-choice-card ${b.id === state.selectedBrowserId ? 'selected' : ''}" data-browser-id="${escapeHtml(b.id)}">
            <div class="browser-choice-name">${escapeHtml(b.name)}</div>
            <div class="browser-choice-state">${b.installed ? 'Application detected' : 'Not detected'}</div>
          </button>
        `).join('');

        grid.querySelectorAll('.browser-choice-card').forEach(card => {
          card.addEventListener('click', () => {
            state.selectedBrowserId = card.dataset.browserId;
            grid.querySelectorAll('.browser-choice-card').forEach(c => c.classList.toggle('selected', c === card));
            const chosen = state.installedBrowsers.find(x => x.id === state.selectedBrowserId);
            if ($('setup-ext-url') && chosen?.extension_page) {
              $('setup-ext-url').textContent = chosen.extension_page;
            }
          });
        });
      }
    } catch (_) {
      if (grid) grid.innerHTML = '<div class="empty-msg">Unable to query browser applications while agent is disconnected.</div>';
    }
  }

  function setupExtensionControls() {
    $('btn-download-ext-zip')?.addEventListener('click', () => {
      const extPath = $('setup-ext-path')?.value;
      if (extPath) {
        navigator.clipboard?.writeText(extPath).catch(() => {});
        toast('Extension folder path copied for Load Unpacked installation (no credentials bundled).');
      } else {
        toast('Locate the packaged extension folder once CryptoVeilAgent service connects.');
      }
    });

    $('btn-copy-ext-path')?.addEventListener('click', async () => {
      const val = $('setup-ext-path')?.value;
      if (!val) return toast('Extension path is unavailable.');
      await navigator.clipboard?.writeText(val).catch(() => {});
      toast('Extension folder path copied.');
    });

    $('btn-setup-pair')?.addEventListener('click', async () => {
      const noteEl = $('setup-pair-note');
      const boxEl = $('setup-challenge-box');
      const chIdEl = $('setup-challenge-id');
      const codeEl = $('setup-challenge-code');
      const chosen = state.installedBrowsers.find(x => x.id === state.selectedBrowserId) || { name: 'Google Chrome' };
      try {
        const res = await window.CryptoVeilNative.callRpc('bridge.pairing_initiate', { browser_name: chosen.name });
        if (boxEl) boxEl.style.display = 'block';
        if (chIdEl) chIdEl.textContent = res.challenge_id || '—';
        if (codeEl) codeEl.textContent = res.one_time_code || '—';
        if (noteEl) noteEl.textContent = `Enter this Challenge ID and code into the ${chosen.name} extension popup within ${res.ttl_seconds || 120}s.`;
      } catch (err) {
        if (noteEl) noteEl.textContent = `Could not issue pairing challenge: ${err.message}`;
      }
    });

    $('btn-launch-browser')?.addEventListener('click', () => {
      const chosen = state.installedBrowsers.find(x => x.id === state.selectedBrowserId) || { name: 'Google Chrome', extension_page: 'chrome://extensions' };
      const fb = $('launch-browser-feedback');
      if (fb) fb.textContent = `Open ${chosen.name} manually, load the unpacked folder from Step 2 on ${chosen.extension_page || 'chrome://extensions'}, then confirm Step 4.`;
    });

    $('btn-check-ext-status')?.addEventListener('click', async () => {
      const out = $('setup-conn-result');
      const badge = $('setup-status-badge');
      if (out) out.textContent = 'Checking verified binding…';
      const snap = await bridgeScope.refreshBinding();
      setBadge(badge, snap.statusLabel, pillToneForBridgeState(snap.status));
      if (out) {
        out.textContent = snap.authenticated
          ? `Connected to verified binding (${snap.browserName}${snap.pairRef ? ` · Pair ${snap.pairRef}` : ''}).`
          : snap.reasonMessage || snap.statusLabel;
      }
    });

    $('br-risk-search')?.addEventListener('input', renderBrowserSection);
    $('br-events-search')?.addEventListener('input', renderBrowserSection);
    $('this-browser-activity')?.addEventListener('click', (e) => {
      if (e.target.closest('button')) return;
      const row = e.target.closest('[data-select-br-ev]');
      if (!row) return;
      state.selectedBrowserEventId = row.dataset.selectBrEv;
      renderBrowserSection();
    });
  }

  // ── Endpoint Security (Explicitly Separate Device Evidence) ─────────────
  function refreshEndpointSection() {
    if (!isDeviceScopeAllowed()) {
      renderEndpointDenied();
      return;
    }
    if (state.activeEndpointSubtab === 'e-process') {
      loadActiveProcesses();
      loadProcessGraph();
    }
    renderEndpointSensorsViews();
  }

  function renderEndpointDenied() {
    const msg = 'Device evidence requires explicit authorization in your active session scope.';
    if ($('proc-tbody')) $('proc-tbody').innerHTML = `<tr><td colspan="6" class="empty-cell">${msg}</td></tr>`;
    if ($('file-suspicious-tbody')) $('file-suspicious-tbody').innerHTML = `<tr><td colspan="6" class="empty-cell">${msg}</td></tr>`;
    if ($('file-ordinary-tbody')) $('file-ordinary-tbody').innerHTML = `<tr><td colspan="5" class="empty-cell">${msg}</td></tr>`;
    if ($('clip-history-tbody')) $('clip-history-tbody').innerHTML = `<tr><td colspan="5" class="empty-cell">${msg}</td></tr>`;
    if ($('net-conn-tbody')) $('net-conn-tbody').innerHTML = `<tr><td colspan="7" class="empty-cell">${msg}</td></tr>`;
  }

  async function loadActiveProcesses() {
    if (!isDeviceScopeAllowed()) return renderEndpointDenied();
    const tbody = $('proc-tbody');
    try {
      const [procData, graphData] = await Promise.all([
        apiFetchJson('active-procs', '/process/active'),
        state.processGraph.nodes.length === 0 ? apiFetchJson('proc-graph-init', '/process/graph') : Promise.resolve(null),
      ]);
      if (graphData) state.processGraph = { nodes: graphData.nodes || [], edges: graphData.edges || [] };
      if (!procData) return;
      state.activeProcesses = procData.processes || [];
      if ($('proc-count-badge')) $('proc-count-badge').textContent = `${state.activeProcesses.length} tracked`;
      renderProcessTable();
    } catch (_) {
      if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Monitoring status unavailable.</td></tr>';
    }
  }

  function renderProcessTable() {
    const tbody = $('proc-tbody');
    if (!tbody) return;
    if (!isDeviceScopeAllowed()) return renderEndpointDenied();

    const q = ($('proc-search')?.value || '').trim().toLowerCase();
    const flaggedPids = new Set((state.processGraph.nodes || []).filter(n => n.flagged).map(n => n.pid));
    const filtered = state.activeProcesses.filter(p =>
      !q || `${p.name || ''} ${p.pid || ''} ${p.parent_name || ''}`.toLowerCase().includes(q)
    );

    tbody.innerHTML = filtered.length === 0
      ? '<tr><td colspan="6" class="empty-cell">No matching processes found.</td></tr>'
      : filtered.slice(0, 120).map(p => {
          const isFlagged = flaggedPids.has(p.pid);
          return `
            <tr>
              <td><strong>${escapeHtml(p.name || 'unknown')}</strong></td>
              <td class="mono">${escapeHtml(p.pid)}</td>
              <td>${escapeHtml(p.parent_name || '—')} (${escapeHtml(p.ppid ?? '—')})</td>
              <td>${escapeHtml(formatTime(p.create_time))}</td>
              <td><span class="badge ${isFlagged ? 'critical' : 'ok'}">${isFlagged ? 'Flagged' : 'Normal'}</span></td>
              <td><button type="button" class="btn btn-secondary btn-xs" data-proc-pid="${escapeHtml(p.pid)}">Inspect</button></td>
            </tr>
          `;
        }).join('');
  }

  function inspectProcessRecord(proc) {
    const el = $('proc-node-inspector');
    if (el) {
      el.innerHTML = `
        <h3>${escapeHtml(proc.name || 'Process')} (PID ${escapeHtml(proc.pid)})</h3>
        <div class="kv-stack">
          <div class="kv-item"><span class="kv-k">Scope</span><span class="kv-v">Device evidence</span></div>
          <div class="kv-item"><span class="kv-k">Parent Process</span><span class="kv-v">${escapeHtml(proc.parent_name || 'Unknown')} (PPID ${escapeHtml(proc.ppid ?? '—')})</span></div>
          <div class="kv-item"><span class="kv-k">Start Time</span><span class="kv-v">${escapeHtml(formatDateTime(proc.create_time))}</span></div>
          <div class="kv-item"><span class="kv-k">Executable</span><code class="kv-code">${escapeHtml(proc.exe || 'Unavailable')}</code></div>
          <div class="kv-item"><span class="kv-k">Command Line</span><code class="kv-code">${escapeHtml(proc.cmdline || 'Unavailable')}</code></div>
        </div>
      `;
    }
    if ($('proc-graph-wrapper')?.style.display === 'none') {
      openDrawerWithCustomRecord({
        event_id: `PROC-${proc.pid}`,
        timestamp: proc.create_time,
        source: 'process',
        severity: proc.flagged ? 'high' : 'info',
        topic: 'sensor.process',
        description: `Active device process ${proc.name} (PID ${proc.pid})`,
        detection_reason: proc.description || 'Process observed via periodic user-mode device inventory.',
        finding_limits: 'User-mode snapshot does not capture transient processes exiting between polls.',
        mitre_id: proc.mitre_id || null,
        mitre_name: proc.mitre_name || null,
        evidence: proc,
      });
    }
  }

  async function loadProcessGraph() {
    if (!isDeviceScopeAllowed()) return;
    try {
      const data = await apiFetchJson('proc-graph', '/process/graph');
      if (!data) return;
      state.processGraph = { nodes: data.nodes || [], edges: data.edges || [] };
      renderProcessTable();
      renderProcessGraphD3();
    } catch (_) {
      if ($('process-graph-container')) $('process-graph-container').innerHTML = '<div class="empty-msg">Process hierarchy graph unavailable.</div>';
    }
  }

  function renderProcessGraphD3() {
    const container = $('process-graph-container');
    if (!container || typeof d3 === 'undefined') return;
    container.innerHTML = '';

    const nodes = (state.processGraph.nodes || []).map(n => ({ ...n, id: n.pid }));
    const nodeIds = new Set(nodes.map(n => n.id));
    const links = (state.processGraph.edges || [])
      .filter(e => nodeIds.has(e.from) && nodeIds.has(e.to))
      .map(e => ({ source: e.from, target: e.to }));

    if (nodes.length === 0) {
      container.innerHTML = '<div class="empty-msg">No process lineage data available.</div>';
      return;
    }

    const width = container.clientWidth || 640;
    const height = container.clientHeight || 360;
    const svg = d3.select(container).append('svg').attr('width', '100%').attr('height', '100%').attr('viewBox', `0 0 ${width} ${height}`);
    const g = svg.append('g');
    const zoom = d3.zoom().scaleExtent([0.3, 3]).on('zoom', (ev) => g.attr('transform', ev.transform));
    svg.call(zoom);
    state.graphSvg = svg;
    state.graphZoom = zoom;

    const sim = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(links).id(d => d.id).distance(70))
      .force('charge', d3.forceManyBody().strength(-180))
      .force('center', d3.forceCenter(width / 2, height / 2));

    const linkSel = g.append('g').attr('stroke', '#CBD5E1').attr('stroke-width', 1.4).selectAll('line').data(links).enter().append('line');
    const nodeSel = g.append('g').selectAll('g').data(nodes).enter().append('g').style('cursor', 'pointer').on('click', (_, d) => inspectProcessRecord(d));
    nodeSel.append('circle').attr('r', d => (d.flagged ? 10 : 7)).attr('fill', d => (d.flagged ? '#DC2626' : '#0F766E')).attr('stroke', '#FFFFFF').attr('stroke-width', 2);
    nodeSel.append('text').attr('dx', 11).attr('dy', 4).style('font-size', '11px').style('fill', '#0F172A').text(d => `${d.name || 'proc'} (${d.pid})`);

    sim.on('tick', () => {
      linkSel.attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);
      nodeSel.attr('transform', d => `translate(${d.x},${d.y})`);
    });
  }

  function renderEndpointSensorsViews() {
    if (!isDeviceScopeAllowed()) return renderEndpointDenied();
    const s = state.sensorsData;
    const fmtCoverage = (label, obj, modeText, fallbackObs, fallbackLim) => {
      if (!obj) return `<strong>${escapeHtml(label)}:</strong> <span>Monitoring status unavailable.</span>`;
      const st = obj.status || 'Unavailable';
      const lastChk = obj.last_successful_scan ? formatTime(obj.last_successful_scan) : 'No check timestamp';
      const lastObs = obj.last_observation_at ? formatTime(obj.last_observation_at) : fallbackObs;
      const lim = obj.last_error || obj.limitation || fallbackLim;
      return `<span><strong>${escapeHtml(label)}</strong> · State: <code>${escapeHtml(st)}</code> · Mode: ${escapeHtml(obj.mode || modeText)} · Last check: ${escapeHtml(lastChk)} · Last obs: ${escapeHtml(lastObs)}</span><span class="muted-sm">${escapeHtml(lim)}</span>`;
    };

    if ($('ep-proc-coverage')) {
      const pCount = s?.process_sensor?.active_processes_tracked ?? 0;
      $('ep-proc-coverage').innerHTML = fmtCoverage('Process Sensor', s?.process_sensor, 'Polled snapshot + WMI/ETW fallback', pCount ? `${pCount} active tracked` : 'No processes listed', 'Requires process query permissions for elevated PIDs');
    }

    const watchEl = $('file-watch-dirs');
    const fsMetaEl = $('file-sensor-meta');
    const fs = s?.filesystem_sensor;
    if ($('ep-file-coverage')) {
      const fScanned = fs?.files_scanned ?? 0;
      $('ep-file-coverage').innerHTML = fmtCoverage('Filesystem Entropy Sensor', fs, 'Watchdog + Shannon entropy', fScanned ? `${fScanned} writes scanned` : 'No watched writes yet', 'Scoped strictly to configured user watch directories');
    }
    if (watchEl) {
      const dirs = fs?.watch_paths || [];
      watchEl.innerHTML = dirs.length === 0
        ? '<div class="empty-msg">Monitoring status unavailable.</div>'
        : `<ul class="stat-list">${dirs.map(p => `<li><code>${escapeHtml(p)}</code></li>`).join('')}</ul>`;
    }
    if (fsMetaEl) {
      const entTh = state.settingsOriginal?.entropy_threshold || '7.2';
      const burstTh = state.settingsOriginal?.burst_count_threshold || '8';
      fsMetaEl.innerHTML = !fs
        ? '<div class="empty-msg">Monitoring status unavailable.</div>'
        : `<ul class="stat-list">
            <li><span>Sensor Status</span><strong>${escapeHtml(fs.status || 'Unknown')}</strong></li>
            <li><span>Files Scanned</span><strong>${fs.files_scanned ?? 0}</strong></li>
            <li><span>Configured Thresholds</span><strong>Entropy &ge; ${escapeHtml(entTh)} · Burst &ge; ${escapeHtml(burstTh)} / 5s</strong></li>
            <li><span>Burst Indicators Triggered</span><strong>${fs.burst_alerts_count ?? 0} (Recent density: ${fs.recent_burst_density ?? 0})</strong></li>
          </ul>`;
    }

    const fileEvents = state.deviceEvents.filter(ev => String(ev.topic || '').startsWith('sensor.filesystem'));
    const suspFiles = fileEvents.filter(ev => ev.burst_triggered || (Number(ev.entropy) || 0) >= 7.2);
    const ordFiles = fileEvents.filter(ev => !ev.burst_triggered && (Number(ev.entropy) || 0) < 7.2);
    const burstThDisp = state.settingsOriginal?.burst_count_threshold || '8';

    if ($('file-suspicious-tbody')) {
      $('file-suspicious-tbody').innerHTML = suspFiles.length === 0
        ? '<tr><td colspan="6" class="empty-cell">No suspicious high-entropy or burst file activity detected.</td></tr>'
        : suspFiles.map(ev => {
            const winSec = ev.window_seconds || 5;
            const reasonTxt = ev.detection_reason
              || `${ev.burst_count ?? 0} writes in ${winSec}s window (rule threshold ${burstThDisp}) · Entropy ${Number(ev.entropy || 0).toFixed(2)} bits/byte`;
            return `
            <tr>
              <td>${escapeHtml(formatTime(ev.timestamp))}</td>
              <td><code>${escapeHtml(window.CryptoVeilMerklePath.basenameOnly(ev.file_path) || '—')}</code></td>
              <td><span class="badge critical">${Number(ev.entropy || 0).toFixed(2)}</span></td>
              <td>${escapeHtml(ev.burst_count ?? '—')}</td>
              <td>${escapeHtml(reasonTxt)}</td>
              <td><button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button></td>
            </tr>
          `;
          }).join('');
    }
    if ($('file-ordinary-tbody')) {
      $('file-ordinary-tbody').innerHTML = ordFiles.length === 0
        ? '<tr><td colspan="5" class="empty-cell">No ordinary file events captured yet.</td></tr>'
        : ordFiles.slice(0, 40).map(ev => `
            <tr>
              <td>${escapeHtml(formatTime(ev.timestamp))}</td>
              <td><code>${escapeHtml(window.CryptoVeilMerklePath.basenameOnly(ev.file_path) || '—')}</code></td>
              <td>${Number(ev.entropy || 0).toFixed(2)}</td>
              <td>${escapeHtml(ev.event_kind || 'modified')}</td>
              <td><span class="badge neutral">Device evidence</span></td>
            </tr>
          `).join('');
    }

    const clip = s?.clipboard_sensor;
    if ($('ep-clip-coverage')) {
      $('ep-clip-coverage').innerHTML = fmtCoverage('Clipboard Sensor', clip, 'Interactive Tray Companion Hash-Only', clip?.changes_detected ? `${clip.changes_detected} hashed transitions` : 'None yet', 'Hashes only — contents never read or stored; requires active tray session');
    }
    if ($('clip-sensor-status')) $('clip-sensor-status').textContent = clip?.status || 'Unavailable';
    if ($('clip-sensor-mode')) $('clip-sensor-mode').textContent = clip?.mode ? `Mode: ${clip.mode}` : 'Monitoring status unavailable.';
    if ($('clip-changes-count')) $('clip-changes-count').textContent = clip ? String(clip.changes_detected ?? 0) : '—';
    if ($('clip-hijacks-count')) $('clip-hijacks-count').textContent = clip ? String(clip.hijacks_detected ?? 0) : '—';

    const clipEvents = state.deviceEvents.filter(ev => String(ev.topic || '').startsWith('sensor.clipboard'));
    if ($('clip-history-tbody')) {
      $('clip-history-tbody').innerHTML = clipEvents.length === 0
        ? '<tr><td colspan="5" class="empty-cell">No clipboard transitions recorded yet.</td></tr>'
        : clipEvents.map(ev => {
            const isSwap = ev.topic === 'sensor.clipboard.swap';
            const digest = ev.new_hash_prefix || ev.hash_prefix || 'SHA-256 hashed';
            return `
              <tr>
                <td>${escapeHtml(formatTime(ev.timestamp))}</td>
                <td><span class="badge ${isSwap ? 'critical' : 'neutral'}">${isSwap ? 'Rapid Replacement' : 'Transition'}</span></td>
                <td>${ev.delta_ms !== undefined ? `${Number(ev.delta_ms).toFixed(1)} ms` : escapeHtml(ev.detection_reason || 'Normal interval')}</td>
                <td class="mono">Digest: ${escapeHtml(digest)}</td>
                <td><button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button></td>
              </tr>
            `;
          }).join('');
    }

    const net = s?.network_sensor;
    if ($('ep-net-coverage')) {
      $('ep-net-coverage').innerHTML = fmtCoverage('Network Sensor', net, 'Polled Windows IP Helper (IPv4/IPv6)', net?.active_tracked_destinations ? `${net.active_tracked_destinations} destinations tracked` : 'No tracked flows yet', net?.recovery_guidance || 'Metadata only — packet payloads are never inspected');
    }
    const netSt = String(net?.status || 'Unavailable').toUpperCase();
    const netTone = (netSt === 'ACTIVE' || netSt === 'QUIET_HEALTHY') ? 'ok' : (netSt === 'DEGRADED' ? 'warn' : 'neutral');
    const netLabel = !net ? 'Unavailable'
      : netSt === 'UNAVAILABLE' ? `Unavailable (${net.error_details?.os_error_name || net.last_error || 'Access denied'})`
      : netSt === 'DEGRADED' ? `Degraded (${(net.degraded_families || []).join(', ') || 'partial'})`
      : `${net.status} (${net.active_tracked_destinations ?? 0} tracked)`;
    setBadge($('net-sensor-status'), netLabel, netTone);

    const c2Events = state.deviceEvents.filter(ev => ev.topic === 'engine.network.c2');
    const dgaEvents = state.deviceEvents.filter(ev => ev.topic === 'engine.network.dga');
    const connEvents = state.deviceEvents.filter(ev =>
      ev.topic === 'sensor.network.connection' || ev.topic === 'engine.network.c2' || ev.topic === 'engine.network.dga'
    );

    if ($('net-c2-list')) {
      $('net-c2-list').innerHTML = c2Events.length === 0
        ? '<div class="empty-msg">No periodic C2 beaconing indicators detected.</div>'
        : c2Events.slice(0, 6).map(ev => `
            <div class="alert-feed-item">
              <div><strong>${escapeHtml(ev.remote_addr || 'unknown')}:${escapeHtml(ev.remote_port ?? '')}</strong><div class="muted-sm">${escapeHtml(ev.process_name || 'process')} · CoV ${ev.coefficient_of_variation ?? '—'}</div></div>
              <button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button>
            </div>
          `).join('');
    }
    if ($('net-dga-list')) {
      $('net-dga-list').innerHTML = dgaEvents.length === 0
        ? '<div class="empty-msg">No anomalous DGA domains detected.</div>'
        : dgaEvents.slice(0, 6).map(ev => `
            <div class="alert-feed-item">
              <div><code>${escapeHtml(ev.hostname || 'unknown')}</code><div class="muted-sm">Entropy ${ev.entropy_score ?? '—'} · ${escapeHtml(ev.process_name || 'process')}</div></div>
              <button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button>
            </div>
          `).join('');
    }
    if ($('net-conn-tbody')) {
      $('net-conn-tbody').innerHTML = connEvents.length === 0
        ? '<tr><td colspan="7" class="empty-cell">No network connection events recorded yet.</td></tr>'
        : connEvents.slice(0, 60).map(ev => {
            const cls = classifyEvent(ev);
            return `
              <tr>
                <td>${escapeHtml(formatTime(ev.timestamp))}</td>
                <td>${escapeHtml(ev.process_name || '—')}</td>
                <td class="mono">${escapeHtml(ev.pid ?? '—')}</td>
                <td class="mono">${escapeHtml(ev.remote_addr || ev.hostname || '—')}</td>
                <td class="mono">${escapeHtml(ev.remote_port ?? '—')}</td>
                <td><span class="badge ${cls.tone}">${cls.label}</span></td>
                <td><button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">Inspect</button></td>
              </tr>
            `;
          }).join('');
    }
  }

  // ── Alerts & Events Table (Scoped Only) ─────────────────────────────────
  function getFilteredAlerts() {
    const kw   = ($('flt-keyword')?.value || '').trim().toLowerCase();
    const sev  = $('flt-severity')?.value || 'all';
    const src  = $('flt-source')?.value || 'all';
    const typ  = $('flt-type')?.value || 'all';
    const stF  = $('flt-status')?.value || 'all';
    const clsF = $('flt-class')?.value || 'all';
    const fromStr = $('flt-from')?.value || '';
    const toStr   = $('flt-to')?.value || '';
    const fromMs  = fromStr ? new Date(fromStr).getTime() : null;
    const toMs    = toStr ? new Date(toStr).getTime() : null;

    return getAuthorizedVisibleEvents().filter(ev => {
      if (state.alertsSubtab === 'investigations' && !kw && stF === 'all' && clsF === 'all') {
        if (!isActionableEvent(ev)) return false;
      }
      if (sev !== 'all' && String(ev.severity || '').toLowerCase() !== sev) return false;
      if (src !== 'all' && !`${ev.source || ''} ${ev.topic || ''}`.toLowerCase().includes(src)) return false;
      if (typ !== 'all' && !String(ev.topic || '').toLowerCase().startsWith(typ)) return false;

      const caseStatus = getCaseStatusForEvent(ev);
      if (stF === 'open_only' && (caseStatus === 'Resolved' || caseStatus === 'False Positive')) return false;
      if (stF !== 'all' && stF !== 'open_only' && caseStatus !== stF) return false;

      const cls = classifyEvent(ev);
      if (clsF === 'live' && ev.is_simulated) return false;
      if (clsF === 'validation' && !ev.is_simulated) return false;
      if (clsF === 'suspicious' && cls.key !== 'suspicious' && cls.key !== 'incident') return false;
      if (clsF === 'observation' && cls.key !== 'observation') return false;

      if (fromMs || toMs) {
        const tsMs = (ev.timestamp || 0) * (ev.timestamp > 1e12 ? 1 : 1000);
        if (fromMs && tsMs < fromMs) return false;
        if (toMs && tsMs > toMs) return false;
      }

      if (kw) {
        const hay = `${ev.event_id || ''} ${getEventTitle(ev)} ${ev.file_path || ''} ${ev.evidence?.file_path || ''} ${ev.topic || ''} ${ev.source || ''} ${ev.device_id || ''} ${ev.hostname || ''} ${ev.process_name || ''} ${ev.pid || ''} ${ev.detection_reason || ''}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }

  function renderAlertsTable() {
    const tbody = $('alerts-tbody');
    const badge = $('alerts-count-badge');
    const metaBar = $('alerts-meta-bar');
    const newBtn = $('btn-alerts-new-items');
    if (!tbody) return;

    if (newBtn) {
      newBtn.style.display = state.newAlertsPendingCount > 0 ? 'inline-flex' : 'none';
      newBtn.textContent = `${state.newAlertsPendingCount} new event${state.newAlertsPendingCount === 1 ? '' : 's'} — Show latest`;
    }

    let tzTag = 'Local';
    try {
      tzTag = Intl.DateTimeFormat(undefined, { timeZoneName: 'short' }).formatToParts(new Date())
        .find(p => p.type === 'timeZoneName')?.value || 'Local';
    } catch (_) {}

    if (!isBrowserScopeReady() && !isDeviceScopeAllowed()) {
      if (badge) badge.textContent = '0 events';
      if (metaBar) metaBar.textContent = `Timezone: ${tzTag} · Buffer limit: ${MAX_EVENTS} records`;
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Account-specific activity unavailable. Pairing verification required.</td></tr>';
      return;
    }

    const totalAvail = getAuthorizedVisibleEvents().length;
    const filtered = getFilteredAlerts();
    const displayedCount = Math.min(filtered.length, 150);
    if (badge) badge.textContent = `${filtered.length} of ${totalAvail} events`;
    if (metaBar) {
      metaBar.textContent = `Showing ${displayedCount} of ${filtered.length} matching (${totalAvail} buffered, max ${MAX_EVENTS}) · ${tzTag}`;
    }

    tbody.innerHTML = filtered.length === 0
      ? `<tr><td colspan="7" class="empty-cell">${totalAvail === 0 ? 'No authorized security events received yet.' : state.alertsSubtab === 'investigations' ? 'No open investigations match the current filters.' : 'No events match your active filters.'}</td></tr>`
      : filtered.slice(0, 150).map(ev => {
          const sev = String(ev.severity || 'info').toLowerCase();
          const cls = classifyEvent(ev);
          const scopeLbl = isBrowserEventRecord(ev) ? 'Browser binding' : 'Device evidence';
          const statusTxt = isActionableEvent(ev) ? getCaseStatusForEvent(ev) : cls.label;
          return `
            <tr>
              <td>${escapeHtml(formatDateTime(ev.timestamp))}</td>
              <td><span class="badge ${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span></td>
              <td><strong>${escapeHtml(getEventTitle(ev))}</strong></td>
              <td>${escapeHtml(scopeLbl)}</td>
              <td class="mono">${escapeHtml(ev.device_id || 'local-host')}</td>
              <td><span class="badge ${cls.tone}">${escapeHtml(statusTxt)}</span></td>
              <td><button type="button" class="btn btn-secondary btn-xs" data-event-id="${escapeHtml(ev.event_id)}">View Details</button></td>
            </tr>
          `;
        }).join('');
  }

  function renderAllViews() {
    renderOverview();
    renderBrowserSection();
    renderAlertsTable();
    if (state.activeSection === 'endpoint') renderEndpointSensorsViews();
  }

  // ── Right-Side Event Details Drawer ─────────────────────────────────────
  function openDrawerByEventId(eventId) {
    const ev = state.eventById.get(eventId) || getAuthorizedVisibleEvents().find(e => e.event_id === eventId);
    if (!ev) return;
    openDrawerWithCustomRecord(ev);
  }

  function openDrawerWithCustomRecord(rawEv) {
    const drawer = $('event-drawer');
    const back   = $('drawer-backdrop');
    if (!drawer || !back) return;

    const ev = stripCrossAccountFields(rawEv);
    state.activeDrawerEvent = ev;

    const sev = String(ev.severity || 'info').toLowerCase();
    const cls = classifyEvent(ev);

    $('drw-title').textContent = getEventTitle(ev);
    $('drw-event-id').textContent = ev.event_id || 'Unavailable';
    $('drw-timestamp').textContent = `${formatDateTime(ev.timestamp)}${ev.timezone_name ? ` (${ev.timezone_name})` : ''}`;
    setBadge($('drw-severity'), sev.toUpperCase(), sev);
    setBadge($('drw-classification'), cls.label, cls.tone);

    // Show "View evidence path" action on authorized records cleanly
    const evPathBtn = $('btn-drw-evidence-path');
    if (evPathBtn) {
      const eligible = Boolean(ev.event_id || (ev.seq !== undefined && ev.seq !== null));
      evPathBtn.style.display = eligible ? 'inline-flex' : 'none';
    }

    $('drw-description').textContent = ev.description || getEventTitle(ev);
    $('drw-reason').textContent = ev.detection_reason || 'No automated detection rationale supplied.';
    $('drw-limits').textContent = ev.finding_limits || 'User-mode observation heuristics are indicators for investigation, not standalone proof of compromise.';

    const nextEl = $('drw-next-check');
    if (nextEl) {
      const topic = String(ev.topic || '');
      if (topic.includes('filesystem')) nextEl.textContent = 'Verify the modifying process/user, review burst count vs threshold, and open Evidence path to check the immutable audit record.';
      else if (topic.startsWith('browser') || topic.includes('cookie')) nextEl.textContent = 'Check page HTTPS, certificate, and cookie attributes in Browser Security, and verify whether interaction was intentional.';
      else if (topic.includes('clipboard')) nextEl.textContent = 'Verify whether a trusted utility triggered the clipboard swap (raw clipboard text is never captured).';
      else if (topic.includes('network')) nextEl.textContent = 'Inspect the owning PID in Process Monitoring and verify whether the remote IP/port matches expected software.';
      else nextEl.textContent = 'Inspect supporting records, add analyst notes if warranted, or open Evidence path to verify checkpoint inclusion.';
    }

    const tlEl = $('drw-timeline');
    if (tlEl) {
      const sameCase = getAuthorizedVisibleEvents()
        .filter(other => (other.event_id === ev.event_id) || (ev.incident_id && other.incident_id === ev.incident_id) || (ev.pid && other.pid === ev.pid && !isBrowserEventRecord(other)) || (ev.hostname && other.hostname === ev.hostname && isBrowserEventRecord(other)))
        .slice(0, 5)
        .sort((a, b) => (Number(a.timestamp) || 0) - (Number(b.timestamp) || 0));
      const tlSteps = sameCase.map(rec =>
        `${formatTime(rec.timestamp)} · ${getEventTitle(rec)} (ID: ${rec.event_id}${rec.seq !== undefined && rec.seq !== null ? `, Seq #${rec.seq}` : ''})`
      );
      tlSteps.push(isActionableEvent(ev) ? `Current analyst decision: ${getCaseStatusForEvent(ev)}` : `Classification: ${cls.label}`);
      tlEl.innerHTML = `<ul class="stat-list">${tlSteps.map(line => `<li><span>${escapeHtml(line)}</span></li>`).join('')}</ul>`;
    }

    const evBox = $('drw-evidence');
    const evidenceObj = stripCrossAccountFields(ev.evidence || ev.detail || {});
    const pairs = Object.entries(evidenceObj).slice(0, 12);
    evBox.innerHTML = pairs.length > 0
      ? `<ul class="stat-list">${pairs.map(([k, v]) => `<li><span>${escapeHtml(k)}</span><strong>${escapeHtml(typeof v === 'object' ? JSON.stringify(v) : String(v))}</strong></li>`).join('')}</ul>`
      : '<span class="muted-sm">No structured supporting fields attached.</span>';

    if ($('drw-mitre-wrap')) {
      $('drw-mitre-wrap').style.display = ev.mitre_id ? 'block' : 'none';
    }
    $('drw-mitre').textContent = ev.mitre_id
      ? `${ev.mitre_id}${ev.mitre_name ? ` — ${ev.mitre_name}` : ''}`
      : 'Not mapped';

    const relEl = $('drw-related');
    const related = getAuthorizedVisibleEvents().filter(other => {
      if (other.event_id === ev.event_id) return false;
      if (ev.pid && other.pid === ev.pid) return true;
      if (ev.hostname && other.hostname === ev.hostname) return true;
      return false;
    }).slice(0, 4);

    relEl.innerHTML = related.length === 0
      ? '<div class="muted-sm">No related events in authorized session scope.</div>'
      : related.map(r => `
          <button type="button" class="related-btn" data-event-id="${escapeHtml(r.event_id)}">
            <strong>${escapeHtml(getEventTitle(r))}</strong> · ${escapeHtml(formatTime(r.timestamp))}
          </button>
        `).join('');

    $('drw-json').textContent = JSON.stringify(ev, null, 2);

    const analystWrap = $('drw-analyst-wrap');
    const caseId = ev.incident_id || ev.evidence?.incident_id || ev.event_id || '';
    const canAnnotate = isBrowserEventRecord(ev) ? isBrowserScopeReady() : isDeviceScopeAllowed();
    const isAlertLike = Boolean(ev.incident_id || ev.mitre_id || sev !== 'info' || cls.key !== 'observation');
    if (analystWrap) {
      if (caseId && canAnnotate && isAlertLike) {
        analystWrap.style.display = 'block';
        analystWrap.dataset.incidentId = caseId;
        const draft = state.unsavedNoteDrafts.get(caseId);
        if ($('drw-inc-status')) $('drw-inc-status').value = draft?.status || getCaseStatusForEvent(ev) || 'New';
        if ($('drw-note-feedback')) $('drw-note-feedback').textContent = draft ? 'Unsaved draft restored for this session.' : '';
        if ($('drw-note-input')) $('drw-note-input').value = draft?.text || '';
        if ($('drw-note-history')) $('drw-note-history').textContent = 'Loading analyst notes…';
        apiFetchJson(null, '/incidents').then((data) => {
          const inc = (data?.incidents || []).find(x => x.incident_id === caseId || x.case_id === caseId);
          if (!inc) {
            if ($('drw-note-history')) $('drw-note-history').textContent = 'No investigation notes recorded yet.';
            return;
          }
          state.incidentsById.set(caseId, inc);
          if ($('drw-inc-status') && inc.status && !state.unsavedNoteDrafts.get(caseId)?.status) {
            $('drw-inc-status').value = inc.status;
          }
          const notes = inc.notes || [];
          if ($('drw-note-history')) {
            $('drw-note-history').innerHTML = notes.length === 0
              ? 'No investigation notes recorded yet.'
              : notes.slice(-5).map(n => `<div>• <strong>${escapeHtml(n.author || 'Analyst')}</strong>: ${escapeHtml(n.text)}</div>`).join('');
          }
        }).catch(() => {
          if ($('drw-note-history')) $('drw-note-history').textContent = 'Incident note history unavailable.';
        });
      } else {
        analystWrap.style.display = 'none';
        analystWrap.dataset.incidentId = '';
      }
    }

    drawer.style.display = 'flex';
    back.style.display = 'block';
  }

  function closeDrawer() {
    state.activeDrawerEvent = null;
    if ($('event-drawer')) $('event-drawer').style.display = 'none';
    if ($('drawer-backdrop')) $('drawer-backdrop').style.display = 'none';
  }

  // ── Forensic Evidence Section ───────────────────────────────────────────
  async function refreshForensicsSection() {
    await Promise.allSettled([
      fetchEventsChainAndSeedMerklePath(),
      fetchOffhostEvidences(),
      loadDailySeals(),
      loadDestinationStatus(),
    ]);
    renderForensicIndicators();
  }

  function renderForensicIndicators() {
    const f = state.forensics;
    const toneFor = (s) => s === 'Verified' ? 'ok' : s === 'Verification Failed' ? 'critical' : 'neutral';
    setBadge($('ind-chain'), f.chain, toneFor(f.chain));
    setBadge($('ind-merkle'), f.merkle, toneFor(f.merkle));
    setBadge($('ind-sig'), f.sig, toneFor(f.sig));
    setBadge($('ind-daily'), f.daily, toneFor(f.daily));
    const trTone = f.transfer === 'Independently Confirmed Remote Storage' ? 'ok'
      : f.transfer === 'Transfer Failed' ? 'critical'
      : f.transfer === 'Remote Destination Configured' ? 'info' : 'warn';
    setBadge($('ind-transfer'), f.transfer, trTone);
    if ($('ind-transfer-sub')) $('ind-transfer-sub').textContent = f.transferHint;
    if ($('ind-last-verif')) $('ind-last-verif').textContent = f.lastVerif;
    renderOverview();
  }

  async function fetchEventsChainAndSeedMerklePath() {
    const listEl = $('chain-explorer-list');
    if (!isDeviceScopeAllowed()) {
      merklePath.resetAll();
      if (listEl) listEl.innerHTML = '<div class="empty-msg">Device evidence authorization required to view chain records.</div>';
      return;
    }

    try {
      const data = await apiFetchJson('events-chain', '/forensics/events_chain?limit=60');
      const rawChain = data?.chain || [];
      // Filter/sanitize chain entries so browser records without active binding never leak other account labels
      const chain = rawChain.filter(blk => {
        const isBr = String(blk.source || '').toLowerCase() === 'browser' || String(blk.topic || '').startsWith('browser');
        return !isBr || isBrowserScopeReady();
      }).map(blk => ({
        ...blk,
        data: stripCrossAccountFields(blk.data || {}),
      }));

      // Feed Merkle Path panel strictly from authorized chain entries + authorized live events
      const combinedForPath = [];
      for (const ev of getEligibleMerkleEvents()) combinedForPath.push(ev);
      for (const blk of chain.slice().reverse()) {
        combinedForPath.push({
          event_id: blk.event_id,
          seq: blk.seq,
          timestamp: blk.timestamp,
          topic: blk.topic,
          source: blk.source,
          severity: blk.severity,
          record_hash: blk.hash,
          evidence: blk.data,
          data: blk.data,
        });
      }
      merklePath.setItems(combinedForPath, chain);

      if (!listEl) return;
      if (chain.length === 0) {
        listEl.innerHTML = '<div class="empty-msg">No evidence available.</div>';
        return;
      }
      listEl.innerHTML = chain.slice().reverse().map(blk => `
        <div class="chain-item">
          <div style="display:flex;justify-content:space-between;gap:8px;">
            <strong>#${escapeHtml(blk.seq)} · ${escapeHtml(blk.topic)}</strong>
            <button type="button" class="btn btn-secondary btn-xs" data-chain-seq="${escapeHtml(blk.seq)}">Evidence path</button>
          </div>
          <div class="kv-code" style="margin-top:4px;">Record hash: ${escapeHtml(blk.hash || '—')}</div>
          <div class="muted-sm" style="margin-top:2px;">Prev: <code>${escapeHtml((blk.prev_hash || '').slice(0, 24))}…</code> · ${escapeHtml(formatTime(blk.timestamp))}</div>
        </div>
      `).join('');

      listEl.querySelectorAll('[data-chain-seq]').forEach(btn => {
        btn.addEventListener('click', () => {
          const seqNum = Number(btn.dataset.chainSeq);
          const match = chain.find(x => Number(x.seq) === seqNum);
          if (match) {
            merklePath.selectEvent({
              event_id: match.event_id || `seq:${match.seq}`,
              seq: match.seq,
              timestamp: match.timestamp,
              topic: match.topic,
              source: match.source,
              severity: match.severity,
              record_hash: match.hash,
              evidence: match.data,
              data: match.data,
            });
            $('evidence-path-panel')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          }
        });
      });
    } catch (_) {
      merklePath.resetAll();
      if (listEl) listEl.innerHTML = '<div class="empty-msg">Verification Unavailable while agent is disconnected.</div>';
    }
  }

  async function fetchOffhostEvidences() {
    const tbody = $('offhost-records-tbody');
    if (!isDeviceScopeAllowed()) {
      if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Authorization required.</td></tr>';
      return;
    }
    try {
      const data = await apiFetchJson('offhost-ev', '/forensics/offhost_evidences?limit=50');
      if (!data) return;
      const cps = data.checkpoints || [];
      const latestCp = cps[cps.length - 1];

      if ($('for-checkpoint-count')) $('for-checkpoint-count').textContent = String(data.total_checkpoints ?? cps.length);
      if ($('for-merkle-root')) $('for-merkle-root').textContent = latestCp?.merkle_root || 'No evidence available yet';
      if ($('for-ed25519-sig')) $('for-ed25519-sig').textContent = latestCp?.signature || 'No signature available yet';
      if (state.statusData && $('for-pending-count')) {
        $('for-pending-count').textContent = String(state.statusData.pending_in_batch ?? 0);
      }

      const events = (data.events || []).filter(rec => {
        const ev = rec.event || {};
        return !isBrowserEventRecord(ev) || isBrowserScopeReady();
      });
      if (tbody) {
        tbody.innerHTML = events.length === 0
          ? '<tr><td colspan="6" class="empty-cell">No preserved reference evidence records available.</td></tr>'
          : events.slice(-30).reverse().map(rec => {
              const ev = stripCrossAccountFields(rec.event || {});
              const target = ev.file_path
                ? window.CryptoVeilMerklePath.basenameOnly(ev.file_path)
                : (ev.hostname || ev.process_name || 'Device record');
              return `
                <tr>
                  <td class="mono">#${escapeHtml(rec.seq)}</td>
                  <td>${escapeHtml(ev.topic || ev.event_kind || 'event')}</td>
                  <td>${escapeHtml(target)}</td>
                  <td>${escapeHtml(ev.trust_score ?? ev.severity ?? '—')}</td>
                  <td class="mono">${escapeHtml((rec.hash || '').slice(0, 18))}…</td>
                  <td><span class="badge neutral">Preserved Copy</span></td>
                </tr>
              `;
            }).join('');
      }
    } catch (_) {
      if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Reference evidence unavailable.</td></tr>';
    }
  }

  async function loadDestinationStatus() {
    const badge = $('for-dest-status-badge');
    const detail = $('for-dest-details');
    try {
      const data = await apiFetchJson('dest-status', '/settings/offhost');
      const st = data?.status || {};
      const cfg = data?.config || {};

      let label = 'Local Backup';
      let hint  = 'Stored on monitored workstation only — does not provide independent host-compromise protection.';
      if (st.total_failed > 0 || st.last_error) {
        label = 'Transfer Failed';
        hint = st.last_error || 'Remote reference transfer reported errors.';
      } else if (cfg.destination_type === 'REMOTE_WEBHOOK' || cfg.destination_type === 'NETWORK_SHARE') {
        if (st.is_genuinely_offhost && st.total_transferred > 0) {
          label = 'Independently Confirmed Remote Storage';
          hint = `Target: ${st.configured_target || cfg.remote_url || cfg.network_share_path}`;
        } else {
          label = st.total_transferred > 0 ? 'Remote Destination Configured' : 'Transfer Pending';
          hint = `Configured target: ${cfg.remote_url || cfg.network_share_path || 'Unset'}`;
        }
      }

      state.forensics.transfer = label;
      state.forensics.transferHint = hint;
      setBadge(badge, label, label === 'Independently Confirmed Remote Storage' ? 'ok' : label === 'Transfer Failed' ? 'critical' : 'warn');
      if (detail) {
        detail.innerHTML = `<strong>${escapeHtml(label)}</strong> — ${escapeHtml(hint)} (Transferred: ${st.total_transferred ?? 0}, Failed: ${st.total_failed ?? 0})`;
      }
      renderForensicIndicators();
    } catch (_) {
      setBadge(badge, 'Verification Unavailable', 'neutral');
      if (detail) detail.textContent = 'Storage status unavailable while agent is disconnected.';
    }
  }

  async function loadDailySeals() {
    const listEl = $('daily-seals-list');
    try {
      const data = await apiFetchJson('daily-seals', '/forensics/daily_seals');
      const seals = data?.seals || data?.daily_seals || [];
      if ($('for-daily-count')) $('for-daily-count').textContent = String(seals.length);
      if (!listEl) return;
      listEl.innerHTML = seals.length === 0
        ? '<div class="empty-msg">No daily seals created yet.</div>'
        : seals.slice().reverse().map(s => `
            <div class="chain-item">
              <div style="display:flex;justify-content:space-between;gap:8px;">
                <strong>${escapeHtml(s.date)}</strong>
                <span>${escapeHtml(s.events_count ?? 0)} event(s)</span>
              </div>
              <div class="muted-sm">Prev-day link: <code>${escapeHtml((s.prev_day_seal_hash || 'GENESIS').slice(0, 20))}</code></div>
            </div>
          `).join('');
    } catch (_) {
      if (listEl) listEl.innerHTML = '<div class="empty-msg">Daily seals unavailable.</div>';
    }
  }

  function showForensicOutcome(ok, title, summary, diffHtml = '') {
    const box = $('for-verif-result');
    if (!box) return;
    box.style.display = 'block';
    box.className = `verif-outcome ${ok ? 'ok' : 'fail'}`;
    $('for-verif-title').textContent = title;
    $('for-verif-summary').textContent = summary;
    $('for-diff-container').innerHTML = diffHtml;
  }

  function setupForensicActions() {
    $('btn-verify-chain')?.addEventListener('click', async () => {
      try {
        const data = await apiFetchJson(null, '/forensics/verify_chain');
        if (!data.total_events) {
          state.forensics.chain = 'No Evidence Available';
          showForensicOutcome(true, 'No Evidence Available', 'No events have been written to the audit chain yet.');
        } else if (data.verified) {
          state.forensics.chain = 'Verified';
          state.forensics.lastVerif = new Date().toLocaleTimeString();
          showForensicOutcome(true, 'SHA-256 Hash Chain Verified', `All ${data.total_events} sequential hash-chain records match expected links.`);
        } else {
          state.forensics.chain = 'Verification Failed';
          showForensicOutcome(false, 'Hash Chain Verification Failed', `Detected ${data.violations?.length || 0} discrepancy(ies).`);
        }
      } catch (err) {
        state.forensics.chain = 'Verification Unavailable';
        showForensicOutcome(false, 'Verification Unavailable', err.message);
      }
      renderForensicIndicators();
    });

    $('btn-verify-integrity')?.addEventListener('click', async () => {
      try {
        const data = await apiFetchJson(null, '/forensics/verify_integrity');
        const cpAllValid = Array.isArray(data.checkpoint_verifications) && data.checkpoint_verifications.length > 0
          ? data.checkpoint_verifications.every(c => c.merkle_valid !== false && c.signature_valid !== false)
          : null;

        if (data.total_local_events === 0 && data.total_offhost_events === 0) {
          state.forensics.chain = 'No Evidence Available';
          state.forensics.merkle = 'No Evidence Available';
          state.forensics.sig = 'No Evidence Available';
          showForensicOutcome(true, 'No Evidence Available', 'No local or reference evidence records exist yet.');
        } else if (data.verified) {
          state.forensics.chain = 'Verified';
          state.forensics.merkle = cpAllValid === false ? 'Verification Failed' : (cpAllValid === true ? 'Verified' : 'Not Verified');
          state.forensics.sig = cpAllValid === false ? 'Verification Failed' : (cpAllValid === true ? 'Verified' : 'Not Verified');
          state.forensics.lastVerif = new Date().toLocaleTimeString();
          if ($('btn-restore-reference')) $('btn-restore-reference').style.display = 'none';
          showForensicOutcome(true, 'Reference Comparison Passed', `Verified ${data.total_local_events} local records against ${data.total_offhost_events} reference records.`);
        } else {
          state.forensics.chain = 'Verification Failed';
          state.forensics.merkle = 'Verification Failed';
          state.forensics.sig = 'Verification Failed';
          if ($('btn-restore-reference')) $('btn-restore-reference').style.display = 'inline-flex';
          const recs = data.tampered_records || [];
          const diffTable = recs.length ? `
            <table class="data-table">
              <thead><tr><th>Seq</th><th>Issue</th><th>Message</th></tr></thead>
              <tbody>${recs.map(r => `<tr><td>#${escapeHtml(r.seq)}</td><td>${escapeHtml(r.type)}</td><td>${escapeHtml(r.message)}</td></tr>`).join('')}</tbody>
            </table>
          ` : '';
          showForensicOutcome(false, 'Integrity Discrepancy Detected', `${data.tampered_count || recs.length} record discrepancy(ies) detected.`, diffTable);
        }
      } catch (err) {
        state.forensics.chain = 'Verification Unavailable';
        showForensicOutcome(false, 'Verification Unavailable', err.message);
      }
      renderForensicIndicators();
    });

    $('btn-seal-checkpoint')?.addEventListener('click', async () => {
      try {
        const res = await apiFetchJson(null, '/forensics/seal_checkpoint', { method: 'POST', headers: getAuthHeaders() });
        toast(`Sealed Merkle checkpoint #${res.checkpoint_seq} (${res.events_included} event(s)).`);
        state.forensics.merkle = 'Verified';
        state.forensics.sig = 'Verified';
        await refreshForensicsSection();
        merklePath.onCheckpointNotification();
      } catch (err) {
        toast(`Could not seal checkpoint: ${err.message}`);
      }
    });

    $('btn-seal-day')?.addEventListener('click', async () => {
      try {
        await apiFetchJson(null, '/forensics/seal_day', { method: 'POST', headers: getAuthHeaders() });
        toast('Daily evidence seal created.');
        loadDailySeals();
      } catch (err) {
        toast(`Could not create daily seal: ${err.message}`);
      }
    });

    $('btn-verify-daily')?.addEventListener('click', async () => {
      try {
        const data = await apiFetchJson(null, '/forensics/verify_daily_seals');
        if (!data.total_seals) {
          state.forensics.daily = 'No Evidence Available';
          showForensicOutcome(true, 'No Daily Seals Available', 'Create a daily evidence seal first to verify day-to-day continuity.');
        } else if (data.verified) {
          state.forensics.daily = 'Verified';
          state.forensics.lastVerif = new Date().toLocaleTimeString();
          showForensicOutcome(true, 'Daily Evidence Linking Verified', `Verified ${data.total_seals} linked daily evidence seal(s).`);
        } else {
          state.forensics.daily = 'Verification Failed';
          showForensicOutcome(false, 'Daily Evidence Link Discrepancy', `${(data.violations || []).length} daily seal discrepancy(ies) found.`);
        }
      } catch (err) {
        state.forensics.daily = 'Verification Unavailable';
        showForensicOutcome(false, 'Verification Unavailable', err.message);
      }
      renderForensicIndicators();
    });

    $('btn-restore-reference')?.addEventListener('click', async () => {
      try {
        const data = await apiFetchJson(null, '/forensics/restore_all', { method: 'POST', headers: getAuthHeaders() });
        toast(`Restored ${data.restored_count ?? 0} record(s) from reference copy.`);
        if ($('btn-restore-reference')) $('btn-restore-reference').style.display = 'none';
        refreshForensicsSection();
      } catch (err) {
        toast(`Restore failed: ${err.message}`);
      }
    });

    $('btn-refresh-chain')?.addEventListener('click', fetchEventsChainAndSeedMerklePath);
    $('btn-refresh-offhost')?.addEventListener('click', () => { fetchOffhostEvidences(); loadDestinationStatus(); });

    $('btn-verify-proof')?.addEventListener('click', async () => {
      const seq = parseInt($('proof-seq-input')?.value || '0', 10);
      const out = $('proof-output');
      if (!out) return;
      out.style.display = 'block';
      out.textContent = `Fetching and verifying Merkle inclusion proof for sequence #${seq}…`;
      try {
        const proof = await apiFetchJson(null, `/forensics/proof/${seq}`);
        const ver = await apiFetchJson(null, '/forensics/verify_proof', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(proof),
        });
        out.innerHTML = `
          <div><strong>Inclusion Proof:</strong> ${ver.inclusion_verified ? 'Match' : 'Mismatch'}</div>
          <div><strong>Ed25519 Signature:</strong> ${ver.signature_verified ? 'Match' : 'Mismatch'}</div>
          <div class="muted-sm" style="margin-top:4px;">Signer trust: Self-supplied key · Checkpoint #${escapeHtml(proof.checkpoint_seq)} · Tree Size ${escapeHtml(proof.tree_size)}</div>
        `;
      } catch (err) {
        out.textContent = `Proof verification unavailable: ${err.message}`;
      }
    });
  }

  // ── Reports Section (Scoped to Binding or Authorized Device) ────────────
  async function loadReportsList() {
    const sel = $('rep-date-select');
    const hist = $('rep-history-list');
    const snap = bridgeScope.getSnapshot();
    const hasReportScope = isBrowserScopeReady() || isDeviceScopeAllowed();

    if (!hasReportScope) {
      if (hist) hist.innerHTML = '<div class="empty-msg">Sign in or verify browser pairing before viewing or downloading reports.</div>';
      $('rep-preview-title').textContent = 'Daily Security Report';
      $('rep-preview-meta').textContent = 'Authorized session required before viewing or downloading reports.';
      if ($('btn-gen-report')) $('btn-gen-report').disabled = true;
      ['btn-dl-pdf', 'btn-dl-csv', 'btn-dl-json', 'btn-recheck-sync'].forEach(id => { if ($(id)) $(id).disabled = true; });
      return;
    }

    if ($('btn-gen-report')) $('btn-gen-report').disabled = false;
    ['btn-dl-pdf', 'btn-dl-csv', 'btn-dl-json', 'btn-recheck-sync'].forEach(id => { if ($(id)) $(id).disabled = false; });

    const bq = isBrowserScopeReady() && snap.bindingId ? `?binding_id=${encodeURIComponent(snap.bindingId)}` : '';
    try {
      const data = await apiFetchJson('reports-list', `/reports${bq}`);
      state.reportsList = data?.reports || [];
      const today = new Date().toISOString().slice(0, 10);
      const dates = state.reportsList.map(r => r.date);
      if (!dates.includes(today)) dates.unshift(today);

      if (!state.selectedReportDate || !dates.includes(state.selectedReportDate)) {
        state.selectedReportDate = dates[0];
      }
      if (sel) {
        sel.innerHTML = dates.map(d => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join('');
        sel.value = state.selectedReportDate;
      }
      if (hist) {
        hist.innerHTML = state.reportsList.length === 0
          ? '<div class="empty-msg">No saved daily reports yet.</div>'
          : state.reportsList.map(r => `
              <button type="button" class="report-hist-item ${r.date === state.selectedReportDate ? 'active' : ''}" data-rep-date="${escapeHtml(r.date)}">
                <div><strong>${escapeHtml(r.date)}</strong> <span class="badge neutral">${escapeHtml(r.generation_mode === 'scheduled' ? 'Scheduled' : 'Manual')}</span><div class="muted-sm">${escapeHtml(r.total_events ?? 0)} events · ${escapeHtml(r.threats_detected ?? 0)} threats</div></div>
                <span class="badge ${r.integrity_verified ? 'ok' : 'warn'}">${escapeHtml(r.overall_status || 'Unknown')}</span>
              </button>
            `).join('');
      }
      await loadReportPreview(state.selectedReportDate);
    } catch (_) {
      if (hist) hist.innerHTML = '<div class="empty-msg">Reports unavailable while agent is disconnected.</div>';
    }
  }

  async function loadReportPreview(dateStr) {
    const snap = bridgeScope.getSnapshot();
    if (!dateStr || (!isBrowserScopeReady() && !isDeviceScopeAllowed())) return;
    if ($('rep-error')) $('rep-error').style.display = 'none';
    const bq = isBrowserScopeReady() && snap.bindingId ? `?binding_id=${encodeURIComponent(snap.bindingId)}` : '';
    try {
      const rep = await apiFetchJson(null, `/reports/${encodeURIComponent(dateStr)}${bq}`);
      renderReportData(rep);
      runSynchronousHashCheckup(dateStr);
    } catch (_) {
      $('rep-preview-title').textContent = `Daily Security Report — ${dateStr}`;
      $('rep-preview-meta').textContent = 'No report generated for this date yet.';
      runSynchronousHashCheckup(dateStr);
    }
  }

  function renderReportData(rep) {
    if (!rep) return;
    $('rep-preview-title').textContent = `Daily Security Report — ${rep.date}`;
    const genMode = rep.generation_mode === 'scheduled' ? 'Scheduled UTC Rollover' : 'Manual Snapshot';
    $('rep-preview-meta').textContent = `Generated: ${formatDateTime(rep.generated_at)} · Mode: ${genMode}`;
    if ($('rep-data-cutoff')) {
      $('rep-data-cutoff').textContent = `Data cutoff: ${formatDateTime(rep.generated_at)} UTC (${rep.date} window) · Immutable snapshot after generation/seal`;
    }
    const gapsBox = $('rep-coverage-gaps');
    const gaps = rep.scope?.coverage_gaps || [];
    const ad = rep.analyst_decisions || {};
    const valSum = rep.validation_summary || {};
    if (gapsBox) {
      gapsBox.style.display = 'block';
      const parts = [];
      parts.push(gaps.length === 0
        ? '<strong>Coverage &amp; Integrity Note:</strong> All authorized browser and workstation sources included for this UTC day.'
        : `<strong>Coverage &amp; Missing Periods:</strong><ul class="stat-list" style="margin-top:4px;">${gaps.map(g => `<li><span>${escapeHtml(g)}</span></li>`).join('')}</ul>`);
      if (ad.total > 0) {
        const decSummary = Object.entries(ad.by_status || {}).map(([k, v]) => `${k}: ${v}`).join(' · ');
        parts.push(`<div style="margin-top:6px;"><strong>Analyst Decisions (${ad.total}):</strong> ${escapeHtml(decSummary)}</div>`);
      }
      if (valSum.count > 0) {
        parts.push(`<div style="margin-top:4px;"><strong>Validation Findings:</strong> ${valSum.count} (excluded from production totals)</div>`);
      }
      gapsBox.innerHTML = parts.join('');
    }
    const ex = rep.executive_summary || {};
    const f  = rep.forensic_integrity || {};
    const b  = rep.browser_security || {};
    const ep = rep.endpoint_security || {};

    $('rep-overall-status').textContent = ex.overall_status || 'Unavailable';
    $('rep-total-events').textContent = String(ex.total_events ?? 0);
    $('rep-threats').textContent = String(ex.threats_detected ?? 0);
    $('rep-blocked').textContent = String(ex.threats_blocked ?? 0);
    $('rep-integrity').textContent = f.hash_chain_verified === true ? 'Verified' : f.hash_chain_verified === false ? 'Verification Failed' : 'Not Verified';

    const protCount = (b.sensitive_field_obfuscation_events ?? 0) + (b.sensitive_field_masking_events ?? 0);
    const cookieReviewCount = b.distinct_cookies_needing_review ?? b.cookie_findings_count ?? 0;
    $('rep-browser-stats').innerHTML = `
      <li><span>Sites Analyzed</span><strong>${b.sites_analyzed ?? 0}</strong></li>
      <li><span>Suspicious Sites</span><strong>${b.suspicious_sites ?? 0}</strong></li>
      <li><span>Confirmed Blocks</span><strong>${b.blocked_pages ?? 0}</strong></li>
      <li><span>Shadow AI Indicators</span><strong>${b.shadow_ai_detections ?? 0}</strong></li>
      <li><span>Cookie Audits (Reviewed)</span><strong>${b.cookie_audits_count ?? 0} (${cookieReviewCount} cookies flagged)</strong></li>
      <li><span>Field Protections</span><strong>${protCount}</strong></li>
    `;
    $('rep-endpoint-stats').innerHTML = `
      <li><span>Suspicious Processes</span><strong>${ep.suspicious_processes ?? 0}</strong></li>
      <li><span>Clipboard Rapid Swaps</span><strong>${ep.clipboard_hijack_attempts ?? 0}</strong></li>
      <li><span>Entropy Burst Anomalies</span><strong>${ep.file_ransomware_anomalies ?? 0}</strong></li>
      <li><span>Anti-Forensic Events</span><strong>${ep.anti_forensic_activity ?? 0}</strong></li>
      <li><span>Network Anomalies</span><strong>${ep.network_anomalies ?? 0}</strong></li>
    `;
    $('rep-forensic-stats').innerHTML = `
      <li><span>Total Evidence Events</span><strong>${f.total_evidence_events ?? 0}</strong></li>
      <li><span>Hash Chain</span><strong>${f.hash_chain_verified === true ? 'Verified' : 'Failed / Unverified'}</strong></li>
      <li><span>Merkle Checkpoints</span><strong>${f.merkle_checkpoints_sealed ?? 0}</strong></li>
      <li><span>Ed25519 Signatures</span><strong>${f.digital_signatures_verified ? 'Verified' : 'Unverified'}</strong></li>
      <li><span>Reference Replica</span><strong>${(f.off_host_evidence_verified ?? f.off_host_evidence_available) ? 'Independently Verified' : escapeHtml(f.off_host_transfer_status || 'Local / Unverified')}</strong></li>
    `;

    const mitreTbody = $('rep-mitre-tbody');
    const mitre = rep.mitre_attack || [];
    if (mitreTbody) {
      mitreTbody.innerHTML = mitre.length === 0
        ? '<tr><td colspan="4" class="empty-cell">No MITRE detections in selected report.</td></tr>'
        : mitre.map(m => `
            <tr>
              <td class="mono">${escapeHtml(m.technique_id)}</td>
              <td>${escapeHtml(m.technique_name)}</td>
              <td><span class="badge ${escapeHtml((m.severity || 'medium').toLowerCase())}">${escapeHtml((m.severity || '').toUpperCase())}</span></td>
              <td>${escapeHtml(formatTime(m.detection_time))}</td>
            </tr>
          `).join('');
    }
  }

  async function runSynchronousHashCheckup(dateStr) {
    const snap = bridgeScope.getSnapshot();
    const badge = $('rep-sync-badge');
    if (!isBrowserScopeReady() && !isDeviceScopeAllowed()) return;
    const bq = isBrowserScopeReady() && snap.bindingId ? `?binding_id=${encodeURIComponent(snap.bindingId)}` : '';
    try {
      const path = `/reports/${encodeURIComponent(dateStr || '')}/synchronous_hash_checkup${bq}`;
      const data = await apiFetchJson('sync-checkup', path);
      if (!data) return;
      $('rep-sync-old').textContent = data.old_hash || 'GENESIS';
      $('rep-sync-new').textContent = data.new_hash || '—';
      $('rep-sync-meta').textContent = `Latency: ${data.latency_ms ?? '—'} ms · Total Events: ${data.total_events ?? 0}`;
      setBadge(badge, data.verified ? 'Verified' : 'Verification Failed', data.verified ? 'ok' : 'critical');
    } catch (err) {
      setBadge(badge, 'Unavailable', 'neutral');
      $('rep-sync-meta').textContent = `Hash checkup unavailable: ${err.message}`;
    }
  }

  async function downloadReportFormat(fmt) {
    const snap = bridgeScope.getSnapshot();
    if (!isBrowserScopeReady() && !isDeviceScopeAllowed()) return;
    const dateStr = state.selectedReportDate || $('rep-date-select')?.value;
    const errEl = $('rep-error');
    if (errEl) errEl.style.display = 'none';
    if (!dateStr) return;
    try {
      const res = await window.CryptoVeilNative.saveReportWithNativeDialog(dateStr, fmt);
      if (res && res.saved) {
        toast(`Saved ${fmt.toUpperCase()} report (${res.bytes_written || 0} bytes).`);
      } else if (res && res.cancelled) {
        toast('Save cancelled.');
      } else if (res && res.content_base64) {
        toast(`Exported ${res.filename} (${res.bytes_length || 0} bytes).`);
      }
    } catch (err) {
      if (errEl) {
        errEl.style.display = 'block';
        errEl.textContent = `Export failed (${fmt.toUpperCase()}): ${err.message}`;
      }
    }
  }

  function setupReportControls() {
    $('rep-date-select')?.addEventListener('change', (e) => {
      state.selectedReportDate = e.target.value;
      loadReportPreview(state.selectedReportDate);
    });
    $('rep-history-list')?.addEventListener('click', (e) => {
      const btn = e.target.closest('.report-hist-item');
      if (!btn) return;
      state.selectedReportDate = btn.dataset.repDate;
      if ($('rep-date-select')) $('rep-date-select').value = state.selectedReportDate;
      loadReportsList();
    });
    $('btn-gen-report')?.addEventListener('click', async () => {
      const snap = bridgeScope.getSnapshot();
      if (!isBrowserScopeReady() && !isDeviceScopeAllowed()) return;
      const dateStr = state.selectedReportDate || $('rep-date-select')?.value;
      const loading = $('rep-loading');
      const errEl = $('rep-error');
      if (loading) loading.style.display = 'block';
      if (errEl) errEl.style.display = 'none';
      const bq = isBrowserScopeReady() && snap.bindingId ? `&binding_id=${encodeURIComponent(snap.bindingId)}` : '';
      try {
        const rep = await apiFetchJson(null, `/reports/generate?date_str=${encodeURIComponent(dateStr || '')}${bq}`, { method: 'POST' });
        renderReportData(rep);
        await loadReportsList();
        toast(`Report generated for ${dateStr}.`);
      } catch (err) {
        if (errEl) { errEl.style.display = 'block'; errEl.textContent = `Report generation failed: ${err.message}`; }
      } finally {
        if (loading) loading.style.display = 'none';
      }
    });
    $('btn-recheck-sync')?.addEventListener('click', () => runSynchronousHashCheckup(state.selectedReportDate));
    $('btn-dl-pdf')?.addEventListener('click', () => downloadReportFormat('pdf'));
    $('btn-dl-csv')?.addEventListener('click', () => downloadReportFormat('csv'));
    $('btn-dl-json')?.addEventListener('click', () => downloadReportFormat('json'));
  }

  // ── Settings, Rules & Diagnostics ───────────────────────────────────────
  async function refreshSettingsSection() {
    await Promise.allSettled([
      fetchCurrentSessionRole(),
      loadSettingsData(),
      loadDetectionRules(),
      loadBridgeAndBrokerDiagnostics(),
      loadSystemDiagnostics(),
    ]);
  }

  async function fetchCurrentSessionRole() {
    try {
      const data = await apiFetchJson('current-user', '/auth/current_user');
      if (!data) return;
      const u = data.user || data;
      // Never display unmasked raw email in UI
      state.currentUser = {
        role: u.role || 'User',
        is_admin: Boolean(u.is_admin),
      };
      if ($('set-active-role')) $('set-active-role').textContent = state.currentUser.role;
      setBadge($('rules-admin-badge'), state.currentUser.is_admin ? 'Admin Access Verified' : 'Read-Only Role', state.currentUser.is_admin ? 'accent' : 'neutral');
    } catch (_) {
      state.currentUser = null;
      if ($('set-active-role')) $('set-active-role').textContent = 'Unavailable';
      setBadge($('rules-admin-badge'), 'Role Unavailable', 'neutral');
    }
  }

  async function loadSettingsData() {
    if (!isDeviceScopeAllowed()) return;
    try {
      const [sRes, o] = await Promise.allSettled([
        apiFetchJson('settings-get', '/settings'),
        apiFetchJson('settings-offhost-get', '/settings/offhost'),
      ]);
      if (sRes.status === 'fulfilled' && sRes.value?.settings) {
        const s = sRes.value.settings;
        const wpStr = Array.isArray(s.watch_paths) ? s.watch_paths.join('; ') : '';
        const exStr = Array.isArray(s.watch_exclusions) ? s.watch_exclusions.join('; ') : '';
        if ($('set-watch-paths')) $('set-watch-paths').value = wpStr;
        if ($('set-exclusions')) $('set-exclusions').value = exStr;
        if ($('set-entropy-thresh') && s.entropy_threshold !== undefined) $('set-entropy-thresh').value = String(s.entropy_threshold);
        if ($('set-burst-thresh') && s.burst_count_threshold !== undefined) $('set-burst-thresh').value = String(s.burst_count_threshold);
        state.settingsOriginal.watch_paths = wpStr;
        state.settingsOriginal.watch_exclusions = exStr;
        state.settingsOriginal.entropy_threshold = String(s.entropy_threshold ?? 7.2);
        state.settingsOriginal.burst_count_threshold = String(s.burst_count_threshold ?? 8);
        if ($('sensor-effective-readback')) {
          $('sensor-effective-readback').textContent = `Effective: entropy >= ${s.entropy_threshold}, burst >= ${s.burst_count_threshold}, ${Array.isArray(s.watch_paths) ? s.watch_paths.length : 0} watch paths, ${Array.isArray(s.watch_exclusions) ? s.watch_exclusions.length : 0} exclusions.`;
        }
      }
      if (o.status === 'fulfilled' && o.value?.config) {
        const cfg = o.value.config;
        if ($('set-dest-mode') && cfg.destination_type) {
          $('set-dest-mode').value = cfg.destination_type;
          toggleStorageInputs(cfg.destination_type);
        }
        if ($('set-remote-url')) $('set-remote-url').value = cfg.remote_url || '';
        if ($('set-unc-path')) $('set-unc-path').value = cfg.network_share_path || '';
        state.settingsOriginal.destination_type = cfg.destination_type || 'LOCAL_BACKUP';
        state.settingsOriginal.remote_url = cfg.remote_url || '';
        state.settingsOriginal.network_share_path = cfg.network_share_path || '';
      }
      state.dirtySensors = false;
      state.dirtyStorage = false;
      updateDirtyBanner();
    } catch (_) {}
  }

  function toggleStorageInputs(mode) {
    if ($('set-remote-url-group')) $('set-remote-url-group').style.display = mode === 'REMOTE_WEBHOOK' ? 'block' : 'none';
    if ($('set-unc-group')) $('set-unc-group').style.display = mode === 'NETWORK_SHARE' ? 'block' : 'none';
  }

  function updateDirtyBanner() {
    if ($('settings-dirty-banner')) {
      $('settings-dirty-banner').style.display = (state.dirtySensors || state.dirtyStorage) ? 'block' : 'none';
    }
  }

  async function loadDetectionRules() {
    const container = $('rules-container');
    if (!container) return;
    try {
      const cat = state.selectedRuleCategory;
      const path = cat && cat !== 'all' ? `/rules?category=${encodeURIComponent(cat)}` : '/rules';
      const data = await apiFetchJson('rules-list', path);
      state.rules = data?.rules || [];
      renderRulesList();
    } catch (err) {
      state.rules = [];
      container.innerHTML = `<div class="empty-msg">Detection rules unavailable: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderRulesList() {
    const container = $('rules-container');
    if (!container) return;
    const filtered = state.selectedRuleCategory === 'all'
      ? state.rules
      : state.rules.filter(r => (r.category || 'process') === state.selectedRuleCategory);
    if (filtered.length === 0) {
      container.innerHTML = '<div class="empty-msg">No detection rules found for this category.</div>';
      return;
    }
    const admin = isAdminUser();
    container.innerHTML = filtered.map(r => `
      <div class="rule-row ${r.enabled ? '' : 'disabled'}">
        <div style="flex:1;min-width:0;">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>${escapeHtml(r.name || r.id)}</strong>
            <span class="badge ${escapeHtml((r.severity || 'high').toLowerCase())}">${escapeHtml((r.severity || 'high').toUpperCase())}</span>
            <span class="badge neutral">${escapeHtml((r.category || 'process').toUpperCase())}</span>
            <span class="badge info">${escapeHtml(r.mitre_id || 'T1059')}</span>
          </div>
          <div class="muted-sm">${escapeHtml(r.description || '')}</div>
        </div>
        <div class="btn-group">
          <span class="muted-sm">${r.hit_count || 0} hits</span>
          <button type="button" class="btn btn-secondary btn-xs" data-toggle-rule="${escapeHtml(r.id)}" data-rule-enabled="${Boolean(r.enabled)}" ${admin ? '' : 'disabled title="Admin required"'}>${r.enabled ? 'Disable' : 'Enable'}</button>
          ${(r.is_custom || String(r.id || '').startsWith('CV-CUSTOM')) ? `<button type="button" class="btn btn-danger-outline btn-xs" data-del-rule="${escapeHtml(r.id)}" ${admin ? '' : 'disabled'}>Delete</button>` : ''}
        </div>
      </div>
    `).join('');
  }

  async function loadBridgeAndBrokerDiagnostics() {
    const bEl = $('diag-bridge-status');
    const dlEl = $('diag-dead-letters');
    const snap = bridgeScope.getSnapshot();
    if (bEl) {
      bEl.innerHTML = `
        <div class="kv-item"><span class="kv-k">Scoped Binding State</span><strong>${escapeHtml(snap.statusLabel)}</strong></div>
        <div class="kv-item"><span class="kv-k">Active Binding Reference</span><strong>${snap.authenticated && snap.pairRef ? `Pair ${escapeHtml(snap.pairRef)} (${escapeHtml(snap.browserName)})` : 'No verified binding'}</strong></div>
      `;
    }
    try {
      const dl = await apiFetchJson('diag-dl', '/bus/dead_letters');
      if (dlEl && dl) {
        const letters = dl.dead_letters || [];
        dlEl.innerHTML = letters.length === 0
          ? '<span class="badge ok">0 Dead-Letter Errors</span>'
          : `<ul class="stat-list">${letters.slice(0, 6).map(x => `<li><span>${escapeHtml(x.topic)}</span><strong>${escapeHtml(x.error)}</strong></li>`).join('')}</ul>`;
      }
    } catch (_) {
      if (dlEl) dlEl.innerHTML = '<div class="empty-msg">Broker diagnostics unavailable.</div>';
    }
  }

  async function loadSystemDiagnostics() {
    const netEl = $('diag-net-info');
    const senEl = $('diag-sensors-detail');
    const repEl = $('diag-redacted-report');
    if ($('diag-app-version')) $('diag-app-version').textContent = `CryptoVeil v${state.appVersion}`;
    if ($('diag-ui-bundle')) $('diag-ui-bundle').textContent = state.uiBundleId;
    try {
      const [netInfo, sensors, diagSnap] = await Promise.all([
        apiFetchJson('diag-net', '/system/network_info'),
        isDeviceScopeAllowed() ? apiFetchJson('diag-sen', '/system/sensors') : Promise.resolve(null),
        apiFetchJson('diag-snap', '/system/diagnostics').catch(() => null),
      ]);
      if (netEl && netInfo) {
        netEl.innerHTML = `
          <ul class="stat-list">
            <li><span>Service</span><strong>${escapeHtml(netInfo.service || 'CryptoVeilAgent')}</strong></li>
            <li><span>Transport</span><code>Named Pipe (\\\\.\\pipe\\CryptoVeilAgentV2)</code></li>
            <li><span>Uptime</span><strong>${Math.round(netInfo.uptime_seconds || 0)} s</strong></li>
          </ul>
        `;
      }
      if (senEl) {
        const netObj = sensors?.network_sensor;
        const netLastScan = netObj?.last_successful_scan ? `Last scan ${formatTime(netObj.last_successful_scan)}` : 'No successful scan yet';
        const netErrNote = netObj?.recovery_guidance ? `<li style="flex-direction:column;align-items:flex-start;gap:4px;"><span style="color:var(--warning);font-weight:600;">Network Recovery Guidance</span><small class="muted-sm">${escapeHtml(netObj.last_error || '')} — ${escapeHtml(netObj.recovery_guidance)}</small></li>` : '';
        senEl.innerHTML = !sensors
          ? '<div class="empty-msg">Monitoring status unavailable.</div>'
          : `<ul class="stat-list">
              <li><span>Process Watcher</span><strong>${escapeHtml(sensors.process_sensor?.status || 'Unavailable')} (${sensors.process_sensor?.active_processes_tracked ?? 0} tracked)</strong></li>
              <li><span>Filesystem Entropy</span><strong>${escapeHtml(sensors.filesystem_sensor?.status || 'Unavailable')} (${sensors.filesystem_sensor?.files_scanned ?? 0} scanned)</strong></li>
              <li><span>Clipboard Sensor</span><strong>${escapeHtml(sensors.clipboard_sensor?.status || 'Unavailable')}</strong></li>
              <li><span>Network Engine</span><strong>${escapeHtml(netObj?.status || 'Unavailable')} · ${escapeHtml(netLastScan)}</strong></li>
              ${netErrNote}
            </ul>`;
      }
      if (repEl) {
        if (diagSnap && diagSnap.authenticated === false) {
          repEl.textContent = `AUTHENTICATION REQUIRED\n${diagSnap.sign_in_guidance || 'Sign in normally from the header, then click Refresh System Diagnostics.'}`;
        } else if (diagSnap && diagSnap.authenticated) {
          const bf = diagSnap.build_fingerprint || {};
          const sv = diagSnap.service_state || {};
          const ds = diagSnap.disconnections || {};
          const pw = diagSnap.pending_work || {};
          const cu = diagSnap.cursors || {};
          const br = diagSnap.bridge || {};
          const sn = diagSnap.sensors || {};
          const fmtSen = (k, obj) => obj
            ? `  - ${k}: ${obj.status} | last_ok=${obj.last_success ? formatTime(obj.last_success) : 'none'} | errors=${obj.error_count ?? 0}${obj.last_error ? ` (${obj.last_error})` : ''}`
            : `  - ${k}: unavailable`;
          repEl.textContent = [
            `CV-Diag (Redacted, Read-Only) @ ${formatDateTime(diagSnap.collected_at)}`,
            `Build: v${bf.version || state.appVersion} | UI=${bf.ui_bundle || state.uiBundleId} | Exe=${bf.exe_name || 'agent'} (${bf.exe_sha256_prefix || '—'}) | ${bf.arch || ''}`,
            `Service: ${sv.service || 'CryptoVeilAgent'} PID=${sv.pid ?? '—'} | Uptime=${sv.uptime_seconds ?? 0}s | Transport=${sv.transport || 'Named Pipe'}`,
            `Bridge: ${br.state || 'unpaired'} | Browser=${br.browser_name || '—'} | PairRef=${br.pair_ref || '—'} | LastHB=${br.last_heartbeat ? formatTime(br.last_heartbeat) : 'none'}`,
            `Disconnections: pipe=${ds.pipe_disconnects ?? 0}, companion=${ds.companion_disconnects ?? 0}, browser=${ds.browser_disconnects ?? 0}${ds.last_disconnect_reason ? ` | last=${ds.last_disconnect_reason}` : ''}`,
            `Pending Work: batch=${pw.pending_in_batch ?? 0}, checkpoints=${pw.checkpoints ?? 0}, offhost_queue=${pw.offhost_pending_queue ?? 0} (transferred=${pw.offhost_transferred ?? 0}, failed=${pw.offhost_failed ?? 0}), dead_letters=${pw.dead_letters ?? 0}`,
            `Cursors & Replay: db_min=${cu.min_cursor ?? 0}, db_max=${cu.max_cursor ?? 0}, scoped_count=${cu.scoped_count ?? 0}, ui_cursor=${latestStreamCursor}, replay_gaps=${cu.replay_gaps ?? 0}`,
            `Sensors:`,
            fmtSen('process', sn.process),
            fmtSen('filesystem', sn.filesystem),
            fmtSen('clipboard', sn.clipboard),
            fmtSen('network', sn.network),
          ].join('\n');
        } else {
          repEl.textContent = 'Sign in normally (top-right Sign In / Enroll Admin) to collect the authenticated read-only diagnostic snapshot.';
        }
      }
    } catch (_) {
      if (netEl) netEl.innerHTML = '<div class="empty-msg">Monitoring status unavailable.</div>';
      if (senEl) senEl.innerHTML = '<div class="empty-msg">Monitoring status unavailable.</div>';
      if (repEl) repEl.textContent = 'Diagnostic snapshot unavailable while service pipe is disconnected.';
    }
  }

  function setupSettingsAndModals() {
    ['set-entropy-thresh', 'set-burst-thresh', 'set-watch-paths', 'set-exclusions'].forEach(id => {
      $(id)?.addEventListener('input', () => { state.dirtySensors = true; updateDirtyBanner(); });
    });
    ['set-dest-mode', 'set-remote-url', 'set-unc-path'].forEach(id => {
      $(id)?.addEventListener('input', () => { state.dirtyStorage = true; updateDirtyBanner(); });
      $(id)?.addEventListener('change', (e) => {
        if (id === 'set-dest-mode') toggleStorageInputs(e.target.value);
        state.dirtyStorage = true;
        updateDirtyBanner();
      });
    });

    $('btn-save-sensors')?.addEventListener('click', async () => {
      const fb = $('sensor-save-feedback');
      const rb = $('sensor-effective-readback');
      const ent = parseFloat($('set-entropy-thresh')?.value || '');
      const burst = parseInt($('set-burst-thresh')?.value || '', 10);
      if (Number.isNaN(ent) || ent < 5.0 || ent > 8.0) { if (fb) fb.textContent = 'Entropy threshold must be 5.0–8.0.'; return; }
      if (Number.isNaN(burst) || burst < 2 || burst > 50) { if (fb) fb.textContent = 'Burst threshold must be 2–50.'; return; }
      const watchPaths = ($('set-watch-paths')?.value || '').split(/[;\n]+/).map(s => s.trim()).filter(Boolean);
      const exclusions = ($('set-exclusions')?.value || '').split(/[;,\n]+/).map(s => s.trim()).filter(Boolean);
      const payload = { entropy_threshold: ent, burst_count_threshold: burst, watch_exclusions: exclusions };
      if (watchPaths.length > 0) payload.watch_paths = watchPaths;
      try {
        const res = await apiFetchJson(null, '/settings', { method: 'POST', headers: getAuthHeaders(), body: JSON.stringify(payload) });
        const eff = res.effective || {};
        state.settingsOriginal.entropy_threshold = String(eff.entropy_threshold ?? ent);
        state.settingsOriginal.burst_count_threshold = String(eff.burst_count_threshold ?? burst);
        state.settingsOriginal.watch_paths = Array.isArray(eff.watch_paths) ? eff.watch_paths.join('; ') : '';
        state.settingsOriginal.watch_exclusions = Array.isArray(eff.watch_exclusions) ? eff.watch_exclusions.join('; ') : '';
        if ($('set-watch-paths') && Array.isArray(eff.watch_paths)) $('set-watch-paths').value = state.settingsOriginal.watch_paths;
        if ($('set-exclusions') && Array.isArray(eff.watch_exclusions)) $('set-exclusions').value = state.settingsOriginal.watch_exclusions;
        state.dirtySensors = false;
        updateDirtyBanner();
        const warns = Array.isArray(res.partial_errors) && res.partial_errors.length ? ` (${res.partial_errors.join('; ')})` : '';
        if (fb) fb.textContent = `Saved and applied live.${warns}`;
        if (rb) rb.textContent = `Effective: entropy >= ${eff.entropy_threshold ?? ent}, burst >= ${eff.burst_count_threshold ?? burst}, ${(eff.watch_paths || []).length} watch paths, ${(eff.watch_exclusions || []).length} exclusions.`;
      } catch (err) {
        if (fb) fb.textContent = `Save failed: ${err.message}`;
      }
    });

    $('btn-cancel-sensors')?.addEventListener('click', () => {
      if ($('set-entropy-thresh')) $('set-entropy-thresh').value = state.settingsOriginal.entropy_threshold;
      if ($('set-burst-thresh')) $('set-burst-thresh').value = state.settingsOriginal.burst_count_threshold;
      if ($('set-watch-paths')) $('set-watch-paths').value = state.settingsOriginal.watch_paths || '';
      if ($('set-exclusions')) $('set-exclusions').value = state.settingsOriginal.watch_exclusions || '';
      state.dirtySensors = false;
      updateDirtyBanner();
    });

    $('btn-save-storage')?.addEventListener('click', async () => {
      const fb = $('storage-test-feedback');
      const mode = $('set-dest-mode')?.value || 'LOCAL_BACKUP';
      const url = ($('set-remote-url')?.value || '').trim();
      const unc = ($('set-unc-path')?.value || '').trim();
      if (mode === 'REMOTE_WEBHOOK' && !/^https:\/\//i.test(url)) { if (fb) fb.textContent = 'Remote endpoint must use https://'; return; }
      if (mode === 'NETWORK_SHARE' && !unc.startsWith('\\\\')) { if (fb) fb.textContent = 'UNC path must start with \\\\server\\share'; return; }
      try {
        await apiFetchJson(null, '/settings/offhost', { method: 'POST', headers: getAuthHeaders(), body: JSON.stringify({ destination_type: mode, remote_url: url, network_share_path: unc }) });
        state.settingsOriginal = { ...state.settingsOriginal, destination_type: mode, remote_url: url, network_share_path: unc };
        state.dirtyStorage = false;
        updateDirtyBanner();
        if (fb) fb.textContent = 'Destination saved.';
        loadDestinationStatus();
      } catch (err) {
        if (fb) fb.textContent = `Save failed: ${err.message}`;
      }
    });

    $('btn-cancel-storage')?.addEventListener('click', () => {
      if ($('set-dest-mode')) { $('set-dest-mode').value = state.settingsOriginal.destination_type; toggleStorageInputs(state.settingsOriginal.destination_type); }
      if ($('set-remote-url')) $('set-remote-url').value = state.settingsOriginal.remote_url;
      if ($('set-unc-path')) $('set-unc-path').value = state.settingsOriginal.network_share_path;
      state.dirtyStorage = false;
      updateDirtyBanner();
    });

    $('btn-test-storage')?.addEventListener('click', async () => {
      const fb = $('storage-test-feedback');
      if (fb) fb.textContent = 'Testing connection…';
      try {
        const res = await apiFetchJson(null, '/settings/offhost/test', { method: 'POST', headers: getAuthHeaders() });
        if (fb) fb.textContent = res.success ? `Connected: ${res.message || 'OK'}` : `Test failed: ${res.error || 'Unreachable'}`;
      } catch (err) {
        if (fb) fb.textContent = `Test failed: ${err.message}`;
      }
    });

    $('btn-export-telemetry')?.addEventListener('click', async () => {
      if (!isBrowserScopeReady() && !isDeviceScopeAllowed()) {
        toast('Export unavailable without verified single-binding authorization.');
        return;
      }
      const fmt = $('set-export-format')?.value || 'json';
      if (!['pdf', 'csv', 'json'].includes(fmt)) {
        toast('Native export supports JSON, CSV, and PDF report formats.');
        return;
      }
      const dateStr = state.selectedReportDate || new Date().toISOString().slice(0, 10);
      try {
        const res = await window.CryptoVeilNative.saveReportWithNativeDialog(dateStr, fmt);
        if (res?.saved) toast(`Saved telemetry export (${res.bytes_written || 0} bytes).`);
      } catch (err) {
        toast(`Export failed: ${err.message}`);
      }
    });

    $('btn-refresh-bridge')?.addEventListener('click', loadBridgeAndBrokerDiagnostics);
    $('btn-refresh-diag')?.addEventListener('click', loadSystemDiagnostics);
    $('btn-copy-diag')?.addEventListener('click', async () => {
      const txt = $('diag-redacted-report')?.textContent || '';
      if (!txt.trim()) return;
      try {
        await navigator.clipboard.writeText(txt);
        toast('Copied redacted diagnostic report.');
      } catch (_) {
        toast('Select and copy the text block directly if clipboard access is restricted.');
      }
    });

    document.querySelectorAll('#rules-category-pills .subtab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        state.selectedRuleCategory = btn.dataset.cat;
        document.querySelectorAll('#rules-category-pills .subtab-btn').forEach(b => b.classList.toggle('active', b === btn));
        loadDetectionRules();
      });
    });

    $('rules-container')?.addEventListener('click', async (e) => {
      const togBtn = e.target.closest('[data-toggle-rule]');
      if (togBtn) {
        try {
          await apiFetchJson(null, `/rules/${encodeURIComponent(togBtn.dataset.toggleRule)}`, {
            method: 'PUT', headers: getAuthHeaders(), body: JSON.stringify({ enabled: !(togBtn.dataset.ruleEnabled === 'true') }),
          });
          loadDetectionRules();
        } catch (err) { toast(`Rule update failed: ${err.message}`); }
        return;
      }
      const delBtn = e.target.closest('[data-del-rule]');
      if (delBtn) {
        try {
          await apiFetchJson(null, `/rules/${encodeURIComponent(delBtn.dataset.delRule)}`, { method: 'DELETE', headers: getAuthHeaders() });
          loadDetectionRules();
        } catch (err) { toast(`Rule delete failed: ${err.message}`); }
      }
    });

    const closeRuleModal = () => { if ($('add-rule-modal')) $('add-rule-modal').style.display = 'none'; };
    $('btn-open-add-rule')?.addEventListener('click', () => {
      if (!isAdminUser()) return toast('Administrator role required.');
      if ($('add-rule-modal')) $('add-rule-modal').style.display = 'flex';
    });
    $('btn-close-add-rule')?.addEventListener('click', closeRuleModal);
    $('btn-cancel-add-rule')?.addEventListener('click', closeRuleModal);
    $('add-rule-modal')?.addEventListener('click', (e) => { if (e.target === $('add-rule-modal')) closeRuleModal(); });

    $('add-rule-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = ($('rule-name-input')?.value || '').trim();
      const cat  = $('rule-category-select')?.value || 'process';
      const sev  = $('rule-severity-select')?.value || 'high';
      const targetRaw = ($('rule-target-input')?.value || '').trim();
      const mitre = ($('rule-mitre-input')?.value || 'T1059.001').trim();
      const cmdRegex = ($('rule-cmdline-input')?.value || '').trim();
      const desc = ($('rule-desc-input')?.value || 'Custom detection policy').trim();
      const limits = ($('rule-limits-input')?.value || '').trim();
      const isValidation = Boolean($('rule-validation-input')?.checked);

      const conditions = {};
      if (targetRaw) {
        const items = targetRaw.split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
        if (cat === 'browser' || cat === 'network') conditions.domain_in = items;
        else if (cat === 'entropy') conditions.path_pattern = targetRaw;
        else conditions.process_name_in = items;
      }
      if (cmdRegex) conditions.cmdline_regex = cmdRegex;

      try {
        await apiFetchJson(null, '/rules', {
          method: 'POST',
          headers: getAuthHeaders(),
          body: JSON.stringify({
            name, category: cat, severity: sev, action: 'alert', mitre_id: mitre,
            is_validation: isValidation,
            description: limits ? `${desc} [Limits: ${limits}]` : desc, enabled: true, conditions,
          }),
        });
        closeRuleModal();
        $('add-rule-form')?.reset();
        loadDetectionRules();
      } catch (err) {
        toast(`Could not create rule: ${err.message}`);
      }
    });
  }

  // ── Global Interactions ─────────────────────────────────────────────────
  function setupGlobalInteractions() {
    document.addEventListener('click', (e) => {
      const trigger = e.target.closest('[data-event-id]');
      if (trigger) return openDrawerByEventId(trigger.dataset.eventId);

      const gapTrigger = e.target.closest('[data-gap-action]');
      if (gapTrigger) {
        const act = gapTrigger.dataset.gapAction;
        if (act === 'pair') {
          switchSection('browser');
          document.querySelector('#browser-subtabs .subtab-btn[data-subtab="b-setup"]')?.click();
        } else if (act === 'diag') {
          switchSection('settings');
          const det = $('settings-diag-accordion');
          if (det) det.open = true;
          det?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        } else if (act === 'auth') {
          $('btn-auth-action')?.click();
        }
        return;
      }

      const procTrigger = e.target.closest('[data-proc-pid]');
      if (procTrigger) {
        const pid = Number(procTrigger.dataset.procPid);
        const proc = state.activeProcesses.find(p => Number(p.pid) === pid)
          || (state.processGraph.nodes || []).find(n => Number(n.pid) === pid);
        if (proc) inspectProcessRecord(proc);
      }
    });

    $('btn-drw-evidence-path')?.addEventListener('click', () => {
      const ev = state.activeDrawerEvent;
      if (!ev) return;
      state.forensicsReturnContext = {
        section: state.activeSection,
        alertsSubtab: state.alertsSubtab,
        scrollY: window.scrollY,
        eventId: ev.event_id,
      };
      const incId = ev.incident_id || ev.evidence?.incident_id;
      const inc = incId ? state.incidentsById.get(incId) : null;
      const leafBar = $('for-incident-leaf-bar');
      if (leafBar) {
        const linkedIds = inc?.event_ids || inc?.linked_event_ids || [];
        if (linkedIds.length > 1) {
          leafBar.style.display = 'flex';
          leafBar.innerHTML = `<span class="muted-sm" style="font-weight:600;">Incident records (${linkedIds.length}):</span>` +
            linkedIds.map(eid => {
              const rec = state.eventById.get(eid);
              const lbl = rec ? getEventTitle(rec) : eid;
              return `<button type="button" class="btn btn-secondary btn-xs ${eid === ev.event_id ? 'btn-primary' : ''}" data-inc-leaf-eid="${escapeHtml(eid)}">${escapeHtml(lbl)}</button>`;
            }).join('');
          leafBar.querySelectorAll('[data-inc-leaf-eid]').forEach(b => {
            b.addEventListener('click', () => {
              const targetEv = state.eventById.get(b.dataset.incLeafEid) || { event_id: b.dataset.incLeafEid };
              merklePath.selectEvent(targetEv);
              leafBar.querySelectorAll('[data-inc-leaf-eid]').forEach(x => x.classList.toggle('btn-primary', x === b));
            });
          });
        } else {
          leafBar.style.display = 'none';
          leafBar.innerHTML = '';
        }
      }
      if ($('btn-forensics-back')) $('btn-forensics-back').style.display = 'inline-flex';
      closeDrawer();
      switchSection('forensics');
      merklePath.selectEvent(ev);
      setTimeout(() => {
        $('evidence-path-panel')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }, 60);
    });

    $('btn-close-drawer')?.addEventListener('click', closeDrawer);
    $('drawer-backdrop')?.addEventListener('click', closeDrawer);

    const saveDraftToSession = () => {
      const wrap = $('drw-analyst-wrap');
      const cid = wrap?.dataset?.incidentId;
      if (!cid) return;
      state.unsavedNoteDrafts.set(cid, {
        status: $('drw-inc-status')?.value || 'New',
        text: $('drw-note-input')?.value || '',
      });
    };
    $('drw-note-input')?.addEventListener('input', saveDraftToSession);
    $('drw-inc-status')?.addEventListener('change', saveDraftToSession);

    $('btn-save-incident-note')?.addEventListener('click', async () => {
      const wrap = $('drw-analyst-wrap');
      const incId = wrap?.dataset?.incidentId;
      const fb = $('drw-note-feedback');
      if (!incId) return;
      const status = $('drw-inc-status')?.value || 'Investigating';
      const noteText = ($('drw-note-input')?.value || '').trim();
      try {
        const res = await apiFetchJson(null, `/incidents/${encodeURIComponent(incId)}`, {
          method: 'PATCH',
          headers: getAuthHeaders(),
          body: JSON.stringify({ status, note_text: noteText || undefined }),
        });
        state.unsavedNoteDrafts.delete(incId);
        if (res?.incident) state.incidentsById.set(incId, res.incident);
        const notes = res?.incident?.notes || [];
        if ($('drw-note-history')) {
          $('drw-note-history').innerHTML = notes.length === 0
            ? 'No investigation notes recorded yet.'
            : notes.slice(-5).map(n => `<div>• <strong>${escapeHtml(n.author || 'Analyst')}</strong>: ${escapeHtml(n.text)}</div>`).join('');
        }
        if ($('drw-note-input')) $('drw-note-input').value = '';
        if (fb) fb.textContent = `Saved (${res?.incident?.status || status}).`;
        renderOverview();
        renderAlertsTable();
      } catch (err) {
        if (fb) fb.textContent = `Failed: ${err.message}`;
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeDrawer();
        if ($('add-rule-modal')) $('add-rule-modal').style.display = 'none';
        if ($('notifications-popover')) $('notifications-popover').style.display = 'none';
      }
    });

    $('btn-notifications')?.addEventListener('click', (e) => {
      e.stopPropagation();
      const pop = $('notifications-popover');
      if (!pop) return;
      const open = pop.style.display === 'none';
      pop.style.display = open ? 'flex' : 'none';
      if (open) { state.unreadCount = 0; renderNotifications(); }
    });
    $('btn-close-notifs')?.addEventListener('click', () => {
      if ($('notifications-popover')) $('notifications-popover').style.display = 'none';
    });

    $('flt-keyword')?.addEventListener('input', renderAlertsTable);
    ['flt-severity', 'flt-source', 'flt-type', 'flt-status', 'flt-class', 'flt-from', 'flt-to'].forEach(id => {
      $(id)?.addEventListener('input', renderAlertsTable);
      $(id)?.addEventListener('change', renderAlertsTable);
    });
    $('btn-reset-filters')?.addEventListener('click', () => {
      if ($('flt-keyword')) $('flt-keyword').value = '';
      if ($('flt-severity')) $('flt-severity').value = 'all';
      if ($('flt-source')) $('flt-source').value = 'all';
      if ($('flt-type')) $('flt-type').value = 'all';
      if ($('flt-status')) $('flt-status').value = 'all';
      if ($('flt-class')) $('flt-class').value = 'all';
      if ($('flt-from')) $('flt-from').value = '';
      if ($('flt-to')) $('flt-to').value = '';
      renderAlertsTable();
    });

    $('proc-search')?.addEventListener('input', renderProcessTable);
    $('btn-refresh-procs')?.addEventListener('click', () => { loadActiveProcesses(); loadProcessGraph(); });
    $('btn-toggle-proc-graph')?.addEventListener('click', () => {
      const wrap = $('proc-graph-wrapper');
      const btn = $('btn-toggle-proc-graph');
      if (!wrap || !btn) return;
      const hidden = wrap.style.display === 'none';
      wrap.style.display = hidden ? 'block' : 'none';
      btn.textContent = hidden ? 'Hide Hierarchy Graph' : 'Show Hierarchy Graph';
      if (hidden) loadProcessGraph();
    });
    $('btn-graph-zoom-in')?.addEventListener('click', () => state.graphSvg?.transition().call(state.graphZoom.scaleBy, 1.3));
    $('btn-graph-zoom-out')?.addEventListener('click', () => state.graphSvg?.transition().call(state.graphZoom.scaleBy, 0.77));
    $('btn-graph-reset')?.addEventListener('click', () => state.graphSvg?.transition().call(state.graphZoom.transform, d3.zoomIdentity));
  }

  function setupNativeSessionAndAuthModal() {
    const authModal = $('auth-modal');
    const authBtn = $('btn-auth-action');
    let setupRequired = false;

    const refreshAuthHeader = async () => {
      try {
        const st = await window.CryptoVeilNative.callRpc('auth.status', {});
        setupRequired = Boolean(st?.setup_required);
        if (authBtn) authBtn.textContent = st?.authenticated ? 'Sign Out' : (setupRequired ? 'Enroll Admin' : 'Sign In');
        if ($('auth-modal-title')) $('auth-modal-title').textContent = setupRequired ? 'Initial Administrator Setup' : 'Sign In to CryptoVeil';
        if ($('auth-modal-desc')) {
          $('auth-modal-desc').textContent = setupRequired
            ? 'No local accounts enrolled yet. Create the installation administrator passphrase (min 10 characters).'
            : `Signed-in Windows identity: ${st?.windows_account || 'Local User'}. Enter CryptoVeil credentials or use an enrolled Windows SID.`;
        }
        if ($('btn-auth-windows')) $('btn-auth-windows').style.display = setupRequired ? 'none' : 'inline-flex';
      } catch (_) {}
    };

    authBtn?.addEventListener('click', async () => {
      if (window.CryptoVeilNative?.getSessionToken()) {
        await window.CryptoVeilNative.callRpc('auth.logout', {}).catch(() => {});
        window.CryptoVeilNative.setSessionToken('');
        clearAllSensitiveUiState();
        await bridgeScope.refreshBinding();
        await refreshAuthHeader();
        renderAllViews();
        toast('Signed out. Private scope cleared.');
        return;
      }
      await refreshAuthHeader();
      if (authModal) authModal.style.display = 'flex';
    });

    const closeAuth = () => { if (authModal) authModal.style.display = 'none'; };
    $('btn-close-auth-modal')?.addEventListener('click', closeAuth);
    $('btn-cancel-auth')?.addEventListener('click', closeAuth);

    $('btn-auth-windows')?.addEventListener('click', async () => {
      const errEl = $('auth-modal-error');
      try {
        const sess = await window.CryptoVeilNative.callRpc('auth.login_windows', {});
        window.CryptoVeilNative.setSessionToken(sess.session_token);
        closeAuth();
        await bridgeScope.refreshBinding();
        await subscribeAndSyncPipe();
        await refreshAuthHeader();
        renderAllViews();
      } catch (err) {
        if (errEl) errEl.textContent = err.message;
      }
    });

    $('auth-modal-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('auth-modal-error');
      if (errEl) errEl.textContent = '';
      const username = ($('auth-username')?.value || '').trim();
      const password = $('auth-password')?.value || '';
      try {
        const res = setupRequired
          ? await window.CryptoVeilNative.callRpc('auth.setup_initial_admin', { username, password })
          : await window.CryptoVeilNative.callRpc('auth.login', { username, password });
        const tok = res?.session?.session_token || res?.session_token || '';
        window.CryptoVeilNative.setSessionToken(tok);
        closeAuth();
        await bridgeScope.refreshBinding();
        await subscribeAndSyncPipe();
        await refreshAuthHeader();
        renderAllViews();
      } catch (err) {
        if (errEl) errEl.textContent = err.message;
      }
    });

    refreshAuthHeader();
  }

  let latestStreamCursor = 0;
  let subscribeInFlight = null;
  let subscribeQueued = false;
  let liveRenderTimer = null;

  function scheduleLiveRender() {
    if (liveRenderTimer) return;
    liveRenderTimer = setTimeout(() => {
      liveRenderTimer = null;
      if (state.activeSection === 'alerts' && window.scrollY > 180) {
        const nb = $('btn-alerts-new-items');
        if (nb && state.newAlertsPendingCount > 0) {
          nb.style.display = 'inline-flex';
          nb.textContent = `${state.newAlertsPendingCount} new event${state.newAlertsPendingCount === 1 ? '' : 's'} — Show latest`;
        }
        renderOverview();
        renderBrowserSection();
      } else {
        renderAllViews();
      }
      if (isDeviceScopeAllowed() && state.activeSection === 'forensics') {
        merklePath.setItems(getEligibleMerkleEvents());
      }
    }, 35);
  }

  async function subscribeAndSyncPipe() {
    if (!window.CryptoVeilNative?.isAvailable?.()) return;
    if (subscribeInFlight) {
      subscribeQueued = true;
      return subscribeInFlight;
    }
    subscribeInFlight = (async () => {
      try {
        do {
          subscribeQueued = false;
          let page = await window.CryptoVeilNative.callRpc('events.subscribe', { after_cursor: latestStreamCursor, limit: 200, include_simulated: true });
          if (page?.gap_detected) {
            state.scopedEvents = [];
            state.deviceEvents = [];
            state.seenEventIds.clear();
            state.eventById.clear();
            latestStreamCursor = 0;
            toast(`History retention gap detected (earliest cursor #${page.min_cursor || 1}); refreshed scoped snapshot.`);
          }
          while (page) {
            if (Array.isArray(page.events)) {
              page.events.forEach(ev => ingestScopedOrDeviceEvent(stripCrossAccountFields(ev), false));
            }
            if (typeof page.max_cursor === 'number') {
              latestStreamCursor = Math.max(latestStreamCursor, page.max_cursor);
            }
            if (!page.has_more) break;
            page = await window.CryptoVeilNative.callRpc('events.query', { after_cursor: latestStreamCursor, limit: 200, include_simulated: true });
          }
          renderAllViews();
        } while (subscribeQueued);
      } catch (_) {}
      finally {
        subscribeInFlight = null;
      }
    })();
    return subscribeInFlight;
  }

  // ── Startup ─────────────────────────────────────────────────────────────
  async function init() {
    // Purge legacy private history keys from localStorage if present
    try {
      localStorage.removeItem('cv_active_user_email');
      localStorage.removeItem('cv_session_token');
    } catch (_) {}

    if ($('merkle-path-root')) {
      merklePath.mount($('merkle-path-root'));
    }

    setupNavigation();
    setupExtensionControls();
    setupForensicActions();
    setupReportControls();
    setupSettingsAndModals();
    setupGlobalInteractions();
    setupNativeSessionAndAuthModal();

    if (window.CryptoVeilNative) {
      window.CryptoVeilNative.onEventPush((ev) => {
        if (typeof ev?.stream_cursor === 'number') {
          latestStreamCursor = Math.max(latestStreamCursor, ev.stream_cursor);
        }
        const clean = stripCrossAccountFields(ev);
        if (ingestScopedOrDeviceEvent(clean, true)) {
          if (state.activeSection === 'alerts' && window.scrollY > 180) {
            state.newAlertsPendingCount += 1;
          }
          scheduleLiveRender();
        }
      });
      window.CryptoVeilNative.onCheckpointCommitted(() => {
        merklePath.onCheckpointNotification();
        if (state.activeSection === 'forensics') refreshForensicsSection();
      });
      window.CryptoVeilNative.onPipeStatus(async (st) => {
        if (st?.app_version) state.appVersion = st.app_version;
        if (st?.ui_bundle) state.uiBundleId = st.ui_bundle;
        if (st?.connected) {
          state.pipeConnected = true;
          state.pipeError = '';
          updateBridgeAndHeaderUi(bridgeScope.getSnapshot());
          await bridgeScope.refreshBinding();
          await subscribeAndSyncPipe();
        } else if (st && st.connected === false) {
          state.pipeConnected = false;
          state.pipeError = st.error || '';
          updateBridgeAndHeaderUi(bridgeScope.getSnapshot());
          renderOverview();
        }
        if ($('diag-app-version')) $('diag-app-version').textContent = `CryptoVeil v${state.appVersion}`;
        if ($('diag-ui-bundle')) $('diag-ui-bundle').textContent = state.uiBundleId;
      });
      window.CryptoVeilNative.onNavigate((nav) => {
        if (nav?.section) switchSection(nav.section);
      });
      window.CryptoVeilNative.onBridgeStateChanged?.(async () => {
        await bridgeScope.refreshBinding();
        await subscribeAndSyncPipe();
        if (isBrowserScopeReady()) await loadScopedBrowserActivity();
        renderAllViews();
      });
    }

    if (window.CryptoVeilNative?.isWebViewHost?.()) {
      try {
        const pst = await window.CryptoVeilNative.callRpc('desktop.get_pipe_status', {});
        if (pst && typeof pst.connected === 'boolean') {
          state.pipeConnected = pst.connected;
          state.pipeError = pst.error || '';
          if (pst.app_version) state.appVersion = pst.app_version;
          if (pst.ui_bundle) state.uiBundleId = pst.ui_bundle;
          if ($('diag-app-version')) $('diag-app-version').textContent = `CryptoVeil v${state.appVersion}`;
          if ($('diag-ui-bundle')) $('diag-ui-bundle').textContent = state.uiBundleId;
        }
      } catch (_) {}
    }

    await bridgeScope.refreshBinding();
    await subscribeAndSyncPipe();
    await Promise.allSettled([
      refreshNonAccountHealth(),
      fetchCurrentSessionRole(),
    ]);
    renderAllViews();

    setInterval(async () => {
      await bridgeScope.refreshBinding();
      await refreshNonAccountHealth();
      if (isBrowserScopeReady()) {
        await loadScopedBrowserActivity();
      }
      if (isDeviceScopeAllowed() && state.activeSection === 'forensics') {
        merklePath.refreshCurrent();
      }
    }, 6000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
