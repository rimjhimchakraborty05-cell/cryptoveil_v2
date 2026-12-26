/**
 * popup.js — CryptoVeil Browser Extension Popup Controller (Native Messaging Only)
 *
 * Uses chrome.runtime.sendMessage to communicate strictly with background.js
 * (which relays only permitted operations over Chrome/Edge Native Messaging).
 * Zero HTTP / loopback / WS URLs or fetches.
 */
'use strict';

const RING_CIRCUMFERENCE = 2 * Math.PI * 42;

const $connStatus   = document.getElementById('conn-status');
const $connText     = document.getElementById('conn-text');
const $pairRef      = document.getElementById('popup-pair-ref');
const $bridgeAcct   = document.getElementById('popup-bridge-account');
const $bridgeMeta   = document.getElementById('popup-bridge-meta');
const $btnPopupAct  = document.getElementById('btn-popup-action');
const $pairDrawer   = document.getElementById('popup-pair-drawer');
const $pairStatus   = document.getElementById('popup-pair-status');
const $challengeIn  = document.getElementById('popup-challenge-id');
const $codeIn       = document.getElementById('popup-pair-code');
const $btnConfirmP  = document.getElementById('btn-confirm-pair');

const $scoreRing    = document.getElementById('score-ring-fg');
const $scoreValue   = document.getElementById('score-value');
const $scoreHost    = document.getElementById('score-hostname');
const $scoreVerdict = document.getElementById('score-verdict');
const $httpsBadge   = document.getElementById('site-https-badge');
const $assessTime   = document.getElementById('assessment-time');
const $reasonsSec   = document.getElementById('reasons-section');
const $reasonsList  = document.getElementById('reasons-list');

const $ckContext    = document.getElementById('ck-p-context');
const $ckLocalStat  = document.getElementById('ck-p-local-status');
const $ckAgentSync  = document.getElementById('ck-p-agent-sync');
const $ckAssessedAt = document.getElementById('ck-p-assessed-at');
const $ckTotal      = document.getElementById('cookie-total');
const $ckReview     = document.getElementById('cookie-review');
const $ckReason     = document.getElementById('ck-p-reason');
const $ckMissSec    = document.getElementById('ck-p-miss-sec');
const $ckMissHttp   = document.getElementById('ck-p-miss-http');
const $ckSameSite   = document.getElementById('ck-p-samesite');
const $ckList       = document.getElementById('ck-p-list');

const $alertsList   = document.getElementById('alerts-list');
const $notifSelect  = document.getElementById('select-notification-mode');
const $btnDash      = document.getElementById('btn-dashboard');

let activeTabId   = null;
let activeTabUrl  = '';
let activeTabHost = '';
let scopeEpoch    = 0;
let tabLoadEpoch  = 0;
let latestAgentSyncLabel = 'Checking';
let scopeAuthorized = false;

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

function detectCurrentBrowser() {
  try {
    const ua = navigator.userAgent || '';
    if (/Edg\//i.test(ua)) return 'Microsoft Edge';
    if (navigator.brave || /Brave/i.test(ua)) return 'Brave';
  } catch (_) {}
  return 'Chrome';
}

function sanitizePairRef(raw) {
  const clean = String(raw || '').replace(/[^a-zA-Z0-9-]/g, '').toUpperCase().slice(0, 6);
  return clean ? `Pair ${clean}` : 'Pair —';
}

function sanitizePathScope(rawPath) {
  if (!rawPath) return 'Not available';
  return String(rawPath).split(/[?#]/)[0] || '/';
}

function normalizeSameSite(raw) {
  if (raw === null || raw === undefined || raw === '') return 'Not available';
  const s = String(raw).toLowerCase().trim();
  if (s === 'strict') return 'Strict';
  if (s === 'lax') return 'Lax';
  if (s === 'no_restriction' || s === 'none') return 'None';
  if (s === 'unspecified') return 'Unspecified';
  return 'Unknown';
}

function checkPrefixRule(rawName, isSecure, hostOnly, path) {
  const n = String(rawName || '');
  if (n.startsWith('__Host-Http-')) {
    return (isSecure && hostOnly && path === '/') ? '__Host-Http- valid' : '__Host-Http- constraint mismatch';
  }
  if (n.startsWith('__Host-')) {
    return (isSecure && hostOnly && path === '/') ? '__Host- valid' : '__Host- constraint mismatch';
  }
  if (n.startsWith('__Http-')) {
    return isSecure ? '__Http- check active' : '__Http- requires Secure';
  }
  if (n.startsWith('__Secure-')) {
    return isSecure ? '__Secure- valid' : '__Secure- missing Secure';
  }
  return 'None';
}

function applyBridgeCardState({ stateLabel, pillClass, maskedAccount, pairRef, metaText, actionSupported, actionMode, agentSyncText }) {
  latestAgentSyncLabel = agentSyncText || stateLabel;
  if ($connStatus && $connText) {
    $connStatus.classList.remove('online', 'unpaired');
    if (pillClass) $connStatus.classList.add(pillClass);
    $connText.textContent = stateLabel;
  }
  if ($pairRef) $pairRef.textContent = sanitizePairRef(pairRef);
  if ($bridgeAcct) $bridgeAcct.textContent = maskedAccount || 'Account scope unavailable';
  if ($bridgeMeta) $bridgeMeta.textContent = metaText || '';
  if ($ckAgentSync) $ckAgentSync.textContent = `Agent sync: ${latestAgentSyncLabel}`;
  if ($btnPopupAct) {
    if (actionSupported) {
      $btnPopupAct.style.display = 'inline-block';
      $btnPopupAct.textContent = actionMode === 'pair' ? 'Pair this browser' : 'Reconnect';
      $btnPopupAct.dataset.mode = actionMode;
    } else {
      $btnPopupAct.style.display = 'none';
    }
  }
}

function clearPrivateScopeDetails() {
  scopeAuthorized = false;
  if ($alertsList) {
    $alertsList.innerHTML = '<div class="empty-alerts">Session scope unavailable — alerts cleared.</div>';
  }
}

function clearSiteAssessmentState() {
  setWebsiteScore(null, 'Checking', [], 'Unknown', null);
  renderCookieModel({
    localStatus: 'Checking',
    context: 'Context: Checking active tab',
    assessedAt: 'Not available',
    total: null,
    needingReview: null,
    reason: 'Checking current site cookie attributes…',
    missingSecure: null,
    missingHttpOnly: null,
    sameSiteText: 'Not available',
    rows: [],
  });
}

function setWebsiteScore(score, hostname, reasons, riskLevel, isHttps) {
  if (!$scoreHost || !$scoreValue || !$scoreRing || !$scoreVerdict) return;
  $scoreHost.textContent = hostname || 'Not available';

  if (score === null || score === undefined) {
    $scoreRing.style.strokeDashoffset = RING_CIRCUMFERENCE;
    $scoreRing.style.stroke = '#94A3B8';
    $scoreValue.textContent = '—';
    $scoreVerdict.textContent = riskLevel || 'Unknown';
    $scoreVerdict.className = 'risk-pill neutral';
    if ($httpsBadge) {
      $httpsBadge.textContent = isHttps === true ? 'HTTPS' : isHttps === false ? 'HTTP (unencrypted)' : 'Not available';
      $httpsBadge.style.color = isHttps === true ? '#16A34A' : isHttps === false ? '#D97706' : '#64748B';
    }
    if ($assessTime) $assessTime.textContent = hostname === 'Checking' ? 'Checking' : 'Not assessed on this page';
    if ($reasonsSec) $reasonsSec.style.display = 'none';
    return;
  }

  const numScore = Math.max(0, Math.min(100, Number(score)));
  const level = riskLevel || (numScore >= 80 ? 'Low' : numScore >= 50 ? 'Medium' : 'High');
  const lvlKey = level.toLowerCase();

  let strokeColor = '#16A34A';
  let pillCls = 'low';
  if (lvlKey === 'high' || numScore < 50) { strokeColor = '#DC2626'; pillCls = 'high'; }
  else if (lvlKey === 'medium' || numScore < 80) { strokeColor = '#D97706'; pillCls = 'medium'; }

  $scoreRing.style.stroke = strokeColor;
  $scoreRing.style.strokeDashoffset = RING_CIRCUMFERENCE - (numScore / 100) * RING_CIRCUMFERENCE;
  $scoreValue.textContent = String(numScore);
  $scoreVerdict.textContent = `${level} Risk`;
  $scoreVerdict.className = `risk-pill ${pillCls}`;

  if ($httpsBadge) {
    $httpsBadge.textContent = isHttps === true ? 'HTTPS' : isHttps === false ? 'HTTP (unencrypted)' : 'Not available';
    $httpsBadge.style.color = isHttps === true ? '#16A34A' : isHttps === false ? '#D97706' : '#64748B';
  }
  if ($assessTime) $assessTime.textContent = `Assessed ${new Date().toLocaleTimeString()}`;

  if (Array.isArray(reasons) && reasons.length > 0 && $reasonsSec && $reasonsList) {
    $reasonsSec.style.display = 'block';
    $reasonsList.innerHTML = '';
    reasons.slice(0, 3).forEach(r => {
      const li = document.createElement('li');
      li.textContent = r;
      $reasonsList.appendChild(li);
    });
  } else if ($reasonsSec) {
    $reasonsSec.style.display = 'none';
  }
}

function renderCookieModel(m) {
  if ($ckContext) $ckContext.textContent = m.context || 'Context: Not available';
  if ($ckAgentSync) $ckAgentSync.textContent = `Agent sync: ${latestAgentSyncLabel}`;
  if ($ckAssessedAt) $ckAssessedAt.textContent = m.assessedAt || 'Not available';

  if ($ckLocalStat) {
    $ckLocalStat.textContent = m.localStatus;
    const cls = (m.localStatus === 'No matching cookies' || m.localStatus === 'Verified local coverage') ? 'low'
      : (m.localStatus === 'Permission required' || m.localStatus === 'Disconnected') ? 'high'
      : (m.localStatus === 'Limited coverage' || m.localStatus === 'Checking' || m.localStatus === 'Stale') ? 'medium' : 'neutral';
    $ckLocalStat.className = `risk-pill ${cls}`;
  }

  if ($ckTotal) $ckTotal.textContent = typeof m.total === 'number' ? String(m.total) : 'Not available';
  if ($ckReview) $ckReview.textContent = typeof m.needingReview === 'number' ? String(m.needingReview) : 'Not available';
  if ($ckReason) $ckReason.textContent = m.reason || 'Not available';
  if ($ckMissSec) $ckMissSec.textContent = typeof m.missingSecure === 'number' ? String(m.missingSecure) : 'Not available';
  if ($ckMissHttp) $ckMissHttp.textContent = typeof m.missingHttpOnly === 'number' ? String(m.missingHttpOnly) : 'Not available';
  if ($ckSameSite) $ckSameSite.textContent = m.sameSiteText || 'Not available';

  if ($ckList) {
    if (!Array.isArray(m.rows) || m.rows.length === 0) {
      $ckList.innerHTML = `<div class="empty-alerts">${
        m.localStatus === 'No matching cookies'
          ? 'No matching cookies in scope.'
          : escapeHtml(m.emptyListText || 'Per-cookie inspection list not available.')
      }</div>`;
    } else {
      $ckList.innerHTML = m.rows.map(r => `
        <details class="ck-p-item">
          <summary>
            <span>${escapeHtml(r.opaqueRef)}</span>
            <span>Sec:${escapeHtml(r.secureText)} · Http:${escapeHtml(r.httpOnlyText)} · ${escapeHtml(r.sameSite)}</span>
            <span class="risk-pill ${escapeHtml(r.findingTone)}">${escapeHtml(r.findingLabel)}</span>
          </summary>
          <div class="ck-p-item-meta">
            <div><strong>Scope:</strong> ${escapeHtml(r.hostOnly)} · <strong>Path:</strong> ${escapeHtml(r.pathScope)}</div>
            <div><strong>Lifetime:</strong> ${escapeHtml(r.lifetime)} · <strong>Exp:</strong> ${escapeHtml(r.expiration)}</div>
            <div><strong>Partitioned:</strong> ${escapeHtml(r.partitioned)} · <strong>Prefix:</strong> ${escapeHtml(r.prefixCheck)}</div>
            <div><strong>Reason:</strong> ${escapeHtml(r.reason)}</div>
            <div><strong>Impact:</strong> ${escapeHtml(r.impact)}</div>
            <div><strong>Action:</strong> ${escapeHtml(r.action)}</div>
          </div>
        </details>
      `).join('');
    }
  }
}

function buildRowsFromChromeCookies(rawCookies, pageIsHttps) {
  const rows = [];
  let missingSecure = 0;
  let missingHttpOnly = 0;
  const ss = { Strict: 0, Lax: 0, None: 0, Unspecified: 0, Unknown: 0 };

  for (let i = 0; i < rawCookies.length; i++) {
    const c = rawCookies[i];
    const opaqueRef = `CK-${String(i + 1).padStart(2, '0')}`;
    const secureRaw = Boolean(c.secure);
    const httpOnlyRaw = Boolean(c.httpOnly);
    const sameSite = normalizeSameSite(c.sameSite);
    if (!secureRaw) missingSecure++;
    if (!httpOnlyRaw) missingHttpOnly++;
    if (sameSite in ss) ss[sameSite]++;

    const prefixCheck = checkPrefixRule(c.name, secureRaw, Boolean(c.hostOnly), sanitizePathScope(c.path));
    const hostOnly = c.hostOnly === true ? 'Host-only' : c.hostOnly === false ? 'Domain' : 'Not available';
    const pathScope = sanitizePathScope(c.path);
    const lifetime = c.session ? 'Session (does not prove login)' : 'Persistent';
    const expiration = c.session
      ? 'Session'
      : (c.expirationDate ? new Date(c.expirationDate * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : 'Not available');
    const partitioned = c.partitionKey ? 'Yes' : 'No';

    let needsReview = false;
    let findingLabel = 'No review flags';
    let findingTone = 'neutral';
    let reason = 'Cookie attributes meet baseline Secure/HttpOnly checks for observed flags.';
    let impact = 'Standard browser cookie behavior applies.';
    let action = 'No changes indicated.';

    if (prefixCheck.includes('mismatch') || prefixCheck.includes('missing') || prefixCheck.includes('requires')) {
      needsReview = true;
      findingLabel = prefixCheck;
      findingTone = 'high';
      reason = 'Cookie prefix requirements (__Host-, __Secure-, __Http-, __Host-Http-) are not satisfied.';
      impact = 'Browser may reject the cookie or fail origin-scoping expectations.';
      action = 'Ensure Secure, HttpOnly (for __Http-), Path=/, and host-only scoping per prefix rules.';
    } else if (!secureRaw) {
      needsReview = true;
      findingLabel = 'Missing Secure (HTTPS only)';
      findingTone = 'medium';
      reason = 'Secure (HTTPS only) is disabled; cookie may be sent over unencrypted HTTP (subject to browser exceptions).';
      impact = 'Unencrypted transport paths may expose cookie metadata.';
      action = 'Set Secure if this cookie belongs strictly to HTTPS traffic.';
    } else if (sameSite === 'None') {
      findingLabel = 'SameSite=None';
      findingTone = 'neutral';
      reason = 'SameSite=None permits cross-site use; this does not by itself mean third-party tracking.';
      impact = 'Cookie may be sent with cross-site requests when allowed.';
      action = 'Confirm cross-site transmission is required.';
    } else if (!httpOnlyRaw) {
      findingLabel = 'Script-accessible';
      findingTone = 'neutral';
      reason = 'HttpOnly is not set; page scripts can read this cookie (informational for preference cookies).';
      impact = 'Accessible via document.cookie on this origin.';
      action = 'Enable HttpOnly if page JavaScript does not need this cookie.';
    }

    rows.push({
      opaqueRef,
      secureText: secureRaw ? 'Yes' : 'No',
      httpOnlyText: httpOnlyRaw ? 'Yes' : 'No',
      sameSite,
      findingLabel,
      findingTone,
      needsReview,
      hostOnly,
      pathScope,
      lifetime,
      expiration,
      partitioned,
      prefixCheck,
      reason,
      impact,
      action,
    });
  }

  return {
    rows,
    needingReview: rows.filter(r => r.needsReview).length,
    missingSecure,
    missingHttpOnly,
    sameSiteText: `Strict ${ss.Strict} · Lax ${ss.Lax} · None ${ss.None} · Unspecified ${ss.Unspecified}`,
  };
}

function renderAlerts(alerts) {
  if (!$alertsList) return;
  if (!scopeAuthorized) {
    $alertsList.innerHTML = '<div class="empty-alerts">Alerts available once browser pairing is verified.</div>';
    return;
  }
  if (!Array.isArray(alerts) || alerts.length === 0) {
    $alertsList.innerHTML = '<div class="empty-alerts">No alerts recorded for this browser.</div>';
    return;
  }

  $alertsList.innerHTML = '';
  alerts.slice(-5).reverse().forEach(a => {
    const row = document.createElement('div');
    row.className = 'alert-row';
    const sev = String(a.severity || 'medium').toLowerCase();
    const msg = a.detection_reason
      || (Array.isArray(a.reasons) && a.reasons.length ? a.reasons[0] : `${a.type || 'Alert'} on ${a.hostname || 'site'}`);

    const txt = document.createElement('span');
    txt.className = 'alert-text';
    txt.textContent = msg;

    const pill = document.createElement('span');
    pill.className = `risk-pill ${sev === 'critical' || sev === 'high' ? 'high' : 'medium'}`;
    pill.textContent = sev.toUpperCase();

    row.append(txt, pill);
    $alertsList.appendChild(row);
  });
}

async function resolveCurrentBridge() {
  const myEpoch = ++scopeEpoch;
  const browserName = detectCurrentBrowser();

  const state = await new Promise(resolve => {
    try {
      chrome.runtime.sendMessage({ type: 'cv_get_state' }, (resp) => resolve(resp || {}));
    } catch (_) {
      resolve({});
    }
  });
  if (myEpoch !== scopeEpoch) return;

  if (state.authenticated === true && state.binding_id) {
    scopeAuthorized = true;
    const hb = state.last_sync
      ? new Date(state.last_sync > 1e12 ? state.last_sync : state.last_sync * 1000).toLocaleTimeString()
      : 'Just now';
    applyBridgeCardState({
      stateLabel: 'Connected',
      pillClass: 'online',
      maskedAccount: state.masked_account || 'Verified account',
      pairRef: state.pair_ref,
      metaText: `${state.browser_name || browserName} · Native Messaging · Sync ${hb}`,
      agentSyncText: `Synced (${sanitizePairRef(state.pair_ref)})`,
      actionSupported: false,
      actionMode: 'reconnect',
    });
    if ($pairDrawer) $pairDrawer.style.display = 'none';
    renderAlerts(state.scoped_alerts || []);
    return;
  }

  clearPrivateScopeDetails();
  if (state.bound) {
    applyBridgeCardState({
      stateLabel: 'Disconnected',
      pillClass: '',
      maskedAccount: state.masked_account || 'Paired account (disconnected)',
      pairRef: state.pair_ref,
      metaText: `${state.browser_name || browserName} · Waiting for CryptoVeilAgent service`,
      agentSyncText: 'Disconnected',
      actionSupported: true,
      actionMode: 'reconnect',
    });
  } else {
    applyBridgeCardState({
      stateLabel: 'Pair required',
      pillClass: 'unpaired',
      maskedAccount: 'Account scope unavailable',
      pairRef: '',
      metaText: `${browserName} · Native host ready; confirmation required`,
      agentSyncText: 'Pair required',
      actionSupported: true,
      actionMode: 'pair',
    });
  }
}

async function loadActiveTabInfo() {
  const myTabEpoch = ++tabLoadEpoch;
  clearSiteAssessmentState();

  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (myTabEpoch !== tabLoadEpoch) return;
    const tab = tabs?.[0];
    activeTabId = tab?.id ?? null;

    if (!tab?.url || !/^https?:/i.test(tab.url)) {
      activeTabUrl = '';
      activeTabHost = '';
      setWebsiteScore(null, 'Unsupported page', [], 'Unknown', null);
      renderCookieModel({
        localStatus: 'Unsupported page',
        context: 'Context: Browser internal or non-HTTP page',
        assessedAt: 'Not available',
        total: null,
        needingReview: null,
        reason: 'Cookie inspection applies only to HTTP and HTTPS pages.',
        missingSecure: null,
        missingHttpOnly: null,
        sameSiteText: 'Not available',
        rows: [],
        emptyListText: 'Unsupported page for cookie inspection.',
      });
      return;
    }

    const url = new URL(tab.url);
    activeTabUrl = tab.url;
    activeTabHost = url.hostname;
    const isHttps = tab.url.startsWith('https://');

    chrome.runtime.sendMessage({ type: 'cv_get_score', hostname: activeTabHost, url: activeTabUrl }, (scoreData) => {
      if (myTabEpoch !== tabLoadEpoch) return;
      if (scoreData) {
        setWebsiteScore(scoreData.score, activeTabHost, scoreData.reasons, scoreData.riskLevel, scoreData.isHttps);
      } else {
        setWebsiteScore(null, activeTabHost, [], 'Unknown', isHttps);
      }
    });

    if (chrome.cookies?.getAll) {
      try {
        const rawCookies = await chrome.cookies.getAll({ url: activeTabUrl });
        if (myTabEpoch !== tabLoadEpoch) return;

        if (!rawCookies || rawCookies.length === 0) {
          renderCookieModel({
            localStatus: 'No matching cookies',
            context: `Context: Active tab (${isHttps ? 'HTTPS' : 'HTTP'})`,
            assessedAt: new Date().toLocaleTimeString(),
            total: 0,
            needingReview: 0,
            reason: 'No cookies present in the active site scope.',
            missingSecure: 0,
            missingHttpOnly: 0,
            sameSiteText: 'Strict 0 · Lax 0 · None 0 · Unspecified 0',
            rows: [],
          });
        } else {
          const built = buildRowsFromChromeCookies(rawCookies, isHttps);
          const firstFlag = built.rows.find(r => r.needsReview);
          renderCookieModel({
            localStatus: 'Verified local coverage',
            context: `Context: Active tab (${isHttps ? 'HTTPS' : 'HTTP'})`,
            assessedAt: new Date().toLocaleTimeString(),
            total: rawCookies.length,
            needingReview: built.needingReview,
            reason: firstFlag
              ? firstFlag.reason
              : (isHttps ? 'No missing Secure flags detected across inspected cookies.' : 'Page loaded over HTTP; cookies lack HTTPS transport protection.'),
            missingSecure: built.missingSecure,
            missingHttpOnly: built.missingHttpOnly,
            sameSiteText: built.sameSiteText,
            rows: built.rows,
          });
        }
        return;
      } catch (_) {
        if (myTabEpoch !== tabLoadEpoch) return;
        renderCookieModel({
          localStatus: 'Permission required',
          context: 'Context: Active tab',
          assessedAt: 'Not available',
          total: null,
          needingReview: null,
          reason: 'Browser permission required to inspect cookie attributes for this page.',
          missingSecure: null,
          missingHttpOnly: null,
          sameSiteText: 'Not available',
          rows: [],
          emptyListText: 'Permission required to read cookie metadata.',
        });
        return;
      }
    }

    chrome.runtime.sendMessage({ type: 'cv_get_cookie_summary', url: activeTabUrl, hostname: activeTabHost }, (sum) => {
      if (myTabEpoch !== tabLoadEpoch) return;
      if (!sum) {
        renderCookieModel({
          localStatus: 'Limited coverage',
          context: 'Context: Active tab',
          assessedAt: 'Not available',
          total: null,
          needingReview: null,
          reason: 'Per-cookie attributes unavailable in this extension context.',
          missingSecure: null,
          missingHttpOnly: null,
          sameSiteText: 'Not available',
          rows: [],
        });
        return;
      }
      const missHttpOnly = (typeof sum.total === 'number' && typeof sum.httpOnlyCount === 'number')
        ? Math.max(0, sum.total - sum.httpOnlyCount)
        : null;
      renderCookieModel({
        localStatus: sum.total === 0 ? 'No matching cookies' : 'Limited coverage',
        context: `Context: Active tab (${sum.isHttps ? 'HTTPS' : 'HTTP'})`,
        assessedAt: new Date().toLocaleTimeString(),
        total: typeof sum.total === 'number' ? sum.total : null,
        needingReview: null,
        reason: sum.total === 0
          ? 'No cookies present in the active site scope.'
          : 'Summary count observed; per-cookie Secure/HttpOnly/SameSite attributes not available in summary payload.',
        missingSecure: null,
        missingHttpOnly: missHttpOnly,
        sameSiteText: 'Not available',
        rows: [],
      });
    });
  } catch (_) {
    renderCookieModel({
      localStatus: 'Unsupported page',
      context: 'Context: Unavailable',
      assessedAt: 'Not available',
      total: null,
      needingReview: null,
      reason: 'Could not read active tab metadata.',
      missingSecure: null,
      missingHttpOnly: null,
      sameSiteText: 'Not available',
      rows: [],
    });
  }
}

$btnPopupAct?.addEventListener('click', () => {
  const mode = $btnPopupAct.dataset.mode;
  if (mode === 'pair' && $pairDrawer) {
    $pairDrawer.style.display = $pairDrawer.style.display === 'none' ? 'block' : 'none';
  } else {
    resolveCurrentBridge();
  }
});

$btnConfirmP?.addEventListener('click', () => {
  const challengeId = ($challengeIn?.value || '').trim();
  const code = ($codeIn?.value || '').trim();
  if (!challengeId || !code) {
    if ($pairStatus) $pairStatus.textContent = 'Enter both Challenge ID and one-time pairing code.';
    return;
  }
  if ($pairStatus) $pairStatus.textContent = 'Verifying pairing handshake…';
  chrome.runtime.sendMessage({
    type: 'cv_complete_pairing',
    challenge_id: challengeId,
    one_time_code: code,
  }, (res) => {
    if (res && res.ok) {
      if ($pairDrawer) $pairDrawer.style.display = 'none';
      resolveCurrentBridge();
    } else if ($pairStatus) {
      $pairStatus.textContent = res?.error || 'Pairing handshake failed.';
    }
  });
});

$btnDash?.addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'cv_open_cryptoveil' });
});

chrome.storage.local.get(['cv_notification_mode']).then(data => {
  if ($notifSelect) $notifSelect.value = data.cv_notification_mode || 'always';
});

$notifSelect?.addEventListener('change', (e) => {
  chrome.storage.local.set({ cv_notification_mode: e.target.value });
});

chrome.tabs?.onActivated?.addListener(() => {
  loadActiveTabInfo();
});

chrome.tabs?.onUpdated?.addListener((tabId, changeInfo) => {
  if (tabId === activeTabId && (changeInfo.url || changeInfo.status === 'loading')) {
    clearSiteAssessmentState();
  }
  if (tabId === activeTabId && changeInfo.status === 'complete') {
    loadActiveTabInfo();
  }
});

chrome.runtime.onMessage.addListener(msg => {
  if (msg.type === 'cv_score_update' && msg.hostname === activeTabHost) {
    setWebsiteScore(msg.score, msg.hostname, msg.reasons, msg.riskLevel, msg.isHttps);
  } else if (msg.type === 'cv_connection_change') {
    resolveCurrentBridge();
  } else if (msg.type === 'cv_alert_added' && scopeAuthorized) {
    chrome.runtime.sendMessage({ type: 'cv_get_state' }, res => renderAlerts(res?.scoped_alerts || []));
  }
});

document.addEventListener('DOMContentLoaded', async () => {
  await resolveCurrentBridge();
  await loadActiveTabInfo();
});
