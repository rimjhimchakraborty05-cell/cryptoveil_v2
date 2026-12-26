/**
 * background.js — CryptoVeil MV3 Service Worker (Native Messaging + Privacy-Preserving Cookie Security).
 *
 * Security & Transport Contract:
 *   - Uses chrome.runtime.connectNative("com.cryptoveil.agent") ONLY — zero HTTP, loopback, or WS URLs.
 *   - Never reads, hashes, logs, stores, or transmits raw cookie values or raw cookie names.
 *   - Binds to a single per-installation pairing (binding_id + installation_credential) issued via
 *     user-initiated one-time challenge handshake.
 *   - Persists unacknowledged sanitized events in a bounded chrome.storage.local queue tied to binding_id.
 */

const NATIVE_HOST_NAME = 'com.cryptoveil.agent';
const MAX_QUEUE_LEN = 250;
const HEARTBEAT_ALARM = 'cryptoveil_heartbeat';
const COOKIE_SCHEMA_VERSION = 1;

const KNOWN_BRANDS = [
  'google.com', 'paypal.com', 'microsoft.com', 'apple.com', 'amazon.com',
  'facebook.com', 'bankofamerica.com', 'chase.com', 'wellsfargo.com',
  'netflix.com', 'instagram.com', 'linkedin.com', 'github.com', 'dropbox.com',
  'twitter.com', 'youtube.com', 'spotify.com', 'binance.com', 'coinbase.com',
];

const AI_API_HOSTS = [
  'api.openai.com', 'api.anthropic.com', 'generativelanguage.googleapis.com',
  'api.perplexity.ai', 'api.cohere.ai', 'api.mistral.ai',
  'copilot.microsoft.com', 'api.together.xyz', 'openrouter.ai',
];

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
  'com.br', 'org.br', 'net.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'co.nz', 'org.nz', 'govt.nz',
  'co.za', 'org.za', 'gov.za',
  'com.sg', 'org.sg', 'gov.sg',
  'com.mx', 'gob.mx', 'org.mx',
  'github.io', 'pages.dev', 'workers.dev', 'appspot.com', 'herokuapp.com',
]);

// ── Pure Utilities ──────────────────────────────────────────────────────
function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const c = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + c);
    }
  }
  return dp[a.length][b.length];
}

function shannonEntropy(s) {
  const f = {};
  for (const c of s) f[c] = (f[c] || 0) + 1;
  let e = 0;
  const n = s.length || 1;
  for (const c in f) {
    const p = f[c] / n;
    e -= p * Math.log2(p);
  }
  return e;
}

function registrableDomain(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!h) return '';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':')) return h;
  const parts = h.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const last2 = parts.slice(-2).join('.');
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(last2) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return last2;
}

function sanitizeHostOnly(raw) {
  try {
    return new URL(String(raw)).hostname.toLowerCase();
  } catch (_) {
    return String(raw || '').split('/')[0].split('?')[0].split('#')[0].split(':')[0].toLowerCase();
  }
}

function sanitizePathScope(rawPath) {
  const p = String(rawPath || '/').split(/[?#]/)[0] || '/';
  return p.length > 96 ? p.slice(0, 96) : p;
}

function normalizeSameSite(raw) {
  if (raw === null || raw === undefined || raw === '') return 'Unknown';
  const s = String(raw).toLowerCase().trim();
  if (s === 'strict') return 'Strict';
  if (s === 'lax') return 'Lax';
  if (s === 'no_restriction' || s === 'none') return 'None';
  if (s === 'unspecified') return 'Unspecified';
  return 'Unknown';
}

function detectBrowserName() {
  try {
    const ua = (typeof navigator !== 'undefined' && navigator.userAgent) || '';
    if (/Edg\//i.test(ua)) return 'Microsoft Edge';
    if ((typeof navigator !== 'undefined' && navigator.brave) || /Brave/i.test(ua)) return 'Brave';
  } catch (_) { }
  return 'Google Chrome';
}

function isUnsupportedUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    return !/^https?:$/i.test(u.protocol);
  } catch (_) {
    return true;
  }
}

function isAiHost(hostname) {
  const h = (hostname || '').toLowerCase();
  return AI_API_HOSTS.find(d => h === d || h.endsWith('.' + d)) || null;
}

function calculateSiteRisk(urlStr, hostname) {
  if (!urlStr || !hostname) {
    return { score: null, riskLevel: 'Unknown', reasons: ['Insufficient site metadata for assessment'], isHttps: false };
  }
  let score = 100;
  const reasons = [];
  const isHttps = urlStr.startsWith('https://');
  const isLocal = hostname === 'localhost' || hostname === '127.0.0.1' || hostname.endsWith('.local');

  if (!isHttps && !isLocal) {
    score -= 30;
    reasons.push('Unencrypted HTTP connection: page credentials and form inputs can be observed in transit.');
  }

  const lowerHost = hostname.toLowerCase();
  for (const brand of KNOWN_BRANDS) {
    const d = levenshtein(lowerHost, brand);
    if (d > 0 && d <= 2) {
      score -= 45;
      reasons.push(`Hostname closely resembles "${brand}" (${d} edit distance).`);
      break;
    }
  }

  const cleanHost = lowerHost.replace(/\./g, '');
  const ent = shannonEntropy(cleanHost);
  if (ent > 3.85 && cleanHost.length > 10) {
    score -= 25;
    reasons.push(`High hostname character entropy (${ent.toFixed(2)}) observed.`);
  }

  if (/\.(top|xyz|cc|work|click|country|gq|ml|cf)$/i.test(lowerHost)) {
    score -= 15;
    reasons.push('Top-level domain is frequently associated with disposable phishing registrations.');
  }

  if (isAiHost(lowerHost)) {
    reasons.push('Configured generative AI service domain detected (observable contact metadata only).');
  }

  if (reasons.length === 0) {
    reasons.push(`Verified ${isHttps ? 'HTTPS' : 'local'} transport; hostname not on brand-impersonation list; normal domain entropy (${ent.toFixed(2)}).`);
  }

  score = Math.max(5, Math.min(100, score));
  let riskLevel = 'Low';
  if (score < 50) riskLevel = 'High';
  else if (score < 80) riskLevel = 'Medium';

  return { score, riskLevel, reasons, isHttps };
}

// ── Privacy-Preserving Cookie Assessment Engine (Pass 2) ────────────────
function inferPurposeHint(rawName) {
  const n = String(rawName || '').toLowerCase();
  if (/^(__host-|__secure-|__host-http-|__http-)/.test(n) || /(session|sess|auth|sid|jwt|id_token|csrf|xsrf|sso|oauth)/.test(n)) {
    return 'known_sensitive';
  }
  if (/(pref|theme|lang|locale|timezone|ui|consent|banner|dismiss)/.test(n)) {
    return 'preference';
  }
  return 'unknown';
}

function inspectCookiePrefixes(rawName, c) {
  const n = String(rawName || '');
  const path = sanitizePathScope(c.path);
  const sec = Boolean(c.secure);
  const httpO = Boolean(c.httpOnly);
  const hostOnly = Boolean(c.hostOnly);

  if (n.startsWith('__Host-Http-')) {
    const ok = sec && httpO && hostOnly && path === '/';
    return {
      prefixKind: '__Host-Http-',
      prefixOk: ok,
      prefixText: ok ? '__Host-Http- constraints satisfied' : '__Host-Http- requires Secure, HttpOnly, host-only, and Path=/',
    };
  }
  if (n.startsWith('__Host-')) {
    const ok = sec && hostOnly && path === '/';
    return {
      prefixKind: '__Host-',
      prefixOk: ok,
      prefixText: ok ? '__Host- constraints satisfied' : '__Host- requires Secure, host-only, and Path=/',
    };
  }
  if (n.startsWith('__Http-')) {
    const ok = sec && httpO;
    return {
      prefixKind: '__Http-',
      prefixOk: ok,
      prefixText: ok ? '__Http- constraints satisfied' : '__Http- requires Secure and HttpOnly',
    };
  }
  if (n.startsWith('__Secure-')) {
    return {
      prefixKind: '__Secure-',
      prefixOk: sec,
      prefixText: sec ? '__Secure- constraints satisfied' : '__Secure- requires Secure (HTTPS only)',
    };
  }
  return { prefixKind: 'none', prefixOk: true, prefixText: 'None' };
}

function buildCookieAuditRecord(rawCookies, urlStr, hostname, snapshotKind = 'snapshot', partitionUsed = false) {
  const pageHttps = String(urlStr || '').startsWith('https://');
  const pageRegDomain = registrableDomain(hostname);
  const nowSec = Math.floor(Date.now() / 1000);

  if (!Array.isArray(rawCookies) || rawCookies.length === 0) {
    return {
      schema_version: COOKIE_AUDIT_SCHEMA_VERSION,
      domain: sanitizeHostOnly(hostname),
      assessed_at: Date.now() / 1000,
      page_is_https: pageHttps,
      coverage: 'No matching cookies',
      monitored_context: `Active tab (${pageHttps ? 'HTTPS' : 'HTTP'})`,
      snapshot_kind: snapshotKind,
      total: 0,
      needs_review_count: 0,
      missing_secure_count: 0,
      missing_httponly_count: 0,
      samesite_counts: { Strict: 0, Lax: 0, None: 0, Unspecified: 0, Unknown: 0 },
      rules_triggered: [],
      primary_reason: 'No matching cookies observed in this permitted URL scope.',
      limitations: partitionUsed
        ? []
        : ['Default query checks unpartitioned store and top-level partitioned scope if available; third-party iframe cookies may not appear.'],
      cookies: [],
    };
  }

  let needsReviewCount = 0;
  let missSecure = 0;
  let missHttpOnly = 0;
  const ssCounts = { Strict: 0, Lax: 0, None: 0, Unspecified: 0, Unknown: 0 };
  const allRules = new Set();
  const evaluated = [];

  for (let i = 0; i < rawCookies.length; i++) {
    const c = rawCookies[i];
    // NEVER store or log c.value or c.name; convert immediately to opaque CK-01 reference
    const opaqueRef = `CK-${String(i + 1).padStart(2, '0')}`;
    const secure = typeof c.secure === 'boolean' ? c.secure : null;
    const httpOnly = typeof c.httpOnly === 'boolean' ? c.httpOnly : null;
    const sameSite = normalizeSameSite(c.sameSite);
    if (secure === false) missSecure++;
    if (httpOnly === false) missHttpOnly++;
    if (sameSite in ssCounts) ssCounts[sameSite]++;

    const hostOnly = typeof c.hostOnly === 'boolean' ? c.hostOnly : null;
    const cookieDomain = sanitizeHostOnly(c.domain || hostname);
    const cookieReg = registrableDomain(cookieDomain);
    const pathScope = sanitizePathScope(c.path);
    const broadScope = (hostOnly === false && cookieReg === pageRegDomain) || pathScope === '/';
    const isSession = typeof c.session === 'boolean' ? c.session : null;
    const expiresAt = (!isSession && typeof c.expirationDate === 'number') ? c.expirationDate : null;
    const remainingSec = expiresAt ? Math.max(0, Math.round(expiresAt - nowSec)) : null;
    const partitioned = Boolean(c.partitionKey && (c.partitionKey.topLevelSite || c.partitionKey.hasCrossSiteAncestor !== undefined));

    const purposeHint = inferPurposeHint(c.name);
    const prefixInfo = inspectCookiePrefixes(c.name, c);

    const rules = [];
    let sev = 'info';
    let needsReview = false;
    let reason = 'Cookie attributes present no elevated review flags for observable metadata.';
    let impact = 'Standard browser scoping applies.';
    let remediation = 'No changes indicated.';
    let confidence = 'high';

    if (!prefixInfo.prefixOk) {
      needsReview = true;
      sev = 'high';
      rules.push('COOKIE_PREFIX_VIOLATION');
      reason = `${prefixInfo.prefixText}; original Set-Cookie context cannot be verified retroactively.`;
      impact = 'Browser scoping expectations for reserved prefix cookies may not hold.';
      remediation = 'Ensure Secure, HttpOnly (if __Http-), host-only Domain omission, and Path=/ per prefix specification.';
      confidence = 'medium';
    } else if (sameSite === 'None' && secure !== true) {
      needsReview = true;
      sev = 'high';
      rules.push('SAMESITE_NONE_WITHOUT_SECURE');
      reason = 'SameSite=None permits cross-site requests; browsers normally require Secure (HTTPS only) with SameSite=None.';
      impact = 'Cross-site requests over non-HTTPS connections or misconfigured storage states may be rejected or exposed.';
      remediation = 'Pair SameSite=None with Secure or narrow to SameSite=Lax/Strict.';
    } else if (secure === false && purposeHint === 'known_sensitive') {
      needsReview = true;
      sev = 'high';
      rules.push('SENSITIVE_COOKIE_NO_SECURE');
      reason = 'Missing Secure (HTTPS only) on a likely session/authentication cookie warrants review.';
      impact = 'Browser may transmit this cookie over unencrypted HTTP (subject to HSTS/browser exceptions).';
      remediation = 'Set Secure attribute so transport is restricted to HTTPS.';
    } else if (secure === false) {
      needsReview = true;
      sev = pageHttps ? 'medium' : 'high';
      rules.push('MISSING_SECURE_FLAG');
      reason = pageHttps
        ? 'Page uses HTTPS, but this cookie lacks Secure (HTTPS only) restriction.'
        : 'Page loaded over HTTP and cookie lacks Secure (HTTPS only).';
      impact = 'Requests reaching plain HTTP on this domain may include this cookie.';
      remediation = 'Enable Secure (HTTPS only) unless legacy HTTP transport is intentionally required.';
    } else if (httpOnly === false && purposeHint === 'known_sensitive') {
      needsReview = true;
      sev = 'medium';
      rules.push('SENSITIVE_COOKIE_NO_HTTPONLY');
      reason = 'HttpOnly is disabled on an apparent authentication/session cookie; page JavaScript can read document.cookie.';
      impact = 'Client-side script injection on this origin could read this cookie.';
      remediation = 'Set HttpOnly if scripts do not need direct API access to this token.';
    } else if (httpOnly === false && purposeHint === 'preference') {
      rules.push('PREFERENCE_COOKIE_JS_READABLE');
      reason = 'Missing HttpOnly on an apparent preference cookie is informational and not a critical incident.';
      impact = 'Page scripts can access preference state.';
      remediation = 'No action required unless sensitive data is placed in this cookie.';
    } else if (sameSite === 'None') {
      rules.push('SAMESITE_NONE_WITH_SECURE');
      reason = 'SameSite=None with Secure permits cross-site transmission; this attribute alone does not prove third-party tracking or compromise.';
      impact = 'Accompanies cross-site navigations or subresource requests where allowed.';
      remediation = 'Confirm cross-site usage is intentional.';
    } else if (sameSite === 'Unspecified') {
      rules.push('SAMESITE_UNSPECIFIED');
      reason = 'SameSite is Unspecified (distinct from None); modern browsers typically apply Lax-like defaults without explicit attribute declaration.';
      impact = 'Behavior depends on browser defaults rather than an explicit policy.';
      remediation = 'Explicitly set SameSite=Lax or SameSite=Strict.';
    }

    rules.forEach(r => allRules.add(r));
    if (needsReview) needsReviewCount++;

    evaluated.push({
      opaque_ref: opaqueRef,
      secure,
      http_only: httpOnly,
      same_site: sameSite,
      host_only: hostOnly,
      domain_scope: cookieDomain,
      path_scope: pathScope,
      broad_scope: broadScope,
      is_session: isSession,
      expires_at: expiresAt,
      remaining_seconds: remainingSec,
      partitioned,
      prefix_kind: prefixInfo.prefixKind,
      prefix_check: prefixInfo.prefixText,
      purpose_hint: purposeHint,
      needs_review: needsReview,
      severity: sev,
      rules_triggered: rules,
      reason,
      possible_impact: impact,
      remediation,
      confidence,
    });
  }

  const flaggedFirst = evaluated.find(r => r.needs_review);
  const primaryReason = flaggedFirst
    ? flaggedFirst.reason
    : (!pageHttps
      ? 'Page served over unencrypted HTTP.'
      : 'All inspected cookies satisfy baseline Secure transport checks.');

  return {
    schema_version: COOKIE_SCHEMA_VERSION,
    domain: sanitizeHostOnly(hostname),
    assessed_at: Date.now() / 1000,
    page_is_https: pageHttps,
    coverage: 'Verified local coverage',
    monitored_context: `Active tab (${pageHttps ? 'HTTPS' : 'HTTP'})`,
    snapshot_kind: snapshotKind,
    total: rawCookies.length,
    needs_review_count: needsReviewCount,
    missing_secure_count: missSecure,
    missing_httponly_count: missHttpOnly,
    samesite_counts: ssCounts,
    rules_triggered: Array.from(allRules),
    primary_reason: primaryReason,
    limitations: [
      'A URL-scoped query inspects stored cookies accessible to this profile and does not observe rejected Set-Cookie headers or embedded third-party iframe jars unless explicitly partitioned.',
    ],
    cookies: evaluated,
  };
}

// ── Native Messaging Transport & Binding State ──────────────────────────
let nativePort = null;
let bindingState = {
  binding_id: '',
  pair_ref: '',
  masked_account: '',
  browser_name: detectBrowserName(),
  installation_credential: '',
  scopes: { browser: false, device: false, forensics: false },
};
let bridgeConnected = false;
let lastHeartbeatAt = null;
let lastSyncAt = null;
let reconnectDelayMs = 1500;
let reconnectTimer = null;
let threatBadgeCount = 0;

const pendingRpc = new Map();
const scoreCache = new Map();
const cookieAuditCache = new Map(); // domain -> { audit, sig }
let rpcSeq = 0;

async function loadBindingFromStorage() {
  const stored = await chrome.storage.local.get(['cv_binding']);
  if (stored && stored.cv_binding && typeof stored.cv_binding === 'object') {
    bindingState = { ...bindingState, ...stored.cv_binding };
  }
}

async function saveBindingToStorage() {
  await chrome.storage.local.set({ cv_binding: bindingState });
}

async function clearBindingStorage() {
  bindingState = {
    binding_id: '',
    pair_ref: '',
    masked_account: '',
    browser_name: detectBrowserName(),
    installation_credential: '',
    scopes: { browser: false, device: false, forensics: false },
  };
  await chrome.storage.local.set({ cv_binding: null, cv_queue: [], cv_alerts: [] });
}

function broadcastStatusToPopup() {
  chrome.runtime.sendMessage({
    type: 'cv_connection_change',
    connected: bridgeConnected,
    bound: Boolean(bindingState.binding_id),
    pair_ref: bindingState.pair_ref,
    masked_account: bindingState.masked_account,
    browser_name: bindingState.browser_name,
    last_heartbeat: lastHeartbeatAt,
    last_sync: lastSyncAt,
  }).catch(() => { });
}

function callNativeOp(op, params = {}, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    if (!nativePort) {
      connectNativeHost();
    }
    if (!nativePort) {
      reject(new Error('Native Messaging host unavailable.'));
      return;
    }
    const reqId = `nm-${++rpcSeq}-${Date.now()}`;
    const timer = setTimeout(() => {
      pendingRpc.delete(reqId);
      reject(new Error(`Native host timeout for ${op}`));
    }, timeoutMs);

    pendingRpc.set(reqId, {
      resolve: (v) => { clearTimeout(timer); resolve(v); },
      reject: (e) => { clearTimeout(timer); reject(e); },
    });

    try {
      nativePort.postMessage({ version: 2, request_id: reqId, op, params });
    } catch (err) {
      clearTimeout(timer);
      pendingRpc.delete(reqId);
      reject(err);
    }
  });
}

function connectNativeHost() {
  if (nativePort) return;
  try {
    nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  } catch (_) {
    nativePort = null;
    bridgeConnected = false;
    scheduleReconnect();
    return;
  }

  nativePort.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.request_id && pendingRpc.has(msg.request_id)) {
      const p = pendingRpc.get(msg.request_id);
      pendingRpc.delete(msg.request_id);
      if (msg.ok) p.resolve(msg.data);
      else p.reject(new Error(msg.error?.message || 'Native RPC error'));
    }
  });

  nativePort.onDisconnect.addListener(() => {
    nativePort = null;
    bridgeConnected = false;
    for (const [id, p] of pendingRpc.entries()) {
      p.reject(new Error('Native host disconnected.'));
      pendingRpc.delete(id);
    }
    broadcastStatusToPopup();
    scheduleReconnect();
  });

  authenticateNativeSession();
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectNativeHost();
    reconnectDelayMs = Math.min(reconnectDelayMs * 2, 30000);
  }, reconnectDelayMs);
}

async function authenticateNativeSession() {
  await loadBindingFromStorage();
  if (!bindingState.binding_id || !bindingState.installation_credential) {
    bridgeConnected = false;
    broadcastStatusToPopup();
    return;
  }
  try {
    const res = await callNativeOp('extension.hello', {
      binding_id: bindingState.binding_id,
      installation_credential: bindingState.installation_credential,
      extension_origin: `chrome-extension://${chrome.runtime.id}/`,
    });
    if (res && res.type === 'auth_success') {
      bridgeConnected = true;
      reconnectDelayMs = 1500;
      lastHeartbeatAt = Date.now();
      lastSyncAt = Date.now();
      bindingState.masked_account = res.masked_account || bindingState.masked_account;
      bindingState.pair_ref = res.pair_ref || bindingState.pair_ref;
      bindingState.browser_name = res.browser_name || bindingState.browser_name;
      await saveBindingToStorage();
      broadcastStatusToPopup();
      await flushOfflineQueue();
    }
  } catch (err) {
    if (String(err.message || '').toLowerCase().includes('revoked')) {
      await clearBindingStorage();
    }
    bridgeConnected = false;
    broadcastStatusToPopup();
  }
}

// ── Bounded Persistent Offline Queue (Scoped to binding_id) ─────────────
async function enqueueEvent(ev) {
  if (!bindingState.binding_id) return;
  const { cv_queue = [] } = await chrome.storage.local.get('cv_queue');
  const cleanQueue = cv_queue.filter(q => q.binding_id === bindingState.binding_id);
  cleanQueue.push({ ...ev, binding_id: bindingState.binding_id });
  if (cleanQueue.length > MAX_QUEUE_LEN) {
    cleanQueue.splice(0, cleanQueue.length - MAX_QUEUE_LEN);
  }
  await chrome.storage.local.set({ cv_queue: cleanQueue });
}

async function flushOfflineQueue() {
  if (!bridgeConnected || !bindingState.binding_id || !bindingState.installation_credential) return;
  const { cv_queue = [] } = await chrome.storage.local.get('cv_queue');
  const mine = cv_queue.filter(q => q.binding_id === bindingState.binding_id);
  if (mine.length === 0) return;

  try {
    const batch = mine.slice(0, 50);
    const res = await callNativeOp('extension.ingest_events', {
      binding_id: bindingState.binding_id,
      installation_credential: bindingState.installation_credential,
      extension_origin: `chrome-extension://${chrome.runtime.id}/`,
      events: batch,
    });
    const acked = new Set(res.accepted_ids || []);
    const remaining = mine.filter(q => !acked.has(q.event_id));
    await chrome.storage.local.set({ cv_queue: remaining });
    lastSyncAt = Date.now();
    if (remaining.length > 0 && remaining.length < mine.length) {
      await flushOfflineQueue();
    }
  } catch (_) { }
}

function newEventId() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function dispatchBrowserEvent(ev) {
  if (!bindingState.binding_id) return; // Fail closed: do not record while unpaired
  const record = {
    event_id: ev.event_id || newEventId(),
    occurred_at: ev.occurred_at || (Date.now() / 1000),
    ...ev,
  };
  if (!bridgeConnected) {
    await enqueueEvent(record);
    return;
  }
  try {
    const res = await callNativeOp('extension.ingest_events', {
      binding_id: bindingState.binding_id,
      installation_credential: bindingState.installation_credential,
      extension_origin: `chrome-extension://${chrome.runtime.id}/`,
      events: [record],
    });
    if (Array.isArray(res?.accepted_ids) && res.accepted_ids.includes(record.event_id)) {
      lastSyncAt = Date.now();
    } else {
      await enqueueEvent(record);
    }
  } catch (_) {
    bridgeConnected = false;
    broadcastStatusToPopup();
    await enqueueEvent(record);
  }
}

async function storeLocalAlert(alert) {
  if (!bindingState.binding_id) return;
  const { cv_alerts = [] } = await chrome.storage.local.get('cv_alerts');
  const mine = cv_alerts.filter(a => a.binding_id === bindingState.binding_id);
  mine.push({ ...alert, binding_id: bindingState.binding_id, ts: Date.now() });
  if (mine.length > 40) mine.splice(0, mine.length - 40);
  await chrome.storage.local.set({ cv_alerts: mine });
  chrome.runtime.sendMessage({ type: 'cv_alert_added', alert }).catch(() => { });
}

// ── Cookie Audit & chrome.cookies.onChanged Registration ────────────────
async function auditTabCookies(urlStr, hostname, snapshotKind = 'snapshot') {
  if (!chrome.cookies || isUnsupportedUrl(urlStr)) return null;
  const cleanHost = sanitizeHostOnly(hostname || urlStr);
  if (!cleanHost) return null;

  try {
    let partitionUsed = true;
    let rawCookies = [];
    try {
      rawCookies = await chrome.cookies.getAll({ url: urlStr, partitionKey: {} });
    } catch (_) {
      partitionUsed = false;
      rawCookies = await chrome.cookies.getAll({ url: urlStr });
    }

    const audit = buildCookieAuditRecord(rawCookies, urlStr, cleanHost, snapshotKind, partitionUsed);
    const sig = JSON.stringify([
      audit.domain, audit.total, audit.needs_review_count,
      audit.missing_secure_count, audit.missing_httponly_count, audit.samesite_counts,
      audit.cookies.map(c => [c.opaque_ref, c.secure, c.http_only, c.same_site, c.rules_triggered]),
    ]);

    const prev = cookieAuditCache.get(cleanHost);
    cookieAuditCache.set(cleanHost, { audit, sig });

    // Avoid redundant duplicate event flooding when unchanged
    if (!prev || prev.sig !== sig) {
      await dispatchBrowserEvent({
        type: 'cookie_audit',
        hostname: audit.domain,
        domain: audit.domain,
        severity: (audit.needs_review_count || 0) > 0 ? 'medium' : 'info',
        detection_reason: audit.primary_reason,
        detail: audit,
      });
    }
    return audit;
  } catch (_) {
    return null;
  }
}

const pendingCookieCoalesce = new Map();

chrome.cookies.onChanged.addListener((changeInfo) => {
  // Coalesce overwrite removal/insertion pairs cleanly within 120ms per affected domain
  const dom = sanitizeHostOnly(changeInfo?.cookie?.domain || '').replace(/^\./, '');
  if (!dom) return;
  const existingTimer = pendingCookieCoalesce.get(dom);
  if (existingTimer) clearTimeout(existingTimer);

  pendingCookieCoalesce.set(dom, setTimeout(async () => {
    pendingCookieCoalesce.delete(dom);
    try {
      const tabs = await chrome.tabs.query({ active: true });
      for (const t of tabs) {
        if (!t.url || isUnsupportedUrl(t.url)) continue;
        const tabHost = sanitizeHostOnly(t.url);
        if (tabHost === dom || tabHost.endsWith('.' + dom) || dom.endsWith('.' + tabHost)) {
          await auditTabCookies(t.url, tabHost, 'change_update');
        }
      }
    } catch (_) { }
  }, 120));
});

// ── Navigation, Tab Lifecycle & Shadow AI Listeners ─────────────────────
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || isUnsupportedUrl(details.url)) return;
  const hostname = sanitizeHostOnly(details.url);
  if (!hostname) return;

  const assessment = calculateSiteRisk(details.url, hostname);
  scoreCache.set(hostname, { ...assessment, ts: Date.now() });

  chrome.runtime.sendMessage({
    type: 'cv_score_update',
    hostname,
    score: assessment.score,
    riskLevel: assessment.riskLevel,
    reasons: assessment.reasons,
    isHttps: assessment.isHttps,
  }).catch(() => { });

  if (assessment.score !== null && assessment.score < 50) {
    await storeLocalAlert({
      type: 'site_warning',
      hostname,
      score: assessment.score,
      severity: 'high',
      reasons: assessment.reasons,
    });
    threatBadgeCount++;
    chrome.action.setBadgeText({ text: String(threatBadgeCount) });
    chrome.action.setBadgeBackgroundColor({ color: '#DC2626' });
  }

  await dispatchBrowserEvent({
    type: assessment.score !== null && assessment.score < 50 ? 'site_warning' : 'site_visit',
    hostname,
    trust_score: assessment.score,
    severity: assessment.riskLevel === 'High' ? 'high' : assessment.riskLevel === 'Medium' ? 'medium' : 'info',
    detection_reason: assessment.reasons[0] || `Visited ${hostname}`,
    detail: { isHttps: assessment.isHttps, reasons: assessment.reasons, riskLevel: assessment.riskLevel },
  });
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url || isUnsupportedUrl(tab.url)) return;
  const hostname = sanitizeHostOnly(tab.url);
  if (!hostname) return;

  let assessment = scoreCache.get(hostname);
  if (!assessment) {
    assessment = calculateSiteRisk(tab.url, hostname);
    scoreCache.set(hostname, { ...assessment, ts: Date.now() });
  }

  const { cv_notification_mode = 'always' } = await chrome.storage.local.get('cv_notification_mode');
  chrome.tabs.sendMessage(tabId, {
    type: 'cv_site_assessment',
    domain: hostname,
    riskLevel: assessment.riskLevel,
    score: assessment.score,
    reasons: assessment.reasons,
    isHttps: assessment.isHttps,
    notification_mode: cv_notification_mode,
  }).catch(() => { });

  const audit = await auditTabCookies(tab.url, hostname, 'snapshot');
  if (audit && cv_notification_mode !== 'popup_only') {
    // Pass concise summary only to content script (never the entire cookie table)
    chrome.tabs.sendMessage(tabId, {
      type: 'cv_cookie_popup',
      notification_mode: cv_notification_mode,
      domain: audit.domain,
      isHttps: audit.page_is_https,
      total: audit.total,
      needs_review_count: audit.needs_review_count,
      missing_secure_count: audit.missing_secure_count,
      missing_httponly_count: audit.missing_httponly_count,
      samesite_counts: audit.samesite_counts,
      riskLevel: (audit.needs_review_count || 0) > 0 ? 'Medium' : 'Low',
    }).catch(() => { });
  }
});

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const h = sanitizeHostOnly(details.url);
    const matched = isAiHost(h);
    if (!matched) return;

    let sanitizedUrl = matched;
    try {
      const u = new URL(details.url);
      sanitizedUrl = `${u.origin}${u.pathname}`;
    } catch (_) { }

    const ev = {
      type: 'shadow_ai_network',
      hostname: matched,
      aiDomain: matched,
      severity: 'medium',
      detection_reason: `Observable API egress connection to generative AI service endpoint: ${matched}`,
      detail: { aiDomain: matched, url: sanitizedUrl, tabId: details.tabId },
    };
    dispatchBrowserEvent(ev);
    storeLocalAlert(ev);
  },
  { urls: ['<all_urls>'] }
);

// ── MV3 Alarm Heartbeat & Startup Initialization ────────────────────────
chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.42 }); // ~25s MV3 heartbeat
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== HEARTBEAT_ALARM) return;
  if (!nativePort) {
    connectNativeHost();
    return;
  }
  if (!bindingState.binding_id || !bindingState.installation_credential) return;
  try {
    await callNativeOp('extension.heartbeat', {
      binding_id: bindingState.binding_id,
      installation_credential: bindingState.installation_credential,
      extension_origin: `chrome-extension://${chrome.runtime.id}/`,
    });
    bridgeConnected = true;
    lastHeartbeatAt = Date.now();
    await flushOfflineQueue();
    broadcastStatusToPopup();
  } catch (err) {
    if (String(err.message || '').toLowerCase().includes('revoked')) {
      await clearBindingStorage();
    }
    bridgeConnected = false;
    broadcastStatusToPopup();
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    await loadBindingFromStorage();

    if (msg.type === 'cv_get_state' || msg.type === 'cv_get_status') {
      sendResponse({
        native_transport: 'chrome.runtime.connectNative',
        host_name: NATIVE_HOST_NAME,
        authenticated: bridgeConnected && Boolean(bindingState.binding_id),
        bound: Boolean(bindingState.binding_id),
        binding_id: bindingState.binding_id || null,
        bridge_state: bridgeConnected ? 'Connected' : (bindingState.binding_id ? 'Disconnected' : 'Pair required'),
        masked_account: bindingState.masked_account || 'Account scope unavailable',
        browser_name: bindingState.browser_name || detectBrowserName(),
        pair_ref: bindingState.pair_ref || '',
        last_heartbeat: lastHeartbeatAt,
        last_sync: lastSyncAt,
        scoped_alerts: (await chrome.storage.local.get('cv_alerts')).cv_alerts || [],
      });
      return;
    }

    if (msg.type === 'cv_complete_pairing') {
      try {
        const res = await callNativeOp('extension.complete_pairing', {
          challenge_id: String(msg.challenge_id || '').trim(),
          one_time_code: String(msg.one_time_code || '').trim(),
          browser_name: detectBrowserName(),
          extension_id: chrome.runtime.id,
          extension_origin: `chrome-extension://${chrome.runtime.id}/`,
        });
        bindingState = {
          binding_id: res.binding_id,
          pair_ref: res.pair_ref,
          masked_account: res.masked_account,
          browser_name: res.browser_name || detectBrowserName(),
          installation_credential: res.installation_credential,
          scopes: res.scopes || { browser: true, device: false, forensics: false },
        };
        await saveBindingToStorage();
        bridgeConnected = true;
        lastHeartbeatAt = Date.now();
        lastSyncAt = Date.now();
        broadcastStatusToPopup();
        sendResponse({ ok: true, pair_ref: res.pair_ref, masked_account: res.masked_account });
      } catch (err) {
        sendResponse({ ok: false, error: err.message });
      }
      return;
    }

    if (msg.type === 'cv_open_cryptoveil') {
      try {
        const res = await callNativeOp('open_cryptoveil', {});
        sendResponse({ ok: true, ...res });
      } catch (err) {
        sendResponse({ ok: false, error: err.message });
      }
      return;
    }

    if (msg.type === 'cv_get_score') {
      const host = sanitizeHostOnly(msg.hostname || msg.url);
      let cached = scoreCache.get(host);
      if (!cached && msg.url && host) {
        cached = { ...calculateSiteRisk(msg.url, host), ts: Date.now() };
        scoreCache.set(host, cached);
      }
      sendResponse(cached || null);
      return;
    }

    if (msg.type === 'cv_get_cookie_audit' || msg.type === 'cv_get_cookie_summary') {
      const audit = msg.url ? await auditTabCookies(msg.url, msg.hostname || '', 'snapshot') : null;
      sendResponse(audit);
      return;
    }

    if (msg.type === 'cv_dom_event') {
      await dispatchBrowserEvent({ ...msg.payload, tabId: sender.tab?.id });
      sendResponse({ ok: true });
      return;
    }

    sendResponse({ ok: false, error: 'Unsupported action' });
  })();
  return true;
});

connectNativeHost();
