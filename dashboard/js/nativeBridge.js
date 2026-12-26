/**
 * nativeBridge.js — Windows Desktop Native Pipe Bridge Adapter
 *
 * Replaces all browser HTTP/WS calls inside the packaged WebView2 dashboard
 * with framed JSON messages relayed over \\.\pipe\CryptoVeilAgentV2 via CryptoVeilDesktop.exe.
 * Contains zero localhost, 127.0.0.1, or network socket references.
 */
'use strict';

(() => {
  const DEFAULT_TIMEOUT_MS = 15000;
  let reqCounter = 0;
  let sessionToken = '';
  const pending = new Map();
  const listeners = {
    event_push: new Set(),
    checkpoint_committed: new Set(),
    pipe_status: new Set(),
    navigate: new Set(),
    bridge_state_changed: new Set(),
  };

  function hasWebViewBridge() {
    return Boolean(window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function');
  }

  function hasTestTransport() {
    return Boolean(window.__CRYPTOVEIL_TEST_TRANSPORT__ && typeof window.__CRYPTOVEIL_TEST_TRANSPORT__.request === 'function');
  }

  function emit(topic, payload) {
    const set = listeners[topic];
    if (!set) return;
    set.forEach(fn => {
      try { fn(payload); } catch (_) {}
    });
  }

  if (hasWebViewBridge()) {
    window.chrome.webview.addEventListener('message', (ev) => {
      const msg = ev.data;
      if (!msg || typeof msg !== 'object') return;

      if (msg.request_id && pending.has(msg.request_id)) {
        const entry = pending.get(msg.request_id);
        pending.delete(msg.request_id);
        clearTimeout(entry.timer);
        if (msg.ok) {
          entry.resolve(msg.data);
        } else {
          const err = new Error(msg.error?.message || 'Service RPC error');
          err.code = msg.error?.code || 'rpc_error';
          err.status = err.code === 'unauthorized' ? 401
            : err.code === 'not_found' ? 404
            : err.code === 'invalid_request' ? 400
            : err.code === 'service_disconnected' ? 503 : 500;
          entry.reject(err);
        }
        return;
      }

      if (msg.type === 'event_push' && msg.event) emit('event_push', msg.event);
      else if (msg.type === 'checkpoint_committed') emit('checkpoint_committed', msg);
      else if (msg.type === 'pipe_status') emit('pipe_status', msg);
      else if (msg.type === 'navigate') emit('navigate', msg);
      else if (msg.type === 'bridge_state_changed') emit('bridge_state_changed', msg);
    });
  }

  function callRpc(op, params = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
    if (!hasWebViewBridge() && hasTestTransport() && typeof window.__CRYPTOVEIL_TEST_TRANSPORT__.callRpc === 'function') {
      return window.__CRYPTOVEIL_TEST_TRANSPORT__.callRpc(op, params, sessionToken);
    }
    if (!hasWebViewBridge()) {
      const err = new Error('Native Desktop pipe bridge unavailable. Launch CryptoVeil from the installed Windows application.');
      err.status = 503;
      return Promise.reject(err);
    }
    return new Promise((resolve, reject) => {
      const requestId = `ui-${++reqCounter}-${Date.now()}`;
      const timer = setTimeout(() => {
        pending.delete(requestId);
        const err = new Error(`Service request timed out (${op})`);
        err.status = 504;
        reject(err);
      }, timeoutMs);

      pending.set(requestId, { resolve, reject, timer });
      try {
        window.chrome.webview.postMessage({
          version: 2,
          request_id: requestId,
          session_token: sessionToken || undefined,
          op,
          params,
        });
      } catch (postErr) {
        clearTimeout(timer);
        pending.delete(requestId);
        reject(postErr);
      }
    });
  }

  function parseBody(options) {
    if (!options || !options.body) return {};
    if (typeof options.body === 'string') {
      try { return JSON.parse(options.body); } catch (_) { return {}; }
    }
    return options.body;
  }

  function mapRouteToRpc(rawPath, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    const qIdx = rawPath.indexOf('?');
    const path = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath;
    const qs = qIdx >= 0 ? new URLSearchParams(rawPath.slice(qIdx + 1)) : new URLSearchParams();
    const body = parseBody(options);

    if (path === '/health' || path === '/system/network_info') return ['system.ping', {}];
    if (path === '/system/diagnostics') return ['system.diagnostic_snapshot', {}];
    if (path === '/status') return ['system.status', {}];
    if (path === '/bus/dead_letters') return ['system.dead_letters', {}];
    if (path === '/system/sensors') return ['sensors.health', {}];
    if (path === '/auth/current_user') return ['auth.status', {}];
    if (path === '/bridge/current') return ['bridge.current', {}];
    if (path === '/bridge/activity') {
      return ['bridge.activity', {
        limit: Number(qs.get('limit') || 150),
        after_cursor: Number(qs.get('after_cursor') || 0),
      }];
    }
    if (path === '/bridge/unpair') return ['bridge.unpair', body];
    if (path === '/bridge/pair') return ['bridge.pairing_initiate', body];
    if (path === '/browser/installed') return ['browser.installed', {}];
    if (path === '/process/active' || path === '/process/list') return ['processes.active', {}];
    if (path === '/process/graph') return ['processes.graph', {}];
    if (path === '/forensics/events_chain') return ['forensics.events_chain', { limit: Number(qs.get('limit') || 120) }];
    if (path === '/forensics/offhost_evidences') return ['forensics.offhost_evidences', { limit: Number(qs.get('limit') || 50) }];
    if (path === '/forensics/verify_chain') return ['forensics.verify_chain', {}];
    if (path === '/forensics/verify_integrity') return ['forensics.verify_integrity', {}];
    if (path === '/forensics/daily_seals') return ['forensics.daily_seals', {}];
    if (path === '/forensics/verify_daily_seals') return ['forensics.verify_daily_seals', {}];
    if (path === '/forensics/seal_day') return ['forensics.seal_day', body];
    if (path === '/forensics/verify_proof') return ['forensics.verify_proof', body];
    if (path.startsWith('/forensics/proof/')) {
      const seq = Number(path.slice('/forensics/proof/'.length));
      return ['forensics.get_proof', { seq }];
    }
    if (path === '/settings/offhost') {
      return method === 'POST' ? ['settings.update', { offhost: body }] : ['forensics.offhost_status', {}];
    }
    if (path === '/settings/offhost/test') return ['forensics.offhost_test', {}];
    if (path === '/settings') return method === 'POST' ? ['settings.update', body] : ['settings.get', {}];
    if (path === '/rules' && method === 'GET') return ['rules.list', { category: qs.get('category') || 'all' }];
    if (path === '/rules' && method === 'POST') return ['rules.create', body];
    if (path.startsWith('/rules/') && method === 'PUT') {
      return ['rules.update', { ...body, rule_id: decodeURIComponent(path.slice('/rules/'.length)) }];
    }
    if (path.startsWith('/rules/') && method === 'DELETE') {
      return ['rules.delete', { rule_id: decodeURIComponent(path.slice('/rules/'.length)) }];
    }
    if (path === '/reports') return ['reports.list', {}];
    if (path === '/reports/generate') {
      return ['reports.generate', { date: qs.get('date_str') || body.date || '' }];
    }
    if (path.startsWith('/reports/') && path.endsWith('/synchronous_hash_checkup')) {
      const mid = path.slice('/reports/'.length, -'/synchronous_hash_checkup'.length);
      return ['reports.sync_checkup', { date: decodeURIComponent(mid) }];
    }
    if (path.startsWith('/reports/') && !path.includes('/download') && !path.includes('/synchronous_hash_checkup')) {
      return ['reports.get', { date: decodeURIComponent(path.slice('/reports/'.length)) }];
    }
    if (path === '/incidents' && method === 'GET') return ['incidents.list', {}];
    if (path.startsWith('/incidents/') && method === 'PATCH') {
      return ['incidents.update', { ...body, incident_id: decodeURIComponent(path.slice('/incidents/'.length)) }];
    }
    return null;
  }

  /**
   * Fetch-shaped adapter over Named Pipe RPC (or Playwright test transport if explicitly injected).
   */
  async function apiRequest(path, options = {}) {
    if (!hasWebViewBridge() && hasTestTransport()) {
      return window.__CRYPTOVEIL_TEST_TRANSPORT__.request(path, options);
    }

    const mapped = mapRouteToRpc(path, options);
    if (!mapped) {
      return {
        ok: false,
        status: 404,
        json: async () => ({ detail: `Unsupported native route: ${path}` }),
      };
    }

    const [op, params] = mapped;
    try {
      const data = await callRpc(op, params);
      return {
        ok: true,
        status: 200,
        json: async () => data,
      };
    } catch (err) {
      const status = err.status || 500;
      return {
        ok: false,
        status,
        json: async () => ({ detail: err.message }),
      };
    }
  }

  async function saveReportWithNativeDialog(dateStr, fmt) {
    const exp = await callRpc('reports.export_bytes', { date: dateStr, format: fmt });
    if (!hasWebViewBridge()) {
      return exp;
    }
    return callRpc('desktop.save_report_dialog', {
      filename: exp.filename,
      content_base64: exp.content_base64,
    }, 60000);
  }

  window.CryptoVeilNative = {
    isAvailable: () => hasWebViewBridge() || hasTestTransport(),
    isWebViewHost: hasWebViewBridge,
    setSessionToken: (tok) => { sessionToken = String(tok || ''); },
    getSessionToken: () => sessionToken,
    callRpc,
    apiRequest,
    saveReportWithNativeDialog,
    onEventPush: (fn) => { listeners.event_push.add(fn); return () => listeners.event_push.delete(fn); },
    onCheckpointCommitted: (fn) => { listeners.checkpoint_committed.add(fn); return () => listeners.checkpoint_committed.delete(fn); },
    onPipeStatus: (fn) => { listeners.pipe_status.add(fn); return () => listeners.pipe_status.delete(fn); },
    onNavigate: (fn) => { listeners.navigate.add(fn); return () => listeners.navigate.delete(fn); },
    onBridgeStateChanged: (fn) => { listeners.bridge_state_changed.add(fn); return () => listeners.bridge_state_changed.delete(fn); },
  };
})();
