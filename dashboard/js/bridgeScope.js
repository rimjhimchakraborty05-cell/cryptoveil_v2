/**
 * bridgeScope.js — Single-Binding Session Authority & Strict Fail-Closed Scope Controller
 *
 * Enforces:
 *   - Strictly ONE server-authenticated binding per dashboard session (never merges shared accounts/clients).
 *   - Fails closed on unscoped Phase 1 shared endpoints (/api/browser/connected_clients,
 *     /api/browser/profiles, /api/auth/status, unscoped /api/events, unscoped /ws/dashboard).
 *   - Aborts stale requests via AbortController and monotonic epoch invalidation on any scope change.
 *   - Never exposes bridge pairing tokens, raw emails, or full installation client IDs.
 *   - Never persists private history in localStorage.
 */
'use strict';

(() => {
  const STATE_LABELS = {
    pair_required:              'Pair required',
    connecting:                 'Connecting',
    connected:                  'Connected',
    reconnecting:               'Reconnecting',
    disconnected:               'Disconnected',
    account_scope_unavailable:  'Account scope unavailable',
    transport_only:             'Agent reachable · Account not verified',
  };

  function sanitizeShortRef(rawRef) {
    const clean = String(rawRef || '').replace(/[^a-zA-Z0-9-]/g, '').toUpperCase();
    if (!clean) return '';
    return clean.slice(0, 6);
  }

  function maskAccountLabel(raw) {
    const s = String(raw || '').trim();
    if (!s) return '';
    // If server already masked it (contains • or *), return normalized
    if (/[•*]/.test(s)) return s;
    const atIdx = s.indexOf('@');
    if (atIdx > 0) {
      const local = s.slice(0, atIdx);
      const domain = s.slice(atIdx + 1);
      return `${local[0]}••••@${domain}`;
    }
    return s.length > 4 ? `${s.slice(0, 2)}••••${s.slice(-2)}` : '••••';
  }

  function createBridgeScopeController(callbacks = {}) {
    let epoch = 0;
    let abortCtrl = null;
    let scopedWs = null;
    let reconnTimer = null;
    let reconnDelay = 1500;
    let destroyed = false;

    const internal = {
      status: 'connecting',
      statusLabel: STATE_LABELS.connecting,
      bindingId: null,
      maskedAccount: '',
      browserName: '',
      pairRef: '',
      lastHeartbeat: null,
      lastSync: null,
      sessionExpiresAt: null,
      authenticated: false,
      userAuthenticated: false,
      wsScoped: false,
      scopes: {
        browser: false,
        device: false,
        forensics: false,
      },
      pairSupported: false,
      unpairSupported: false,
      reasonMessage: 'Verifying session scope…',
    };

    function snapshot() {
      return {
        ...internal,
        scopes: { ...internal.scopes },
        epoch,
      };
    }

    function emitChange(cleared = false) {
      if (typeof callbacks.onStateChange === 'function') {
        callbacks.onStateChange(snapshot(), { cleared });
      }
    }

    function closeScopedSocket() {
      clearTimeout(reconnTimer);
      reconnTimer = null;
      scopedWs = null;
    }

    function abortPending() {
      if (abortCtrl) {
        try { abortCtrl.abort(); } catch (_) {}
      }
      abortCtrl = new AbortController();
      return abortCtrl.signal;
    }

    function resetSensitiveBinding(nextStatus, reasonMessage) {
      epoch += 1;
      abortPending();
      closeScopedSocket();

      const wasAuthed = internal.authenticated || internal.bindingId !== null;
      internal.status = nextStatus;
      internal.statusLabel = STATE_LABELS[nextStatus] || nextStatus;
      internal.bindingId = null;
      internal.maskedAccount = '';
      internal.browserName = '';
      internal.pairRef = '';
      internal.lastHeartbeat = null;
      internal.sessionExpiresAt = null;
      internal.authenticated = false;
      internal.userAuthenticated = false;
      internal.wsScoped = false;
      internal.scopes = { browser: false, device: false, forensics: false };
      internal.pairSupported = false;
      internal.unpairSupported = false;
      internal.reasonMessage = reasonMessage || '';
      if (nextStatus === 'pair_required' || nextStatus === 'account_scope_unavailable') {
        internal.lastSync = null;
      }

      if (wasAuthed && typeof callbacks.onClearSensitive === 'function') {
        callbacks.onClearSensitive();
      }
      emitChange(true);
    }

    function isExpired(expiresAt) {
      if (!expiresAt) return false;
      const ms = expiresAt > 1e12 ? expiresAt : expiresAt * 1000;
      return Date.now() >= ms;
    }

    async function fetchJsonScoped(path, options = {}, overrideSignal = null) {
      const callEpoch = epoch;
      const signal = overrideSignal || abortCtrl?.signal;
      if (!window.CryptoVeilNative || typeof window.CryptoVeilNative.apiRequest !== 'function') {
        const err = new Error('Native Desktop pipe bridge unavailable');
        err.status = 503;
        throw err;
      }
      const res = await window.CryptoVeilNative.apiRequest(path, { ...options, signal });
      if (callEpoch !== epoch || signal?.aborted) {
        const staleErr = new Error('Stale response ignored due to scope change');
        staleErr.isStale = true;
        throw staleErr;
      }
      return res;
    }

    function openScopedSocket() {
      // Pipe push notifications arrive directly via CryptoVeilNative.onEventPush;
      // zero browser network sockets are opened.
      return;
    }

    async function refreshBinding() {
      if (destroyed) return snapshot();
      const startEpoch = epoch;
      const signal = abortPending();

      if (!internal.authenticated && internal.status !== 'pair_required') {
        internal.status = 'connecting';
        internal.statusLabel = STATE_LABELS.connecting;
        emitChange(false);
      }

      try {
        const res = await fetchJsonScoped('/bridge/current', {}, signal);

        if (res.status === 401 || res.status === 403) {
          resetSensitiveBinding('pair_required', 'Account-specific activity unavailable. Pairing verification required.');
          return snapshot();
        }

        if (res.status === 404 || res.status === 405 || res.status === 501) {
          // Scoped endpoint does not exist on the current Phase 1 backend.
          // Probe /api/health strictly for agent liveness — NEVER fall back to shared endpoints.
          await handleMissingScopedContract(startEpoch, signal);
          return snapshot();
        }

        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }

        const data = await res.json();
        if (startEpoch !== epoch || signal.aborted) return snapshot();

        if (!data || data.bound !== true || data.authenticated !== true || !data.binding_id) {
          if (data?.authenticated && data?.scopes) {
            internal.scopes = {
              browser: Boolean(data.scopes.browser),
              device: Boolean(data.scopes.device),
              forensics: Boolean(data.scopes.forensics),
            };
          }
          resetSensitiveBinding('pair_required', data?.message || 'Account-specific activity unavailable. Pairing verification required.');
          internal.pairSupported = Boolean(data?.pair_supported);
          internal.userAuthenticated = Boolean(data?.authenticated);
          if (data?.authenticated && data?.scopes) {
            internal.scopes = {
              browser: false,
              device: Boolean(data.scopes.device),
              forensics: Boolean(data.scopes.forensics),
            };
          }
          emitChange(true);
          return snapshot();
        }

        if (isExpired(data.session_expires_at)) {
          resetSensitiveBinding('pair_required', 'Session expired. Re-pairing required.');
          return snapshot();
        }

        const bindingChanged = internal.bindingId !== data.binding_id;
        if (bindingChanged) {
          epoch += 1;
          closeScopedSocket();
          if (typeof callbacks.onClearSensitive === 'function') {
            callbacks.onClearSensitive();
          }
        }

        internal.bindingId = String(data.binding_id);
        internal.maskedAccount = maskAccountLabel(data.account_label_masked);
        internal.browserName = String(data.browser_name || 'Connected browser');
        internal.pairRef = sanitizeShortRef(data.pair_ref);
        internal.lastHeartbeat = data.last_heartbeat || Date.now();
        internal.lastSync = Date.now();
        internal.sessionExpiresAt = data.session_expires_at || null;
        internal.authenticated = true;
        internal.userAuthenticated = true;
        internal.wsScoped = Boolean(data.ws_scoped);
        internal.scopes = {
          browser: data.scopes?.browser !== false,
          device: data.scopes?.device === true,
          forensics: data.scopes?.forensics !== false,
        };
        internal.pairSupported = Boolean(data.pair_supported);
        internal.unpairSupported = Boolean(data.unpair_supported);
        internal.status = data.state === 'Disconnected'
          ? 'disconnected'
          : (data.liveness === 'reconnecting' ? 'reconnecting' : 'connected');
        internal.statusLabel = STATE_LABELS[internal.status];
        internal.wsScoped = Boolean(data.pipe_scoped || data.ws_scoped);
        internal.reasonMessage = '';

        emitChange(bindingChanged);
        return snapshot();
      } catch (err) {
        if (err?.isStale || err?.name === 'AbortError') return snapshot();
        // Transport disconnected: preserve lastSync only while binding remains authenticated
        closeScopedSocket();
        if (internal.authenticated) {
          internal.status = 'disconnected';
          internal.statusLabel = STATE_LABELS.disconnected;
          internal.reasonMessage = 'Agent disconnected. Updates paused until reconnection.';
          emitChange(false);
        } else {
          resetSensitiveBinding('disconnected', 'Agent disconnected. Waiting for reconnection.');
        }
        return snapshot();
      }
    }

    async function handleMissingScopedContract(startEpoch, signal) {
      try {
        const hRes = await fetchJsonScoped('/health', {}, signal);
        if (startEpoch !== epoch || signal.aborted) return;
        if (hRes.ok) {
          resetSensitiveBinding(
            'transport_only',
            'Account-specific activity unavailable. Pairing verification required.'
          );
          // Transport is reachable; keep lastSync empty because no account is verified
          return;
        }
      } catch (_) {}
      if (startEpoch === epoch && !signal.aborted) {
        resetSensitiveBinding('disconnected', 'Agent disconnected. Waiting for reconnection.');
      }
    }

    async function fetchScopedActivity(limit = 100) {
      if (!internal.authenticated || !internal.bindingId || !internal.scopes.browser) {
        return { authorized: false, events: [], bindingId: null };
      }
      const callEpoch = epoch;
      try {
        const res = await fetchJsonScoped(`/bridge/activity?binding_id=${encodeURIComponent(internal.bindingId)}&limit=${limit}`);
        if (res.status === 401 || res.status === 403) {
          resetSensitiveBinding('pair_required', 'Session authorization revoked. Re-pairing required.');
          return { authorized: false, events: [], bindingId: null };
        }
        if (!res.ok) return { authorized: false, events: [], bindingId: internal.bindingId };
        const data = await res.json();
        if (callEpoch !== epoch) return { authorized: false, events: [], bindingId: null };
        if (data.binding_id && data.binding_id !== internal.bindingId) {
          // Reject response belonging to another binding
          return { authorized: false, events: [], bindingId: null };
        }
        const events = (Array.isArray(data.events) ? data.events : []).filter(ev =>
          !ev.binding_id || ev.binding_id === internal.bindingId
        );
        return { authorized: true, events, bindingId: internal.bindingId };
      } catch (err) {
        if (err?.isStale || err?.name === 'AbortError') return { authorized: false, events: [], stale: true };
        return { authorized: false, events: [], bindingId: internal.bindingId };
      }
    }

    async function unpairCurrentBridge() {
      if (!internal.unpairSupported || !internal.bindingId) return false;
      const targetBinding = internal.bindingId;
      try {
        const res = await fetchJsonScoped('/bridge/unpair', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ binding_id: targetBinding }),
        });
        if (!res.ok) return false;
        resetSensitiveBinding('pair_required', 'Browser unpaired. Pairing verification required.');
        return true;
      } catch (_) {
        return false;
      }
    }

    async function pairCurrentBrowser(params = {}) {
      if (!internal.pairSupported) return null;
      try {
        const res = await fetchJsonScoped('/bridge/pair', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(params),
        });
        if (!res.ok) return null;
        return await res.json();
      } catch (_) {
        return null;
      }
    }

    function destroy() {
      destroyed = true;
      epoch += 1;
      abortPending();
      closeScopedSocket();
    }

    return {
      STATE_LABELS,
      refreshBinding,
      fetchScopedActivity,
      unpairCurrentBridge,
      pairCurrentBrowser,
      getSnapshot: snapshot,
      getEpoch: () => epoch,
      maskAccountLabel,
      sanitizeShortRef,
      destroy,
    };
  }

  window.CryptoVeilBridgeScope = {
    createBridgeScopeController,
    STATE_LABELS,
    maskAccountLabel,
    sanitizeShortRef,
  };
})();
