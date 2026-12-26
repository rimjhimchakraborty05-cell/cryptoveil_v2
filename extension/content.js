/**
 * content.js — CryptoVeil DOM Security Layer & In-Page Risk Overlay.
 *
 * Responsibilities:
 *   1. Displays an accessible, non-intrusive in-page risk overlay card on site navigation:
 *      - Domain, Risk Level (Low, Medium, High, Unknown), explanation, and dashboard link.
 *      - Easy to dismiss; avoids repeated popups on minor DOM changes.
 *   2. Reversible value obfuscation on low-trust sites.
 *   3. Sensitive form input detection (focus / presence notifications without logging secrets).
 *   4. Shadow AI embedded iframe observer.
 */

(function cryptoveil_content() {
  'use strict';

  // Avoid overlaying the local CryptoVeil SOC Dashboard itself
  if (location.hostname === 'app.cryptoveil.local') {
    return;
  }

  // ── Config ──────────────────────────────────────────────────────────────
  const SENSITIVE_TYPES = new Set(['password', 'email', 'tel', 'credit-card']);
  const SENSITIVE_NAMES = /password|passwd|pwd|credit.?card|ccv|cvv|ssn|account|token|secret/i;

  const AI_IFRAME_DOMAINS = [
    'sider.ai','merlin.foyer.work','monica.im','chatgpt.com',
    'claude.ai','perplexity.ai','you.com','phind.com',
    'harpa.ai','openai.com',
  ];

  let trustScore       = 100;
  let maskingActive    = false;
  const realValues     = new WeakMap();
  const hookedInputs   = new WeakSet();

  function sendDomEvent(payload) {
    chrome.runtime.sendMessage({ type: 'cv_dom_event', payload }).catch(() => {});
  }

  // ── In-Page Website Risk & Cookie Notification Presentation ─────────────
  let overlayShownForUrl = '';
  let dismissedForUrl = '';
  let lastNoticeState = null;
  let sharedStackShadow = null;
  let sharedStackContainer = null;

  function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, m => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
  }

  function sanitizeHostOnly(rawDomain) {
    const cleaned = String(rawDomain || location.hostname || '')
      .trim()
      .replace(/^https?:\/\//i, '')
      .split('/')[0]
      .split('?')[0]
      .split('#')[0];
    return cleaned || 'Unknown site';
  }

  function normalizeSameSiteVal(raw) {
    if (raw === null || raw === undefined || raw === '') return 'Unknown';
    const v = String(raw).trim().toLowerCase();
    if (v === 'strict') return 'Strict';
    if (v === 'lax') return 'Lax';
    if (v === 'none' || v === 'no_restriction') return 'None';
    if (v === 'unspecified') return 'Unspecified';
    return 'Unknown';
  }

  function formatCookieSummaryForNotice(cookieData, pageIsHttps) {
    if (!cookieData || typeof cookieData !== 'object') {
      return {
        status: 'Checking',
        scopeText: 'Not available',
        reviewText: 'Not available',
        secureText: 'Not available',
        httpOnlyText: 'Not available',
        sameSiteText: 'Not available',
        reason: 'Cookie metadata has not been reported for this page yet.',
        rows: [],
      };
    }

    const total = Number.isFinite(Number(cookieData.total)) ? Number(cookieData.total) : null;
    const rawList = Array.isArray(cookieData.cookies)
      ? cookieData.cookies
      : (Array.isArray(cookieData.items) ? cookieData.items : null);

    if (total === 0 || (rawList && rawList.length === 0)) {
      return {
        status: 'No matching cookies',
        scopeText: '0',
        reviewText: '0',
        secureText: 'Not applicable (0 cookies)',
        httpOnlyText: 'Not applicable (0 cookies)',
        sameSiteText: 'Not applicable (0 cookies)',
        reason: 'No cookies reported in this site scope.',
        rows: [],
      };
    }

    if (rawList && rawList.length > 0) {
      let needsReview = 0;
      let missSecure = 0;
      let missHttpOnly = 0;
      const ss = { Strict: 0, Lax: 0, None: 0, Unspecified: 0, Unknown: 0 };
      const rows = [];

      rawList.forEach((c, idx) => {
        const ref = (typeof c.ref === 'string' && /^CK-\d+$/i.test(c.ref))
          ? c.ref.toUpperCase()
          : `CK-${String(idx + 1).padStart(2, '0')}`;
        const sec = c.secure === true ? 'Secure' : (c.secure === false ? 'Not Secure' : 'Unknown');
        const httpO = c.httpOnly === true ? 'HttpOnly' : (c.httpOnly === false ? 'JS-accessible' : 'Unknown');
        const sameS = normalizeSameSiteVal(c.sameSite);
        ss[sameS] = (ss[sameS] || 0) + 1;

        const findings = [];
        if (c.secure === false) {
          missSecure += 1;
          findings.push(pageIsHttps ? 'Missing Secure (HTTPS only)' : 'Sent without Secure on HTTP');
        }
        if (c.httpOnly === false) {
          missHttpOnly += 1;
          findings.push('Missing HttpOnly');
        }
        if (sameS === 'None' && c.secure !== true) {
          findings.push('SameSite=None without Secure');
        }
        if (findings.length > 0) needsReview += 1;

        if (idx < 4) {
          rows.push({
            ref,
            secure: sec,
            httpOnly: httpO,
            sameSite: sameS,
            finding: findings.length > 0 ? findings[0] : 'No flags noted',
          });
        }
      });

      const ssSummary = Object.entries(ss)
        .filter(([, n]) => n > 0)
        .map(([k, n]) => `${k}: ${n}`)
        .join(', ');

      return {
        status: 'Local assessment',
        scopeText: String(rawList.length),
        reviewText: String(needsReview),
        secureText: `${missSecure} missing Secure (HTTPS only)`,
        httpOnlyText: `${missHttpOnly} missing HttpOnly`,
        sameSiteText: ssSummary || 'Not available',
        reason: needsReview > 0
          ? `${needsReview} cookie(s) warrant attribute review (missing Secure on auth cookies warrants review; missing HttpOnly on preference cookies is not itself critical).`
          : 'Observed cookies include Secure and HttpOnly attributes.',
        rows,
      };
    }

    // Aggregate-only summary (current background.js shape): do NOT fabricate per-cookie counts.
    const missSec = Number.isFinite(Number(cookieData.missing_secure_count))
      ? String(cookieData.missing_secure_count)
      : 'Not available';
    const missHttp = Number.isFinite(Number(cookieData.missing_httponly_count))
      ? String(cookieData.missing_httponly_count)
      : (Number.isFinite(Number(cookieData.httpOnlyCount)) && total !== null
        ? `${Math.max(0, total - Number(cookieData.httpOnlyCount))} missing HttpOnly`
        : 'Not available');
    const reviewVal = Number.isFinite(Number(cookieData.needs_review_count))
      ? String(cookieData.needs_review_count)
      : 'Not available';
    const ssObj = cookieData.samesite_counts && typeof cookieData.samesite_counts === 'object'
      ? Object.entries(cookieData.samesite_counts).map(([k, v]) => `${k}: ${v}`).join(', ')
      : 'Not available';

    let reason = 'Limited coverage: per-cookie Secure, HttpOnly, and SameSite attributes are not available in this bridge summary.';
    if (Number(cookieData.insecure || 0) > 0 && !pageIsHttps) {
      reason = 'Page uses HTTP; transport lacks HTTPS protection. Per-cookie Secure flags remain Not available.';
    } else if (Number(cookieData.thirdParty || 0) > 0) {
      reason = `${cookieData.thirdParty} non-host-only domain cookie(s) observed in summary; open extension popup for per-cookie inspection.`;
    }

    return {
      status: 'Limited coverage',
      scopeText: total !== null ? String(total) : 'Not available',
      reviewText: reviewVal,
      secureText: missSec === 'Not available' ? 'Not available' : `${missSec} missing Secure (HTTPS only)`,
      httpOnlyText: missHttp,
      sameSiteText: ssObj,
      reason,
      rows: [],
    };
  }

  function ensureOverlayStack() {
    let host = document.getElementById('cryptoveil-overlay-host');
    if (host && host.isConnected && sharedStackContainer) return sharedStackContainer;

    if (host) host.remove();
    host = document.createElement('div');
    host.id = 'cryptoveil-overlay-host';
    host.style.all = 'initial';
    host.style.position = 'fixed';
    host.style.top = '16px';
    host.style.right = '16px';
    host.style.zIndex = '2147483647';
    host.style.pointerEvents = 'none';
    host.style.fontFamily = "'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif";

    sharedStackShadow = host.attachShadow({ mode: 'closed' });
    sharedStackShadow.innerHTML = `
      <style>
        .cv-stack {
          display: flex;
          flex-direction: column;
          gap: 10px;
          width: 336px;
          max-width: calc(100vw - 32px);
          pointer-events: none;
        }
        .cv-card {
          pointer-events: auto;
          background: #FFFFFF;
          border: 1px solid #E2E8F0;
          border-left-width: 4px;
          border-radius: 10px;
          padding: 12px 14px;
          box-shadow: 0 8px 24px rgba(15, 23, 42, 0.14);
          color: #0F172A;
          font-size: 12.5px;
          line-height: 1.45;
          box-sizing: border-box;
        }
        .cv-card.low { border-left-color: #16A34A; }
        .cv-card.medium { border-left-color: #D97706; }
        .cv-card.high { border-left-color: #DC2626; }
        .cv-card.unknown { border-left-color: #64748B; }
        .cv-card.cookie { border-left-color: #0F766E; }
        .cv-head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
          margin-bottom: 8px;
        }
        .cv-brand {
          display: flex;
          align-items: center;
          gap: 6px;
          font-weight: 700;
          font-size: 12.5px;
          color: #0F172A;
        }
        .cv-close {
          background: transparent;
          border: none;
          color: #64748B;
          font-size: 15px;
          cursor: pointer;
          padding: 2px 5px;
          line-height: 1;
          border-radius: 4px;
        }
        .cv-close:hover { background: #F1F5F9; color: #0F172A; }
        .cv-kv {
          display: grid;
          grid-template-columns: auto 1fr;
          gap: 3px 8px;
          font-size: 12px;
          color: #334155;
        }
        .cv-k { font-weight: 600; color: #64748B; }
        .cv-v { font-weight: 600; color: #0F172A; word-break: break-word; }
        .cv-badge {
          display: inline-block;
          padding: 1px 7px;
          border-radius: 5px;
          font-size: 11px;
          font-weight: 700;
        }
        .cv-badge.low { background: #DCFCE7; color: #166534; }
        .cv-badge.medium { background: #FEF3C7; color: #92400E; }
        .cv-badge.high { background: #FEE2E2; color: #991B1B; }
        .cv-badge.unknown { background: #F1F5F9; color: #334155; }
        .cv-section-lbl {
          font-size: 11px;
          font-weight: 700;
          color: #64748B;
          margin-top: 8px;
          margin-bottom: 3px;
        }
        .cv-list {
          margin: 0;
          padding-left: 16px;
          font-size: 11.5px;
          color: #334155;
        }
        .cv-details {
          display: none;
          margin-top: 8px;
          padding-top: 8px;
          border-top: 1px solid #E2E8F0;
          font-size: 11.5px;
          color: #475569;
        }
        .cv-details.open { display: block; }
        .cv-actions {
          display: flex;
          gap: 6px;
          flex-wrap: wrap;
          margin-top: 10px;
        }
        .cv-btn {
          padding: 5px 10px;
          border-radius: 6px;
          border: 1px solid #CBD5E1;
          background: #FFFFFF;
          color: #0F172A;
          font-family: inherit;
          font-size: 11.5px;
          font-weight: 600;
          cursor: pointer;
        }
        .cv-btn:hover { background: #F1F5F9; }
        .cv-btn:focus-visible { outline: 2px solid #0F766E; outline-offset: 1px; }
        .cv-cookie-disclosure {
          margin-top: 8px;
          border: 1px solid #E2E8F0;
          border-radius: 8px;
          background: #F8FAFC;
          padding: 6px 8px;
          font-size: 11px;
          color: #334155;
        }
        .cv-cookie-disclosure summary {
          cursor: pointer;
          font-weight: 600;
          color: #0F172A;
          list-style: none;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 6px;
        }
        .cv-cookie-disclosure summary::-webkit-details-marker { display: none; }
        .cv-cookie-disclosure summary:focus-visible { outline: 2px solid #0F766E; border-radius: 4px; }
        .cv-cookie-body {
          margin-top: 6px;
          padding-top: 6px;
          border-top: 1px solid #E2E8F0;
          display: flex;
          flex-direction: column;
          gap: 4px;
        }
        .cv-ck-grid {
          display: grid;
          grid-template-columns: 92px 1fr;
          gap: 2px 6px;
          font-size: 11px;
        }
        .cv-ck-row {
          display: flex;
          justify-content: space-between;
          gap: 6px;
          font-size: 10.5px;
          padding: 3px 0;
          border-top: 1px dashed #E2E8F0;
          font-variant-numeric: tabular-nums;
        }
        .cv-ck-note {
          font-size: 10.5px;
          color: #475569;
          line-height: 1.35;
        }
      </style>
      <div class="cv-stack" id="cv-stack"></div>
    `;
    sharedStackContainer = sharedStackShadow.getElementById('cv-stack');
    document.documentElement.appendChild(host);
    return sharedStackContainer;
  }

  function renderCookieDisclosureHtml(cookieSummary) {
    const rowsHtml = cookieSummary.rows.length > 0
      ? cookieSummary.rows.map(r => `
          <div class="cv-ck-row">
            <strong>${escapeHtml(r.ref)}</strong>
            <span>${escapeHtml(r.secure)} &middot; ${escapeHtml(r.httpOnly)} &middot; ${escapeHtml(r.sameSite)}</span>
          </div>`).join('')
      : '';
    return `
      <summary>
        <span>Cookie details</span>
        <span style="font-weight:500;color:#475569;">${escapeHtml(cookieSummary.scopeText)} scoped &middot; ${escapeHtml(cookieSummary.reviewText)} review</span>
      </summary>
      <div class="cv-cookie-body">
        <div class="cv-ck-grid">
          <span class="cv-k">Coverage:</span><span>${escapeHtml(cookieSummary.status)}</span>
          <span class="cv-k">In scope:</span><span>${escapeHtml(cookieSummary.scopeText)}</span>
          <span class="cv-k">Needs review:</span><span>${escapeHtml(cookieSummary.reviewText)}</span>
          <span class="cv-k">Secure (HTTPS):</span><span>${escapeHtml(cookieSummary.secureText)}</span>
          <span class="cv-k">HttpOnly:</span><span>${escapeHtml(cookieSummary.httpOnlyText)}</span>
          <span class="cv-k">SameSite:</span><span>${escapeHtml(cookieSummary.sameSiteText)}</span>
        </div>
        ${rowsHtml}
        <div class="cv-ck-note">${escapeHtml(cookieSummary.reason)}</div>
      </div>
    `;
  }

  function renderUnifiedNoticeCard(notice) {
    const stack = ensureOverlayStack();
    const existing = stack.querySelector('#cv-risk-card');
    const prevDetailsOpen = existing ? Boolean(existing.querySelector('#cv-risk-details.open')) : false;
    const prevCookieOpen = existing ? Boolean(existing.querySelector('#cv-cookie-disclosure')?.open) : Boolean(notice.openCookies);
    if (existing) existing.remove();

    const domain = sanitizeHostOnly(notice.domain);
    const riskLevel = notice.riskLevel || 'Unknown';
    const lvlKey = String(riskLevel).toLowerCase();
    const scoreText = (notice.score !== null && notice.score !== undefined) ? `${notice.score}/100` : 'Not available';
    const pageProtoText = notice.isHttps ? 'HTTPS (transport encrypted)' : 'HTTP (no TLS)';

    const items = [pageProtoText];
    if (Array.isArray(notice.reasons) && notice.reasons.length > 0) {
      notice.reasons.slice(0, 2).forEach(r => items.push(r));
    } else if (notice.isHttps) {
      items.push('No configured site risk indicators identified.');
    }

    const extraReasons = Array.isArray(notice.reasons) && notice.reasons.length > 0
      ? notice.reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('')
      : '<li>No elevated hostname entropy, typosquatting, or AI API egress detected.</li>';

    const cookieSummary = formatCookieSummaryForNotice(notice.cookieData, notice.isHttps);

    const card = document.createElement('div');
    card.id = 'cv-risk-card';
    card.className = `cv-card ${lvlKey}`;
    card.setAttribute('role', 'status');
    card.innerHTML = `
      <div class="cv-head">
        <div class="cv-brand">
          <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#0F766E" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          <span>CryptoVeil Security</span>
        </div>
        <button type="button" class="cv-close" aria-label="Dismiss">&times;</button>
      </div>
      <div class="cv-kv">
        <span class="cv-k">Website:</span><span class="cv-v">${escapeHtml(domain)}</span>
        <span class="cv-k">Connection:</span><span class="cv-v">${escapeHtml(notice.isHttps ? 'HTTPS' : 'HTTP')}</span>
        <span class="cv-k">Trust Score:</span><span class="cv-v">${escapeHtml(scoreText)}</span>
        <span class="cv-k">Risk Level:</span><span class="cv-v"><span class="cv-badge ${lvlKey}">${escapeHtml(riskLevel)}</span></span>
      </div>
      <div class="cv-section-lbl">Assessment:</div>
      <ul class="cv-list">${items.map(x => `<li>${escapeHtml(x)}</li>`).join('')}</ul>
      <div class="cv-details${prevDetailsOpen ? ' open' : ''}" id="cv-risk-details">
        <div style="font-weight:600;margin-bottom:3px;">Detection Indicators (higher score is safer):</div>
        <ul class="cv-list">${extraReasons}</ul>
      </div>
      <details class="cv-cookie-disclosure" id="cv-cookie-disclosure"${prevCookieOpen ? ' open' : ''}>
        ${renderCookieDisclosureHtml(cookieSummary)}
      </details>
      <div class="cv-actions">
        <button type="button" class="cv-btn" id="cv-btn-details">${prevDetailsOpen ? 'Hide details' : 'View details'}</button>
        <button type="button" class="cv-btn" id="cv-btn-dismiss">Dismiss</button>
      </div>
    `;

    let expanded = prevDetailsOpen;
    const dismiss = () => {
      dismissedForUrl = notice.key;
      card.remove();
    };
    card.querySelector('.cv-close').addEventListener('click', dismiss);
    card.querySelector('#cv-btn-dismiss').addEventListener('click', dismiss);
    card.querySelector('#cv-btn-details').addEventListener('click', () => {
      expanded = !expanded;
      card.querySelector('#cv-risk-details').classList.toggle('open', expanded);
      card.querySelector('#cv-btn-details').textContent = expanded ? 'Hide details' : 'View details';
    });

    stack.prepend(card);

    if (lvlKey === 'low' && !notice.openCookies) {
      setTimeout(() => {
        const ckOpen = card.querySelector('#cv-cookie-disclosure')?.open;
        if (!expanded && !ckOpen && card.parentNode) card.remove();
      }, 12000);
    }
  }

  function showRiskNotification(domain, riskLevel, score, reasons, isHttps) {
    const cleanDomain = sanitizeHostOnly(domain);
    const currentKey = `${cleanDomain}:${location.pathname}`;
    if (dismissedForUrl === currentKey) return;
    if (overlayShownForUrl === currentKey && lastNoticeState && lastNoticeState.key === currentKey && lastNoticeState.siteShown) {
      return;
    }
    overlayShownForUrl = currentKey;
    const existingCookies = (lastNoticeState && lastNoticeState.key === currentKey) ? lastNoticeState.cookieData : null;
    lastNoticeState = {
      key: currentKey,
      domain: cleanDomain,
      riskLevel,
      score,
      reasons,
      isHttps: Boolean(isHttps),
      cookieData: existingCookies,
      siteShown: true,
      openCookies: false,
    };
    renderUnifiedNoticeCard(lastNoticeState);
  }

  function showCookiePopup(cookieData) {
    const cleanDomain = sanitizeHostOnly(cookieData?.domain || location.hostname);
    const currentKey = `${cleanDomain}:${location.pathname}`;
    if (dismissedForUrl === currentKey) return;

    const stack = ensureOverlayStack();
    const existing = stack.querySelector('#cv-risk-card');
    if (lastNoticeState && lastNoticeState.key === currentKey) {
      lastNoticeState.cookieData = cookieData;
      if (existing) {
        const disclosure = existing.querySelector('#cv-cookie-disclosure');
        if (disclosure) {
          disclosure.innerHTML = renderCookieDisclosureHtml(formatCookieSummaryForNotice(cookieData, lastNoticeState.isHttps));
          return;
        }
      }
    }

    const pageIsHttps = Boolean(cookieData?.isHttps ?? (location.protocol === 'https:'));
    lastNoticeState = {
      key: currentKey,
      domain: cleanDomain,
      riskLevel: cookieData?.riskLevel || 'Unknown',
      score: null,
      reasons: [],
      isHttps: pageIsHttps,
      cookieData,
      siteShown: false,
      openCookies: false,
    };
    renderUnifiedNoticeCard(lastNoticeState);
  }

  // ── Sensitive Field Detection & Obfuscation ───────────────────────────
  function isSensitive(el) {
    if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return false;
    if (SENSITIVE_TYPES.has(el.type)) return true;
    if (el.name && SENSITIVE_NAMES.test(el.name)) return true;
    if (el.id && SENSITIVE_NAMES.test(el.id)) return true;
    if (el.autocomplete && SENSITIVE_NAMES.test(el.autocomplete)) return true;
    return false;
  }

  function hookInput(el) {
    if (hookedInputs.has(el)) return;
    hookedInputs.add(el);
    realValues.set(el, el.value);

    const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')
                    || Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
    const origGetter = descriptor?.get;
    const origSetter = descriptor?.set;

    Object.defineProperty(el, 'value', {
      get() {
        const caller = new Error().stack || '';
        if (caller.includes('submit') || caller.includes('onsubmit')) {
          return realValues.get(el) ?? origGetter?.call(el) ?? '';
        }
        const real = realValues.get(el) ?? origGetter?.call(el) ?? '';
        if (!real) return real;
        sendDomEvent({ type: 'obfuscation_triggered', fieldName: el.name || el.id || 'field' });
        return `cv_tok_${btoa(el.name || 'field').slice(0, 8)}`;
      },
      set(v) {
        realValues.set(el, v);
        origSetter?.call(el, maskingActive ? '•'.repeat(v.length) : v);
      },
      configurable: true,
    });

    el.addEventListener('focus', () => {
      sendDomEvent({ type: 'sensitive_field_used', fieldName: el.name || el.id || 'unnamed_field' });
    }, { once: true });
  }

  function applyMasking(el) {
    if (!isSensitive(el)) return;
    const real = el.value;
    realValues.set(el, real);
    el.value = '•'.repeat(real.length);
  }

  function enableMasking() {
    maskingActive = true;
    document.querySelectorAll('input, textarea').forEach(el => {
      if (isSensitive(el)) applyMasking(el);
    });
    sendDomEvent({ type: 'masking_activated', hostname: location.hostname });
  }

  // ── Shadow AI DOM Monitor ─────────────────────────────────────────────
  function checkIframe(el) {
    if (!(el instanceof HTMLIFrameElement)) return;
    const src = el.src || el.getAttribute('src') || '';
    let hostname = '';
    try { hostname = new URL(src).hostname; } catch(_) { return; }
    if (AI_IFRAME_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d))) {
      sendDomEvent({ type: 'shadow_ai_iframe', aiDomain: hostname });
    }
  }

  const mo = new MutationObserver(mutations => {
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.nodeType !== 1) continue;
        checkIframe(node);
        if (isSensitive(node)) hookInput(node);
        node.querySelectorAll?.('iframe, input, textarea')
            .forEach(el => { checkIframe(el); if (isSensitive(el)) hookInput(el); });
      }
    }
  });
  mo.observe(document.documentElement, { childList: true, subtree: true });

  document.querySelectorAll('input, textarea').forEach(el => {
    if (isSensitive(el)) hookInput(el);
  });

  // ── Extension Messages ────────────────────────────────────────────────
  chrome.runtime.onMessage.addListener(msg => {
    if (msg.type === 'cv_site_assessment') {
      const mode = msg.notification_mode || 'always';
      const riskLevel = msg.riskLevel || 'Low';

      let shouldShow = false;
      if (mode === 'always') {
        shouldShow = true;
      } else if (mode === 'suspicious_only') {
        shouldShow = (riskLevel === 'Medium' || riskLevel === 'High');
      } else if (mode === 'popup_only') {
        shouldShow = false;
      }

      if (shouldShow) {
        showRiskNotification(
          msg.domain,
          riskLevel,
          msg.score || 100,
          msg.reasons || [],
          Boolean(msg.isHttps)
        );
      }

      trustScore = msg.score || 100;
      if (trustScore < 50 && !maskingActive) enableMasking();
    } else if (msg.type === 'cv_cookie_popup') {
      const mode = msg.notification_mode || 'always';
      const hasRisk = (msg.insecure || 0) > 0 || (msg.thirdParty || 0) > 0 || (msg.needs_review_count || 0) > 0;
      if (mode === 'always' || (mode === 'suspicious_only' && hasRisk)) {
        showCookiePopup(msg);
      } else if (lastNoticeState && lastNoticeState.key === `${sanitizeHostOnly(msg.domain || location.hostname)}:${location.pathname}`) {
        // Still enrich the already visible risk card's inline disclosure without popping a new card.
        showCookiePopup(msg);
      }
    } else if (msg.type === 'cv_trust_update') {
      trustScore = msg.score;
      if (trustScore < 50 && !maskingActive) enableMasking();
    }
  });

})();
