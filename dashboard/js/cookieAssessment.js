/**
 * cookieAssessment.js — Shared Current-Site Cookie Security Assessment Normalizer & Renderer
 *
 * Enforces:
 *   - Displays only verified, non-sensitive cookie metadata (never values, session IDs, or raw sensitive names).
 *   - Distinguishes local browser assessment from agent synchronization.
 *   - Uses standard terminology: Secure (HTTPS only), HttpOnly, SameSite (Strict|Lax|None|Unspecified|Unknown).
 *   - Never fabricates "Pass", "0", or "Safe" for missing fields (displays "Not available").
 *   - Counts each cookie at most once in the "Needing review" total even if it has multiple findings.
 */
'use strict';

(() => {
  const ASSESSMENT_STATUSES = [
    'Checking',
    'No matching cookies',
    'Limited coverage',
    'Permission required',
    'Unsupported page',
    'Stale',
    'Disconnected',
  ];

  function escapeHtml(str) {
    return String(str ?? '').replace(/[&<>"']/g, ch => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[ch]));
  }

  function sanitizeDomainOnly(raw) {
    const s = String(raw || '').trim();
    if (!s) return 'Not available';
    try {
      if (s.includes('://')) return new URL(s).hostname || 'Not available';
    } catch (_) {}
    // Strip path, query, or fragment if accidentally attached
    return s.split(/[/?#]/)[0] || 'Not available';
  }

  function sanitizePathScope(rawPath) {
    if (rawPath === null || rawPath === undefined || rawPath === '') return 'Not available';
    const noQuery = String(rawPath).split(/[?#]/)[0];
    return noQuery || '/';
  }

  function normalizeSameSite(raw) {
    if (raw === null || raw === undefined || raw === '') return 'Not available';
    const s = String(raw).toLowerCase().trim();
    if (s === 'strict') return 'Strict';
    if (s === 'lax') return 'Lax';
    if (s === 'no_restriction' || s === 'none') return 'None';
    if (s === 'unspecified') return 'Unspecified';
    if (s === 'unknown') return 'Unknown';
    return 'Unknown';
  }

  function evaluateCookieRow(item, index, pageIsHttps) {
    const opaqueRef = item.opaque_ref || item.ref || `CK-${String(index + 1).padStart(2, '0')}`;
    const hasSecure = typeof item.secure === 'boolean';
    const hasHttpOnly = typeof item.httpOnly === 'boolean' || typeof item.http_only === 'boolean';
    const secureVal = hasSecure ? item.secure : null;
    const httpOnlyVal = typeof item.httpOnly === 'boolean'
      ? item.httpOnly
      : (typeof item.http_only === 'boolean' ? item.http_only : null);
    const sameSite = normalizeSameSite(item.sameSite ?? item.same_site);

    const hostOnly = typeof item.hostOnly === 'boolean'
      ? (item.hostOnly ? 'Host-only' : 'Domain')
      : (typeof item.host_only === 'boolean' ? (item.host_only ? 'Host-only' : 'Domain') : 'Not available');

    const pathScope = sanitizePathScope(item.path ?? item.path_scope);
    const isSession = typeof item.session === 'boolean'
      ? item.session
      : (typeof item.is_session === 'boolean' ? item.is_session : null);
    const lifetime = isSession === true
      ? 'Session (lifetime does not prove login purpose)'
      : isSession === false ? 'Persistent' : 'Not available';

    let expiration = 'Not available';
    if (isSession === true) {
      expiration = 'Session';
    } else if (item.expirationDate || item.expires_at) {
      const exp = item.expirationDate || item.expires_at;
      const d = typeof exp === 'number' ? new Date(exp > 1e12 ? exp : exp * 1000) : new Date(exp);
      expiration = Number.isNaN(d.getTime()) ? 'Not available' : d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    }

    const partitioned = typeof item.partitioned === 'boolean'
      ? (item.partitioned ? 'Yes' : 'No')
      : (item.partitionKey || item.partition_key ? 'Yes' : 'Not available');

    const prefixCheck = item.prefix_check || item.prefixStatus || 'Not available';

    // Determine findings strictly from factual attributes
    const findings = [];
    const purpose = String(item.purpose_hint || item.category || '').toLowerCase();
    const isKnownAuth = purpose === 'authentication' || purpose === 'auth' || item.is_known_auth === true;
    const isPreference = purpose === 'preference';

    if (secureVal === false) {
      findings.push({
        label: isKnownAuth ? 'Missing Secure on auth cookie' : 'Missing Secure (HTTPS only)',
        severity: isKnownAuth ? 'high' : 'medium',
        reason: isKnownAuth
          ? 'Missing Secure (HTTPS only) on a known authentication cookie warrants review.'
          : 'Secure (HTTPS only) is disabled; cookie may be sent over unencrypted HTTP (subject to browser exceptions).',
        impact: 'Unencrypted HTTP requests or downgrade paths may expose this cookie in transit.',
        action: 'Set the Secure attribute if the cookie is intended strictly for HTTPS transport.',
      });
    } else if (pageIsHttps === false && secureVal === null) {
      findings.push({
        label: 'Unencrypted HTTP page',
        severity: 'medium',
        reason: 'Page loaded over HTTP; transport security does not protect cookies on this page.',
        impact: 'Traffic on unencrypted HTTP can be observed on the network path.',
        action: 'Serve the site over HTTPS and apply Secure (HTTPS only) to sensitive cookies.',
      });
    }

    if (httpOnlyVal === false && !isPreference) {
      findings.push({
        label: isKnownAuth ? 'Missing HttpOnly on auth cookie' : 'Accessible to page scripts',
        severity: isKnownAuth ? 'medium' : 'info',
        reason: 'HttpOnly is not set; client-side JavaScript can read this cookie.',
        impact: 'If an XSS issue occurs on the origin, script-accessible cookies may be read.',
        action: isKnownAuth
          ? 'Enable HttpOnly on authentication cookies that do not require JavaScript access.'
          : 'Evaluate whether script access is intentional; preference cookies often omit HttpOnly.',
      });
    } else if (httpOnlyVal === false && isPreference) {
      findings.push({
        label: 'Preference cookie without HttpOnly',
        severity: 'info',
        reason: 'Missing HttpOnly on a preference cookie is informational and not by itself a critical incident.',
        impact: 'Page scripts can read/write UI preference state.',
        action: 'No action required unless this cookie stores sensitive state.',
      });
    }

    if (sameSite === 'None' && secureVal !== true) {
      findings.push({
        label: 'SameSite=None without Secure',
        severity: 'high',
        reason: 'SameSite=None permits cross-site requests and modern browsers require Secure (HTTPS only).',
        impact: 'Browsers typically reject or restrict SameSite=None cookies lacking Secure.',
        action: 'Pair SameSite=None with Secure, or restrict to SameSite=Lax/Strict.',
      });
    } else if (sameSite === 'None') {
      findings.push({
        label: 'Cross-site allowed (SameSite=None)',
        severity: 'info',
        reason: 'SameSite=None permits cross-site use; this attribute alone does not establish third-party tracking.',
        impact: 'Cookie may accompany cross-site requests when third-party cookie rules permit.',
        action: 'Confirm cross-site transmission is intended (e.g., embedded SSO/federation).',
      });
    } else if (sameSite === 'Unspecified') {
      findings.push({
        label: 'SameSite Unspecified',
        severity: 'info',
        reason: 'SameSite is Unspecified (distinct from None); browser default handling applies (commonly Lax-like).',
        impact: 'Behavior may vary slightly across browser engines and legacy exceptions.',
        action: 'Explicitly declare SameSite=Lax or Strict for predictable behavior.',
      });
    }

    // Determine whether this cookie counts toward the deduplicated "Needing review" total
    const needsReview = item.needs_review === true || findings.some(f => f.severity === 'high' || f.severity === 'medium');
    const primaryFinding = item.finding || findings[0] || null;

    return {
      opaqueRef,
      secureText: secureVal === true ? 'Yes' : secureVal === false ? 'No' : 'Not available',
      secureRaw: secureVal,
      httpOnlyText: httpOnlyVal === true ? 'Yes' : httpOnlyVal === false ? 'No' : 'Not available',
      httpOnlyRaw: httpOnlyVal,
      sameSite,
      findingLabel: primaryFinding ? primaryFinding.label : (secureVal === null && httpOnlyVal === null ? 'Not available' : 'No review flags'),
      findingTone: needsReview ? (findings.some(f => f.severity === 'high') ? 'critical' : 'warn') : (findings.length ? 'info' : 'neutral'),
      needsReview,
      hostOnly,
      pathScope,
      lifetime,
      expiration,
      partitioned,
      prefixCheck,
      reason: item.reason || primaryFinding?.reason || 'No security finding recorded for available attributes.',
      impact: item.potential_impact || primaryFinding?.impact || 'No specific impact identified from available attributes.',
      action: item.recommended_action || primaryFinding?.action || 'No changes indicated from available metadata.',
    };
  }

  /**
   * Normalizes raw telemetry (from extension popup, content message, or Phase 2 scoped event)
   * strictly without synthesizing missing data.
   */
  function normalizeCookieAssessment(raw, options = {}) {
    if (!raw || typeof raw !== 'object') {
      return {
        status: options.defaultStatus || 'Checking',
        agentSyncStatus: options.agentSyncStatus || 'Not verified',
        domain: sanitizeDomainOnly(options.domain),
        pageHttpsText: 'Not available',
        monitoredContext: options.monitoredContext || 'Not available',
        assessedAtText: 'Not available',
        totalCookies: null,
        needingReview: null,
        primaryReason: options.emptyReason || 'Waiting for current-site cookie assessment.',
        missingSecureCount: null,
        missingHttpOnlyCount: null,
        sameSiteCounts: null,
        rows: [],
      };
    }

    const domain = sanitizeDomainOnly(raw.domain || raw.hostname || options.domain);
    const pageHttps = typeof raw.page_is_https === 'boolean'
      ? raw.page_is_https
      : (typeof raw.isHttps === 'boolean'
        ? raw.isHttps
        : (typeof raw.detail?.page_is_https === 'boolean'
          ? raw.detail.page_is_https
          : (typeof raw.detail?.isHttps === 'boolean' ? raw.detail.isHttps : null)));
    const pageHttpsText = pageHttps === true ? 'HTTPS' : pageHttps === false ? 'HTTP (unencrypted)' : 'Not available';
    const monitoredContext = raw.monitored_context || raw.detail?.monitored_context || options.monitoredContext || 'Not available';

    const tsRaw = raw.assessed_at ?? raw.timestamp ?? raw.detail?.assessed_at ?? options.assessedAt;
    let assessedAtText = 'Not available';
    if (tsRaw !== undefined && tsRaw !== null) {
      const d = typeof tsRaw === 'number' ? new Date(tsRaw > 1e12 ? tsRaw : tsRaw * 1000) : new Date(tsRaw);
      if (!Number.isNaN(d.getTime())) assessedAtText = d.toLocaleTimeString();
    }

    const detail = raw.detail && typeof raw.detail === 'object' ? raw.detail : raw;
    const rawItems = Array.isArray(detail.cookies) ? detail.cookies : (Array.isArray(detail.items) ? detail.items : null);
    const totalCookies = typeof detail.total === 'number'
      ? detail.total
      : (rawItems ? rawItems.length : null);

    const rows = rawItems
      ? rawItems.map((item, i) => evaluateCookieRow(item, i, pageHttps))
      : [];

    // Compute exact deduplicated counts ONLY when backed by real fields
    let needingReview = typeof detail.needs_review_count === 'number' ? detail.needs_review_count : null;
    let missingSecureCount = typeof detail.missing_secure_count === 'number' ? detail.missing_secure_count : null;
    let missingHttpOnlyCount = typeof detail.missing_httponly_count === 'number' ? detail.missing_httponly_count : null;
    let sameSiteCounts = detail.samesite_counts && typeof detail.samesite_counts === 'object' ? detail.samesite_counts : null;

    if (rows.length > 0) {
      // Count each cookie once even with multiple findings
      needingReview = rows.filter(r => r.needsReview).length;
      if (rows.every(r => r.secureRaw !== null)) {
        missingSecureCount = rows.filter(r => r.secureRaw === false).length;
      }
      if (rows.every(r => r.httpOnlyRaw !== null)) {
        missingHttpOnlyCount = rows.filter(r => r.httpOnlyRaw === false).length;
      }
      const ss = { Strict: 0, Lax: 0, None: 0, Unspecified: 0, Unknown: 0 };
      let hasAnySs = false;
      for (const r of rows) {
        if (r.sameSite in ss) {
          ss[r.sameSite]++;
          hasAnySs = true;
        }
      }
      if (hasAnySs) sameSiteCounts = ss;
    } else if (typeof totalCookies === 'number' && typeof detail.httpOnlyCount === 'number') {
      missingHttpOnlyCount = Math.max(0, totalCookies - detail.httpOnlyCount);
    }

    // Status resolution (honest state semantics)
    let status = options.forceStatus || detail.coverage || detail.assessment_status || 'Limited coverage';
    if (!options.forceStatus && !detail.coverage && !detail.assessment_status) {
      if (raw.permission_denied) status = 'Permission required';
      else if (raw.unsupported_page) status = 'Unsupported page';
      else if (totalCookies === 0) status = 'No matching cookies';
      else if (rows.length > 0 && sameSiteCounts && missingSecureCount !== null && missingHttpOnlyCount !== null) {
        status = 'Verified local coverage';
      } else {
        status = 'Limited coverage';
      }
    }

    let primaryReason = raw.primary_reason || detail.primary_reason || '';
    if (!primaryReason) {
      const flaggedRow = rows.find(r => r.needsReview);
      if (flaggedRow) {
        primaryReason = flaggedRow.reason;
      } else if (totalCookies === 0) {
        primaryReason = 'No cookies present in the current site scope.';
      } else if (pageHttps === false && typeof totalCookies === 'number' && totalCookies > 0) {
        primaryReason = 'Current page is served over unencrypted HTTP; cookies in scope lack transport protection.';
      } else if (typeof detail.insecure === 'number' && detail.insecure > 0) {
        primaryReason = 'One or more cookies in scope lack Secure (HTTPS only) or transport protection.';
      } else if (rows.length === 0 && typeof totalCookies === 'number') {
        primaryReason = 'Summary counts observed locally; per-cookie Secure/HttpOnly/SameSite breakdown not available in current telemetry.';
      } else {
        primaryReason = 'No review findings identified across inspected cookie attributes.';
      }
    }

    return {
      status,
      agentSyncStatus: options.agentSyncStatus || 'Not available',
      domain,
      pageHttpsText,
      monitoredContext,
      assessedAtText,
      totalCookies,
      needingReview,
      primaryReason,
      missingSecureCount,
      missingHttpOnlyCount,
      sameSiteCounts,
      rows,
    };
  }

  function toneForAssessmentStatus(st) {
    if (st === 'Verified local coverage' || st === 'No matching cookies') return 'ok';
    if (st === 'Limited coverage' || st === 'Stale' || st === 'Checking') return 'warn';
    if (st === 'Permission required' || st === 'Disconnected') return 'critical';
    return 'neutral';
  }

  function formatNumOrNA(val) {
    return (typeof val === 'number' && !Number.isNaN(val)) ? String(val) : 'Not available';
  }

  function formatSameSiteSummary(ss) {
    if (!ss || typeof ss !== 'object') return 'Not available';
    return `Strict: ${ss.Strict ?? 'N/A'} · Lax: ${ss.Lax ?? 'N/A'} · None: ${ss.None ?? 'N/A'} · Unspecified: ${ss.Unspecified ?? 'N/A'} · Unknown: ${ss.Unknown ?? 'N/A'}`;
  }

  /**
   * Renders the shared compact cookie layout inside Dashboard > Browser Security > Cookie Security.
   */
  function renderDashboardCookieAssessment(container, model) {
    if (!container) return;
    const statusTone = toneForAssessmentStatus(model.status);

    const rowsHtml = model.rows.length === 0
      ? `<tr><td colspan="5" class="empty-cell">${
          model.status === 'No matching cookies'
            ? 'No matching cookies in this site scope.'
            : 'Per-cookie inspection list not available under current telemetry contract (cookie values are never collected).'
        }</td></tr>`
      : model.rows.map((r, i) => `
          <tr class="ck-main-row">
            <td class="mono"><strong>${escapeHtml(r.opaqueRef)}</strong></td>
            <td>${escapeHtml(r.secureText)}</td>
            <td>${escapeHtml(r.httpOnlyText)}</td>
            <td>${escapeHtml(r.sameSite)}</td>
            <td>
              <span class="badge ${escapeHtml(r.findingTone)}">${escapeHtml(r.findingLabel)}</span>
            </td>
          </tr>
          <tr class="ck-detail-row">
            <td colspan="5">
              <details class="ck-row-details">
                <summary>Attribute details for ${escapeHtml(r.opaqueRef)}</summary>
                <div class="ck-detail-grid">
                  <div><span class="kv-k">Scope</span><div>${escapeHtml(r.hostOnly)}</div></div>
                  <div><span class="kv-k">Path scope</span><code>${escapeHtml(r.pathScope)}</code></div>
                  <div><span class="kv-k">Lifetime</span><div>${escapeHtml(r.lifetime)}</div></div>
                  <div><span class="kv-k">Expiration</span><div>${escapeHtml(r.expiration)}</div></div>
                  <div><span class="kv-k">Partitioned</span><div>${escapeHtml(r.partitioned)}</div></div>
                  <div><span class="kv-k">Prefix check</span><div>${escapeHtml(r.prefixCheck)}</div></div>
                </div>
                <div class="ck-detail-notes">
                  <div><strong>Reason:</strong> ${escapeHtml(r.reason)}</div>
                  <div><strong>Potential impact:</strong> ${escapeHtml(r.impact)}</div>
                  <div><strong>Recommended action:</strong> ${escapeHtml(r.action)}</div>
                </div>
              </details>
            </td>
          </tr>
        `).join('');

    container.innerHTML = `
      <div class="ck-layout">
        <!-- 1. Site Header -->
        <div class="ck-site-header">
          <div class="ck-site-main">
            <div class="ck-domain-line">
              <strong class="ck-domain">${escapeHtml(model.domain)}</strong>
              <span class="badge ${model.pageHttpsText === 'HTTPS' ? 'ok' : model.pageHttpsText.startsWith('HTTP') ? 'warn' : 'neutral'}">${escapeHtml(model.pageHttpsText)}</span>
            </div>
            <div class="muted-sm">
              Context: ${escapeHtml(model.monitoredContext)} · Assessed: ${escapeHtml(model.assessedAtText)}
            </div>
          </div>
          <div class="ck-status-pair">
            <div class="muted-sm">Local assessment: <span class="badge ${statusTone}">${escapeHtml(model.status)}</span></div>
            <div class="muted-sm">Agent sync: <span class="badge neutral">${escapeHtml(model.agentSyncStatus)}</span></div>
          </div>
        </div>

        <!-- 2. Summary -->
        <div class="ck-summary-card">
          <div class="ck-summary-kpis">
            <div class="ck-kpi">
              <span class="kv-k">Cookies in scope</span>
              <strong>${escapeHtml(formatNumOrNA(model.totalCookies))}</strong>
            </div>
            <div class="ck-kpi">
              <span class="kv-k">Needing review</span>
              <strong>${escapeHtml(formatNumOrNA(model.needingReview))}</strong>
            </div>
          </div>
          <div class="ck-primary-reason">
            <strong>Primary finding:</strong> ${escapeHtml(model.primaryReason)}
          </div>
          <details class="ck-attr-breakdown">
            <summary>Expanded attribute breakdown (Secure, HttpOnly, SameSite)</summary>
            <div class="ck-attr-grid">
              <div><span class="kv-k">Missing Secure (HTTPS only)</span><strong>${escapeHtml(formatNumOrNA(model.missingSecureCount))}</strong></div>
              <div><span class="kv-k">Missing HttpOnly</span><strong>${escapeHtml(formatNumOrNA(model.missingHttpOnlyCount))}</strong></div>
              <div><span class="kv-k">SameSite distribution</span><span>${escapeHtml(formatSameSiteSummary(model.sameSiteCounts))}</span></div>
            </div>
            <p class="muted-sm" style="margin-top:8px;">
              Secure (HTTPS only) restricts transport subject to browser exceptions. HttpOnly restricts JavaScript access. SameSite=None allows cross-site transmission; Unspecified is distinct from None. Page HTTPS, cookie attributes, request context, and malicious activity are evaluated separately.
            </p>
          </details>
        </div>

        <!-- 3. Expandable Inspection List -->
        <div class="table-wrap" style="margin-top:12px;">
          <table class="data-table ck-table">
            <thead>
              <tr>
                <th>Cookie Ref</th>
                <th>Secure (HTTPS only)</th>
                <th>HttpOnly</th>
                <th>SameSite</th>
                <th>Finding</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  window.CryptoVeilCookieUI = {
    ASSESSMENT_STATUSES,
    normalizeCookieAssessment,
    renderDashboardCookieAssessment,
    sanitizeDomainOnly,
    normalizeSameSite,
    toneForAssessmentStatus,
    formatNumOrNA,
    formatSameSiteSummary,
  };
})();
