/**
 * merklePath.js — Interactive RFC 6962 Merkle Evidence Path Module
 *
 * Implements exact parity with agent/forensics/merkle_tree.py & audit_logger.py:
 *   - Leaf hash: SHA-256(0x00 || hexToBytes(recordHashHex))
 *   - Node hash: SHA-256(0x01 || leftBytes || rightBytes)
 *   - Split rule: k = largestPowerOfTwoLessThan(size) (no leaf duplication on uneven trees)
 *   - Independent Web Crypto verification + optional backend /api/forensics/verify_proof check
 *   - Strict fail-closed labeling: Record hash != File SHA-256 unless explicitly verified
 */
'use strict';

(() => {
  const LEAF_PREFIX = 0x00;
  const NODE_PREFIX = 0x01;

  function escapeHtml(str) {
    return String(str ?? '').replace(/[&<>"']/g, ch => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[ch]));
  }

  function hexToBytes(hex) {
    const clean = String(hex || '').trim().toLowerCase();
    if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
      throw new Error('Invalid hexadecimal hash input');
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  }

  function abbrevHash(hex, head = 7, tail = 5) {
    const s = String(hex || '').trim();
    if (!s) return '—';
    if (s.length <= head + tail + 3) return s;
    return `${s.slice(0, head)}...${s.slice(-tail)}`;
  }

  function basenameOnly(pathStr) {
    const s = String(pathStr || '').trim();
    if (!s) return '';
    const parts = s.split(/[/\\]/).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : s;
  }

  function largestPowerOfTwoLessThan(n) {
    let k = 1;
    while (k * 2 < n) k *= 2;
    return k;
  }

  async function sha256Bytes(bytes) {
    const buf = await crypto.subtle.digest('SHA-256', bytes);
    return new Uint8Array(buf);
  }

  async function computeLeafHash(recordHashHex) {
    const recBytes = hexToBytes(recordHashHex);
    const buf = new Uint8Array(1 + recBytes.length);
    buf[0] = LEAF_PREFIX;
    buf.set(recBytes, 1);
    return sha256Bytes(buf);
  }

  async function computeNodeHash(leftBytes, rightBytes) {
    const buf = new Uint8Array(1 + leftBytes.length + rightBytes.length);
    buf[0] = NODE_PREFIX;
    buf.set(leftBytes, 1);
    buf.set(rightBytes, 1 + leftBytes.length);
    return sha256Bytes(buf);
  }

  /**
   * Reconstructs exact RFC 6962 bottom-up proof levels matching merkle_tree.py `_rebuild_root`.
   * Remember: backend `audit_path` stores inner sibling first, top-most sibling last.
   */
  async function reconstructPath(leafDataHex, leafIndex, treeSize, auditPathHex) {
    const idx = Number(leafIndex);
    const size = Number(treeSize);
    const pathList = Array.isArray(auditPathHex) ? auditPathHex : [];

    if (!Number.isInteger(size) || size < 1 || !Number.isInteger(idx) || idx < 0 || idx >= size) {
      throw new Error('Out-of-bounds leaf index or tree size');
    }

    const leafBytes = await computeLeafHash(leafDataHex);
    const leafHashHex = bytesToHex(leafBytes);

    if (size === 1) {
      if (pathList.length !== 0) throw new Error('One-leaf tree must have an empty audit path');
      return {
        leafHashHex,
        levels: [],
        computedRootHex: leafHashHex,
      };
    }

    // Collect recursion split frames top-down consuming path from end inward
    const frames = [];
    let curSize = size;
    let curIdx = idx;
    let pathCursor = pathList.length - 1;

    while (curSize > 1) {
      if (pathCursor < 0) throw new Error('Audit path too short for tree size');
      const k = largestPowerOfTwoLessThan(curSize);
      const isLeft = curIdx < k;
      const siblingHex = String(pathList[pathCursor] || '').toLowerCase();
      frames.push({
        size: curSize,
        k,
        isLeft,
        siblingHex,
      });
      if (isLeft) {
        curSize = k;
      } else {
        curIdx = curIdx - k;
        curSize = curSize - k;
      }
      pathCursor -= 1;
    }
    if (pathCursor !== -1) throw new Error('Audit path contains unexpected extra entries');

    // Walk frames bottom-up (innermost frame first)
    const levels = [];
    let runningBytes = leafBytes;
    const bottomUpFrames = frames.slice().reverse();

    for (let i = 0; i < bottomUpFrames.length; i++) {
      const fr = bottomUpFrames[i];
      const sibBytes = hexToBytes(fr.siblingHex);
      runningBytes = fr.isLeft
        ? await computeNodeHash(runningBytes, sibBytes)
        : await computeNodeHash(sibBytes, runningBytes);

      levels.push({
        step: i + 1,
        isLeft: fr.isLeft,
        siblingHex: fr.siblingHex,
        siblingLabel: i === 0 ? 'Sibling leaf' : 'Sibling subtree',
        nodeHashHex: bytesToHex(runningBytes),
        nodeLabel: i === bottomUpFrames.length - 1 ? 'Checkpoint root' : `Parent hash${bottomUpFrames.length > 2 ? ` #${i + 1}` : ''}`,
        splitInfo: `${fr.k} / ${fr.size - fr.k}`,
      });
    }

    return {
      leafHashHex,
      levels,
      computedRootHex: bytesToHex(runningBytes),
    };
  }

  function deriveEventDisplay(ev, chainEntry = null) {
    const src = String(ev?.source || chainEntry?.source || '').toLowerCase();
    const topic = String(ev?.topic || chainEntry?.topic || ev?.event_type || '');
    const data = ev?.evidence || ev?.data || chainEntry?.data || {};
    const filePath = ev?.file_path || data?.file_path || '';
    const hostname = ev?.hostname || data?.hostname || '';
    const seq = ev?.seq !== undefined && ev?.seq !== null
      ? ev.seq
      : (chainEntry?.seq !== undefined && chainEntry?.seq !== null ? chainEntry.seq : null);

    let scopeTag = 'Device evidence';
    let chipLabel = '';
    let title = '';
    let action = '';

    const isBrowser = src === 'browser' || topic.startsWith('browser');
    if (isBrowser) {
      scopeTag = 'Browser evidence';
      const domain = hostname || 'Authorized site';
      const kind = String(ev?.event_kind || 'site_visit').replace(/_/g, ' ');
      chipLabel = domain;
      action = kind.charAt(0).toUpperCase() + kind.slice(1);
      title = `${domain} · ${action}`;
    } else if (filePath) {
      const base = basenameOnly(filePath);
      const kind = String(ev?.event_kind || 'Modified');
      action = kind.charAt(0).toUpperCase() + kind.slice(1);
      chipLabel = base;
      title = `${base} · ${action}`;
    } else if (topic.includes('process')) {
      const pname = ev?.process_name || ev?.name || data?.exe ? basenameOnly(ev?.process_name || ev?.name || data?.exe) : 'Process event';
      chipLabel = pname;
      action = topic.includes('terminated') ? 'Terminated' : 'Observed';
      title = `${pname} · ${action}`;
    } else {
      chipLabel = topic.split('.').pop() || 'Record';
      action = seq !== null ? `Record #${seq}` : 'Observation';
      title = `${ev?.mitre_name || topic || 'Audit observation'}`;
    }

    const tz = ev?.timezone_name || Intl.DateTimeFormat().resolvedOptions().timeZone || 'Local';
    const tsRaw = ev?.timestamp ?? chainEntry?.timestamp;
    let timeText = 'Timestamp unavailable';
    if (tsRaw !== undefined && tsRaw !== null) {
      const d = typeof tsRaw === 'number' ? new Date(tsRaw > 1e12 ? tsRaw : tsRaw * 1000) : new Date(tsRaw);
      if (!Number.isNaN(d.getTime())) {
        timeText = `${d.toLocaleTimeString()} ${tz}`;
      }
    }

    const fileSha256 = ev?.file_sha256 || data?.file_sha256 || null;
    const recordHash = chainEntry?.hash || ev?.record_hash || null;

    return {
      scopeTag,
      chipLabel: chipLabel.length > 26 ? `${chipLabel.slice(0, 23)}...` : chipLabel,
      fullLabel: chipLabel,
      title,
      timeText,
      tz,
      seq,
      recordHash,
      fileSha256,
    };
  }

  function createMerklePathController(options = {}) {
    const scopeGuard = options.scopeGuard || (() => true);
    let containerEl = null;
    let items = [];
    let selectedKey = null;
    let followLatest = true;
    let lastChainMap = new Map();
    let activeAbort = null;
    let loadEpoch = 0;
    let showIntermediate = false;
    let proofState = {
      status: 'idle', // idle | awaiting_record | awaiting_checkpoint | covered | unavailable | mismatch
      reason: '',
      proof: null,
      reconstructed: null,
      recordHashStatus: 'Not checked',
      prevLinkStatus: 'Not checked',
      inclusionStatus: 'Not checked', // Pending | Not checked | Match | Mismatch | Unavailable
      signatureStatus: 'Not checked',
      signerTrust: 'Not verified (key self-supplied)',
      newlyArrivedHighlight: false,
    };

    function itemKey(item) {
      if (item.event_id) return `ev:${item.event_id}`;
      if (item.seq !== undefined && item.seq !== null) return `seq:${item.seq}`;
      return `idx:${items.indexOf(item)}`;
    }

    function setItems(rawEvents, chainEntries = []) {
      lastChainMap = new Map();
      const chainBySeq = new Map();
      for (const blk of chainEntries) {
        if (blk.event_id) lastChainMap.set(blk.event_id, blk);
        if (blk.seq !== undefined && blk.seq !== null) chainBySeq.set(Number(blk.seq), blk);
      }

      // Preserve order (newest first up to 8 selectable chips); prefer items with seq/files/events
      const normalized = [];
      const seen = new Set();
      for (const raw of rawEvents || []) {
        const k = raw.event_id || (raw.seq !== undefined && raw.seq !== null ? `seq:${raw.seq}` : null);
        if (!k || seen.has(k)) continue;
        seen.add(k);
        const chainMatch = (raw.event_id && lastChainMap.get(raw.event_id))
          || (raw.seq !== undefined && raw.seq !== null ? chainBySeq.get(Number(raw.seq)) : null)
          || null;
        normalized.push({ raw, chainMatch, display: deriveEventDisplay(raw, chainMatch) });
      }
      const top = normalized.slice(0, 8);
      if (!followLatest && selectedKey && !top.some(x => itemKey(x.raw) === selectedKey)) {
        const pinned = normalized.find(x => itemKey(x.raw) === selectedKey)
          || items.find(x => itemKey(x.raw) === selectedKey);
        if (pinned) top.splice(top.length - 1, 1, pinned);
      }
      items = top;

      if (followLatest && items.length > 0) {
        const nextKey = itemKey(items[0].raw);
        if (nextKey !== selectedKey) {
          selectedKey = nextKey;
          resolveSelectedProof(false);
          return;
        }
      }
      render();
    }

    function selectEvent(rawEvent) {
      if (!rawEvent) return;
      followLatest = false;
      const k = itemKey(rawEvent);
      const existingIdx = items.findIndex(x => itemKey(x.raw) === k);
      if (existingIdx === -1) {
        const chainMatch = rawEvent.event_id ? lastChainMap.get(rawEvent.event_id) : null;
        items.unshift({ raw: rawEvent, chainMatch, display: deriveEventDisplay(rawEvent, chainMatch) });
        if (items.length > 8) items.pop();
      }
      selectedKey = k;
      showIntermediate = false;
      resolveSelectedProof(true);
    }

    function resetAll() {
      loadEpoch += 1;
      if (activeAbort) {
        try { activeAbort.abort(); } catch (_) {}
      }
      items = [];
      selectedKey = null;
      lastChainMap = new Map();
      followLatest = true;
      showIntermediate = false;
      proofState = {
        status: 'idle',
        reason: '',
        proof: null,
        reconstructed: null,
        inclusionStatus: 'Not checked',
        signatureStatus: 'Not checked',
        signerTrust: 'Not verified (key self-supplied)',
        newlyArrivedHighlight: false,
      };
      render();
    }

    async function resolveSelectedProof(highlightOnArrive = false) {
      const currentEntry = items.find(x => itemKey(x.raw) === selectedKey) || items[0] || null;
      if (!currentEntry) {
        proofState.status = 'idle';
        render();
        return;
      }

      loadEpoch += 1;
      const myEpoch = loadEpoch;
      if (activeAbort) {
        try { activeAbort.abort(); } catch (_) {}
      }
      activeAbort = new AbortController();
      const signal = activeAbort.signal;

      // Refresh chain mapping if seq or recordHash not yet known
      let chainMatch = currentEntry.chainMatch;
      if (!chainMatch || chainMatch.seq === undefined || chainMatch.seq === null) {
        try {
          const cRes = await window.CryptoVeilNative.apiRequest('/forensics/events_chain?limit=100', { signal });
          if (myEpoch !== loadEpoch || signal.aborted) return;
          if (cRes.ok) {
            const cData = await cRes.json();
            const list = cData.chain || [];
            for (const blk of list) {
              if (blk.event_id) lastChainMap.set(blk.event_id, blk);
            }
            chainMatch = (currentEntry.raw.event_id && lastChainMap.get(currentEntry.raw.event_id))
              || (currentEntry.raw.seq !== undefined && currentEntry.raw.seq !== null
                ? list.find(x => Number(x.seq) === Number(currentEntry.raw.seq))
                : null);
            if (chainMatch) {
              currentEntry.chainMatch = chainMatch;
              currentEntry.display = deriveEventDisplay(currentEntry.raw, chainMatch);
            }
          }
        } catch (err) {
          if (err?.name === 'AbortError') return;
        }
      }

      if (myEpoch !== loadEpoch || signal.aborted) return;

      const seq = currentEntry.display.seq;
      if (seq === null || seq === undefined) {
        proofState = {
          status: 'awaiting_record',
          reason: 'Event observed, awaiting sequential SHA-256 audit log commit.',
          proof: null,
          reconstructed: null,
          recordHashStatus: 'Pending',
          prevLinkStatus: 'Pending',
          inclusionStatus: 'Pending',
          signatureStatus: 'Pending',
          signerTrust: 'Not verified (key self-supplied)',
          newlyArrivedHighlight: false,
        };
        render();
        return;
      }

      try {
        const pRes = await window.CryptoVeilNative.apiRequest(`/forensics/proof/${encodeURIComponent(seq)}`, { signal });
        if (myEpoch !== loadEpoch || signal.aborted) return;

        if (pRes.status === 404) {
          proofState = {
            status: 'awaiting_checkpoint',
            reason: 'Audit record committed; awaiting next Merkle checkpoint seal.',
            proof: null,
            reconstructed: null,
            recordHashStatus: 'Committed',
            prevLinkStatus: 'Pending verify',
            inclusionStatus: 'Pending',
            signatureStatus: 'Pending',
            signerTrust: 'Not verified (key self-supplied)',
            newlyArrivedHighlight: false,
          };
          render();
          return;
        }

        if (!pRes.ok) throw new Error(`HTTP ${pRes.status}`);
        const proof = await pRes.json();
        if (myEpoch !== loadEpoch || signal.aborted) return;

        // Bind sequence and record hash explicitly
        if (Number(proof.seq) !== Number(seq)) {
          proofState = {
            status: 'mismatch',
            reason: `Mismatch: expected record #${seq}, received proof for #${proof.seq}.`,
            proof,
            reconstructed: null,
            inclusionStatus: 'Mismatch',
            signatureStatus: 'Not checked',
            signerTrust: 'Not verified (key self-supplied)',
            newlyArrivedHighlight: false,
          };
          render();
          return;
        }
        const expectedRecordHash = currentEntry.display.recordHash ? String(currentEntry.display.recordHash).toLowerCase() : null;
        const returnedLeafData = String(proof.leaf_data || '').toLowerCase();
        if (expectedRecordHash && returnedLeafData !== expectedRecordHash) {
          proofState = {
            status: 'mismatch',
            reason: 'Mismatch: proof leaf_data does not match selected record hash.',
            proof,
            reconstructed: null,
            recordHashStatus: 'Mismatch',
            prevLinkStatus: 'Not checked',
            inclusionStatus: 'Mismatch',
            signatureStatus: 'Not checked',
            signerTrust: 'Not verified (key self-supplied)',
            newlyArrivedHighlight: false,
          };
          render();
          return;
        }

        const reconstructed = await reconstructPath(returnedLeafData, proof.leaf_index, proof.tree_size, proof.audit_path);
        const expectedRoot = String(proof.merkle_root || '').toLowerCase();
        const rootMatch = reconstructed.computedRootHex === expectedRoot;

        proofState = {
          status: rootMatch ? 'covered' : 'mismatch',
          reason: rootMatch
            ? ''
            : 'Mismatch: Web Crypto recomputed Merkle root differs from proof checkpoint root.',
          proof,
          reconstructed,
          recordHashStatus: 'Not checked',
          prevLinkStatus: 'Not checked',
          inclusionStatus: rootMatch ? 'Match' : 'Mismatch',
          signatureStatus: 'Not checked',
          signerTrust: 'Not verified (key self-supplied)',
          newlyArrivedHighlight: Boolean(highlightOnArrive && rootMatch),
        };
        render();
      } catch (err) {
        if (err?.name === 'AbortError') return;
        proofState = {
          status: 'unavailable',
          reason: `Proof unavailable: ${err.message}`,
          proof: null,
          reconstructed: null,
          recordHashStatus: 'Unavailable',
          prevLinkStatus: 'Unavailable',
          inclusionStatus: 'Unavailable',
          signatureStatus: 'Unavailable',
          signerTrust: 'Not verified (key self-supplied)',
          newlyArrivedHighlight: false,
        };
        render();
      }
    }

    async function verifyCurrentProofWithServer() {
      if (!proofState.proof) return;
      proofState.recordHashStatus = 'Pending';
      proofState.prevLinkStatus = 'Pending';
      proofState.inclusionStatus = 'Pending';
      proofState.signatureStatus = 'Pending';
      render();

      try {
        const res = await window.CryptoVeilNative.apiRequest('/forensics/verify_proof', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(proofState.proof),
        });
        if (!res.ok) throw new Error(`Error ${res.status}`);
        const ver = await res.json();
        const localOk = proofState.reconstructed?.computedRootHex === String(proofState.proof.merkle_root || '').toLowerCase();

        proofState.recordHashStatus = ver.record_hash_verified === true ? 'Match' : ver.record_hash_verified === false ? 'Mismatch' : 'Unavailable';
        proofState.prevLinkStatus = ver.prev_link_verified === true ? 'Match' : ver.prev_link_verified === false ? 'Mismatch' : 'Unavailable';
        proofState.inclusionStatus = (ver.inclusion_verified && localOk) ? 'Match' : 'Mismatch';
        proofState.signatureStatus = ver.signature_verified ? 'Match' : 'Mismatch';
        if (ver.signer_trusted === true) {
          proofState.signerTrust = ver.signer_trust_reason || 'Trusted service signing key verified';
        } else if (ver.signer_trusted === false) {
          proofState.signerTrust = ver.signer_trust_reason || 'Untrusted / unknown signer key';
        } else {
          proofState.signerTrust = ver.signature_verified
            ? 'Self-supplied public key verified · No external trust anchor'
            : 'Signature check failed';
        }
        if (ver.record_hash_verified === false || ver.prev_link_verified === false || !ver.inclusion_verified || !localOk || !ver.signature_verified || ver.signer_trusted === false) {
          proofState.status = 'mismatch';
          proofState.reason = ver.failure_reason || 'Cryptographic verification reported a mismatch or untrusted key.';
        } else {
          proofState.reason = '';
        }
      } catch (err) {
        proofState.recordHashStatus = 'Unavailable';
        proofState.prevLinkStatus = 'Unavailable';
        proofState.inclusionStatus = 'Unavailable';
        proofState.signatureStatus = 'Unavailable';
        proofState.reason = `Verification unavailable: ${err.message}`;
      }
      render();
    }

    function renderDiagramHtml(entry) {
      const st = proofState.status;
      if (st === 'awaiting_record') {
        return `<div class="mp-empty-state"><strong>Awaiting record</strong><span>Event is in buffer, waiting for audit log sequence assignment.</span></div>`;
      }
      if (st === 'awaiting_checkpoint') {
        return `<div class="mp-empty-state"><strong>Awaiting checkpoint</strong><span>Record hash <code>${escapeHtml(abbrevHash(entry.display.recordHash))}</code> is committed in the hash chain and waiting for the next sealed Merkle checkpoint.</span></div>`;
      }
      if (st === 'unavailable' || !proofState.reconstructed || !proofState.proof) {
        return `<div class="mp-empty-state"><strong>Proof unavailable</strong><span>${escapeHtml(proofState.reason || 'Select a committed record to inspect its inclusion branch.')}</span></div>`;
      }

      const proof = proofState.proof;
      const rec = proofState.reconstructed;
      const highlightCls = proofState.newlyArrivedHighlight ? 'mp-arrive' : '';

      // One-leaf checkpoint: single node acts as both Selected leaf and Checkpoint root
      if (Number(proof.tree_size) === 1 || rec.levels.length === 0) {
        return `
          <div class="mp-tree mp-tree-single ${highlightCls}" role="img" aria-label="Single-leaf Merkle checkpoint diagram">
            <div class="mp-node mp-node-root">
              <div class="mp-node-title">Selected leaf · Checkpoint root</div>
              <div class="mp-node-hash">${escapeHtml(abbrevHash(rec.leafHashHex))}</div>
              <div class="mp-node-sub">1 record in checkpoint</div>
            </div>
          </div>
        `;
      }

      // Build bottom-up tree layers (root at top, leaf at bottom like mockup image)
      const allLevels = rec.levels;
      const middleLevels = allLevels.length > 2 ? allLevels.slice(1, -1) : [];
      const canCollapseMiddle = middleLevels.length > 1;
      const shownMiddle = (!canCollapseMiddle || showIntermediate) ? middleLevels.slice().reverse() : [];
      const hiddenCount = middleLevels.length - shownMiddle.length;

      const rootLevel = allLevels[allLevels.length - 1];

      // For bottom row, sibling is paired with Selected leaf
      const leafLvl = allLevels[0];
      const leafPairHtml = leafLvl.isLeft
        ? `
          <div class="mp-pair-row">
            <div class="mp-node mp-node-selected ${highlightCls}">
              <div class="mp-node-title">Selected leaf</div>
              <div class="mp-node-hash">${escapeHtml(abbrevHash(rec.leafHashHex))}</div>
            </div>
            <div class="mp-node mp-node-sibling">
              <div class="mp-node-title">${escapeHtml(leafLvl.siblingLabel)}</div>
              <div class="mp-node-hash">${escapeHtml(abbrevHash(leafLvl.siblingHex))}</div>
            </div>
          </div>
        `
        : `
          <div class="mp-pair-row">
            <div class="mp-node mp-node-sibling">
              <div class="mp-node-title">${escapeHtml(leafLvl.siblingLabel)}</div>
              <div class="mp-node-hash">${escapeHtml(abbrevHash(leafLvl.siblingHex))}</div>
            </div>
            <div class="mp-node mp-node-selected ${highlightCls}">
              <div class="mp-node-title">Selected leaf</div>
              <div class="mp-node-hash">${escapeHtml(abbrevHash(rec.leafHashHex))}</div>
            </div>
          </div>
        `;

      const parentsHtml = shownMiddle.map(lvl => {
        const sibNode = `
          <div class="mp-node mp-node-sibling">
            <div class="mp-node-title">${escapeHtml(lvl.siblingLabel)}</div>
            <div class="mp-node-hash">${escapeHtml(abbrevHash(lvl.siblingHex))}</div>
          </div>
        `;
        const curNode = `
          <div class="mp-node mp-node-path ${highlightCls}">
            <div class="mp-node-title">${escapeHtml(lvl.nodeLabel)}</div>
            <div class="mp-node-hash">${escapeHtml(abbrevHash(lvl.nodeHashHex))}</div>
          </div>
        `;
        return `<div class="mp-pair-row">${lvl.isLeft ? curNode + sibNode : sibNode + curNode}</div><div class="mp-connector" aria-hidden="true"></div>`;
      }).join('');

      const collapseBtn = hiddenCount > 0
        ? `<div style="text-align:center;margin:6px 0;"><button type="button" class="btn btn-secondary btn-xs" id="mp-toggle-steps">Show ${hiddenCount} intermediate step(s)</button></div>`
        : (canCollapseMiddle
          ? `<div style="text-align:center;margin:6px 0;"><button type="button" class="btn btn-secondary btn-xs" id="mp-toggle-steps">Collapse intermediate steps</button></div>`
          : '');

      // Responsive SVG connector indicator at top connecting root -> children
      const svgBridge = `
        <svg class="mp-svg-branch" viewBox="0 0 360 28" preserveAspectRatio="none" aria-hidden="true">
          <path d="M180 0 L180 12 M90 12 L270 12 M90 12 L90 28 M270 12 L270 28"
                stroke="#0F766E" stroke-width="2" fill="none" stroke-opacity="0.45"/>
        </svg>
      `;

      // If >= 2 levels, show immediate children under Checkpoint root (`rootLevel.sibling` + previous parent hash)
      let topChildRowHtml = '';
      if (allLevels.length >= 2) {
        const prevHashHex = allLevels[allLevels.length - 2].nodeHashHex;
        const topPath = `
          <div class="mp-node mp-node-path ${highlightCls}">
            <div class="mp-node-title">Parent hash</div>
            <div class="mp-node-hash">${escapeHtml(abbrevHash(prevHashHex))}</div>
          </div>
        `;
        const topSib = `
          <div class="mp-node mp-node-sibling">
            <div class="mp-node-title">${escapeHtml(rootLevel.siblingLabel)}</div>
            <div class="mp-node-hash">${escapeHtml(abbrevHash(rootLevel.siblingHex))}</div>
          </div>
        `;
        topChildRowHtml = `
          <div class="mp-pair-row">${rootLevel.isLeft ? topPath + topSib : topSib + topPath}</div>
          ${svgBridge}
        `;
      }

      return `
        <div class="mp-tree" role="region" aria-label="Merkle inclusion path diagram">
          <div class="mp-root-row">
            <div class="mp-node mp-node-root ${highlightCls}">
              <div class="mp-node-title">Checkpoint root</div>
              <div class="mp-node-hash">${escapeHtml(abbrevHash(proof.merkle_root))}</div>
            </div>
          </div>
          ${svgBridge}
          ${topChildRowHtml}
          ${collapseBtn}
          ${parentsHtml}
          ${leafPairHtml}
        </div>
      `;
    }

    function render() {
      if (!containerEl) return;
      const currentEntry = items.find(x => itemKey(x.raw) === selectedKey) || items[0] || null;
      const scopeLine = currentEntry
        ? `${currentEntry.display.scopeTag} · ${currentEntry.display.tz}`
        : 'Device evidence';

      const chipsHtml = items.length === 0
        ? '<span class="muted-sm">No committed records available yet.</span>'
        : items.map((item, idx) => {
            const k = itemKey(item.raw);
            const active = currentEntry && itemKey(currentEntry.raw) === k;
            return `
              <button type="button" class="mp-chip ${active ? 'active' : ''}" data-mp-idx="${idx}" aria-pressed="${active}">
                <span>${escapeHtml(item.display.chipLabel)}</span>
              </button>
            `;
          }).join('');

      let bodyHtml = '<div class="mp-empty-state"><strong>No record selected</strong><span>Waiting for an authorized observation or chain entry.</span></div>';
      if (currentEntry) {
        const d = currentEntry.display;
        const st = proofState.status;
        const proof = proofState.proof;
        const pillText = st === 'covered'
          ? `Checkpoint #${proof.checkpoint_seq} · ${proof.tree_size} record${proof.tree_size === 1 ? '' : 's'}`
          : st === 'awaiting_record'
            ? 'Awaiting record'
            : st === 'awaiting_checkpoint'
              ? 'Awaiting checkpoint'
              : st === 'mismatch'
                ? 'Integrity mismatch'
                : 'Proof unavailable';
        const pillTone = st === 'covered' ? 'ok' : st === 'mismatch' ? 'critical' : 'neutral';

        const fullHashesHtml = (d.recordHash || proof) ? `
          <details class="mp-hashes-details">
            <summary>Full SHA-256 hashes &amp; verification details</summary>
            <div class="mp-hashes-body">
              <div class="kv-item"><span class="kv-k">Record hash (Audit Entry)</span><code class="kv-code">${escapeHtml(d.recordHash || 'Pending commit')}</code></div>
              ${d.fileSha256 ? `<div class="kv-item"><span class="kv-k">File SHA-256 (Content Digest)</span><code class="kv-code">${escapeHtml(d.fileSha256)}</code></div>` : ''}
              ${proofState.reconstructed ? `<div class="kv-item"><span class="kv-k">Selected leaf hash (0x00 || Record hash)</span><code class="kv-code">${escapeHtml(proofState.reconstructed.leafHashHex)}</code></div>` : ''}
              ${proof ? `
                <div class="kv-item"><span class="kv-k">Checkpoint root (merkle_root)</span><code class="kv-code">${escapeHtml(proof.merkle_root)}</code></div>
                <div class="kv-item"><span class="kv-k">Recomputed Web Crypto root</span><code class="kv-code">${escapeHtml(proofState.reconstructed?.computedRootHex || 'Unavailable')}</code></div>
                <div class="kv-item"><span class="kv-k">Tree position &amp; size</span><span class="kv-v">Leaf index ${escapeHtml(proof.leaf_index)} of ${escapeHtml(proof.tree_size)} (Seq #${escapeHtml(proof.seq)})</span></div>
                <div class="kv-item"><span class="kv-k">Ordered sibling hashes</span><code class="kv-code">${escapeHtml((proof.audit_path || []).join('\n') || 'None (single-leaf checkpoint)')}</code></div>
                <div class="kv-item"><span class="kv-k">Ed25519 signature</span><code class="kv-code">${escapeHtml(proof.signature)}</code></div>
                <div class="kv-item"><span class="kv-k">Public key (self-supplied)</span><code class="kv-code">${escapeHtml(proof.public_key)}</code></div>
              ` : ''}
            </div>
          </details>
        ` : '';

        const toneFor = (s) => s === 'Match' ? 'ok' : s === 'Mismatch' ? 'critical' : 'neutral';

        bodyHtml = `
          <div class="mp-box">
            <div class="mp-box-head">
              <div>
                <div class="mp-event-title">${escapeHtml(d.title)}</div>
                <div class="muted-sm">${escapeHtml(d.timeText)} · ${d.seq !== null ? `Record #${escapeHtml(d.seq)}` : 'Awaiting sequence'}</div>
                <div class="muted-sm">This path shows how the selected event contributes to a checkpoint.</div>
              </div>
              <div class="mp-box-right">
                <span class="badge ${pillTone}">${escapeHtml(pillText)}</span>
                <div class="mp-rec-hash">Record hash <code>${escapeHtml(abbrevHash(d.recordHash))}</code></div>
              </div>
            </div>

            ${renderDiagramHtml(currentEntry)}

            ${proofState.reason ? `<div class="callout ${st === 'mismatch' ? 'warn' : 'info'}" style="margin-top:10px;">${escapeHtml(proofState.reason)}</div>` : ''}

            <div class="mp-verify-bar">
              <div class="mp-verify-pills">
                <span>Record hash: <strong class="badge ${toneFor(proofState.recordHashStatus)}">${escapeHtml(proofState.recordHashStatus || 'Not checked')}</strong></span>
                <span>Prev link: <strong class="badge ${toneFor(proofState.prevLinkStatus)}">${escapeHtml(proofState.prevLinkStatus || 'Not checked')}</strong></span>
                <span>Inclusion: <strong class="badge ${toneFor(proofState.inclusionStatus)}">${escapeHtml(proofState.inclusionStatus)}</strong></span>
                <span>Signature: <strong class="badge ${toneFor(proofState.signatureStatus)}">${escapeHtml(proofState.signatureStatus)}</strong></span>
                <span class="muted-sm">Signer trust: ${escapeHtml(proofState.signerTrust)}</span>
              </div>
              ${proof ? `<button type="button" class="btn btn-primary btn-xs" id="mp-btn-verify">Verify proof</button>` : ''}
            </div>

            ${fullHashesHtml}
          </div>
        `;
      }

      containerEl.innerHTML = `
        <div class="mp-panel-top">
          <div class="mp-chips" role="listbox" aria-label="Select recorded event">${chipsHtml}</div>
          <div class="mp-controls">
            <span class="muted-sm">${escapeHtml(scopeLine)}</span>
            <button type="button" class="btn btn-secondary btn-xs" id="mp-btn-follow" aria-pressed="${followLatest}">
              ${followLatest ? 'Following latest' : 'Pinned · Follow latest'}
            </button>
          </div>
        </div>
        ${bodyHtml}
      `;

      // Bind interactions cleanly
      containerEl.querySelectorAll('[data-mp-idx]').forEach(btn => {
        btn.addEventListener('click', () => {
          const idx = Number(btn.dataset.mpIdx);
          if (items[idx]) selectEvent(items[idx].raw);
        });
        btn.addEventListener('keydown', (e) => {
          const idx = Number(btn.dataset.mpIdx);
          if (e.key === 'ArrowRight' && items[idx + 1]) {
            containerEl.querySelector(`[data-mp-idx="${idx + 1}"]`)?.focus();
          } else if (e.key === 'ArrowLeft' && idx > 0) {
            containerEl.querySelector(`[data-mp-idx="${idx - 1}"]`)?.focus();
          }
        });
      });

      containerEl.querySelector('#mp-btn-follow')?.addEventListener('click', () => {
        followLatest = !followLatest;
        if (followLatest && items.length > 0) {
          selectedKey = itemKey(items[0].raw);
          resolveSelectedProof(false);
        } else {
          render();
        }
      });

      containerEl.querySelector('#mp-toggle-steps')?.addEventListener('click', () => {
        showIntermediate = !showIntermediate;
        render();
      });

      containerEl.querySelector('#mp-btn-verify')?.addEventListener('click', verifyCurrentProofWithServer);
    }

    function mount(el) {
      containerEl = el;
      render();
    }

    function onCheckpointNotification() {
      if (proofState.status === 'awaiting_record' || proofState.status === 'awaiting_checkpoint' || followLatest) {
        resolveSelectedProof(true);
      }
    }

    return {
      mount,
      setItems,
      selectEvent,
      resetAll,
      refreshCurrent: () => resolveSelectedProof(false),
      onCheckpointNotification,
      getDebugState: () => ({ selectedKey, followLatest, proofStatus: proofState.status }),
    };
  }

  window.CryptoVeilMerklePath = {
    createMerklePathController,
    reconstructPath,
    computeLeafHash,
    computeNodeHash,
    largestPowerOfTwoLessThan,
    hexToBytes,
    bytesToHex,
    abbrevHash,
    basenameOnly,
  };
})();
