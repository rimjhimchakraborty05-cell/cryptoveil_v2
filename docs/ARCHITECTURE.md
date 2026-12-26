# CryptoVeil v2 — Industrial Architecture Specification

## 1. System Overview
CryptoVeil v2 is an industrial-grade endpoint and browser security operations suite. It bridges browser telemetry with operating system behavior, backed by an append-only, tamper-evident forensic audit trail powered by **RFC 6962 Merkle Trees** and **Ed25519 digital signatures**.

```
┌─────────────────────────┐          ┌─────────────────────────┐
│ Chrome MV3 Extension    │          │ OS Sensors              │
│ - Phishing / Typosquat  │          │ - Process Watcher       │
│ - Shadow AI Intercept   │          │ - File Entropy Watcher  │
│ - DOM Credential Mask   │          │ - Clipboard Watcher     │
└────────────┬────────────┘          └────────────┬────────────┘
             │                                    │
             └──────────────┐      ┌──────────────┘
                            ▼      ▼
                   ┌──────────────────┐
                   │ Async Event Bus  │
                   └────────┬─────────┘
                            │
            ┌───────────────┼───────────────┐
            ▼               ▼               ▼
     ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
     │ MITRE ATT&CK│ │ Network C2  │ │ Forensic    │
     │ DSL Engine  │ │ DGA Engine  │ │ Audit Logger│
     └─────────────┘ └─────────────┘ └──────┬──────┘
                                            │
                       ┌────────────────────┴────────────────────┐
                       ▼                                         ▼
            ┌──────────────────────┐                  ┌──────────────────────┐
            │ Local Audit Log      │                  │ Immutable Off-Host   │
            │ (SHA-256 Hash Chain) │                  │ Evidence Store       │
            └──────────┬───────────┘                  └──────────┬───────────┘
                       │                                         │
                       └────────────────────┬────────────────────┘
                                            ▼
                                ┌──────────────────────┐
                                │ RFC 6962 Merkle Tree │
                                │ + Ed25519 Signature  │
                                └──────────────────────┘
```

---

## 2. Cryptographic Principles

### 2.1 Domain-Separated RFC 6962 Merkle Hashing
To eliminate second-preimage collision vulnerabilities:
- **Leaf Hashing**:
  `LeafHash(D) = SHA-256(0x00 || D)`
- **Internal Node Hashing**:
  `NodeHash(L, R) = SHA-256(0x01 || L || R)`

### 2.2 Hash Chain Sequential Binding
Each event entry is cryptographically chained to its immediate predecessor:
`EntryHash_i = SHA-256(CanonicalJSON({seq: i, event: E_i, prev_hash: EntryHash_{i-1}}))`

### 2.3 Ed25519 Asymmetric Checkpoint Signatures
Upon batch checkpoint sealing, the Merkle root hash is signed using an Ed25519 private key:
`Signature = Sign_Ed25519(PrivateKey, MerkleRoot)`

---

## 3. Off-Host Evidence & Perceptual Tamper Verification

### 3.1 The Off-Host Guarantee
When an attacker gains privileges on the monitored host, they may attempt **MITRE ATT&CK T1070: Indicator Removal on Host** (e.g. altering event records, modifying trust scores, or purging lines from local logs).

CryptoVeil mirrors all incoming extension and sensor evidence immediately into an isolated **Off-Host Evidence Store** (`offhost_evidence/`).

### 3.2 Perceptual Tamper & Cleanup Detection
When verifying evidence integrity:
1. Recomputes all hashes in the local chain and compares against stored hashes.
2. Recomputes the Merkle Root across current leaf hashes.
3. Compares local entries against authentic off-host copies:
   - **In-Place Tampering**: Detected when entry contents have been altered (e.g. URL, threat severity, or score).
   - **Log Cleanup / Purging**: Detected when sequence numbers are missing or entries deleted.
4. Provides side-by-side perceptual diff highlighting exact differences.
5. Provides **1-Click Restoration** from the immutable off-host replica.

---

## 4. Everyday Evidence Archival
Every 24 hours (or on-demand), daily evidence packages are generated in:
- **PDF**: Comprehensive executive and forensic report for SOC analysts and compliance.
- **CSV**: Structured ledger for security metrics.
- **JSON**: Full cryptographic proof bundle containing leaf hashes, audit paths, Merkle roots, and Ed25519 signatures.
All daily evidence files are archived in both local (`data/reports/`) and off-host (`offhost_evidence/reports/`) storage.
