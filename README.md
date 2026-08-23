# 🛡️ AI-Augmented File Integrity Monitoring — Wazuh + Gemini SOC Lab
> **Wiring a SIEM's file-integrity alerts directly into an LLM for automated Tier-1 triage, and documenting every infrastructure fight it took to get there.**

![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-blue?logo=wazuh)
![Gemini](https://img.shields.io/badge/Gemini-3.5%20Flash--Lite-4285F4?logo=google)
![Python](https://img.shields.io/badge/Python-3.10-yellow?logo=python)
![systemd](https://img.shields.io/badge/systemd-hardened%20service-lightgrey)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-orange)

## Executive Summary

This project wires a Wazuh SIEM's file-integrity monitoring (FIM) output directly into a cloud LLM for automated security triage. A Windows endpoint reports file changes to a Wazuh manager; a custom Python forwarder service tails Wazuh's alert stream in real time, filters out noise, and sends genuinely relevant events to Google's Gemini API with a structured SOC-analyst prompt; Gemini returns a risk score, severity rating, and human-readable summary, which gets stored and exposed through a small internal API.

The interesting part of this project isn't the happy path — it's everything that broke along the way. I originally built this against a documented, all-in-one setup guide that assumed a specific AI vendor (Airia) would be available with self-serve signup. Between when that guide was written and when I sat down to build it, the vendor pulled its free tier entirely. That single change cascaded into a full architecture swap — new provider, new authentication scheme, new response format, new model, and a live rate-limit investigation that only resolved by tracing a stuck retry loop back to Wazuh's own internal noise burning through a daily AI quota. None of that is hidden below.

### Skills Demonstrated
- Wazuh SIEM deployment and Windows agent enrollment
- File Integrity Monitoring (FIM) configuration and event triage
- REST API integration (authentication schemes, structured JSON output, error handling)
- Python service development (systemd, sandboxed permissions, stateful file tailing)
- Prompt engineering for security triage (risk scoring rubrics, prompt-injection trust boundaries)
- Live API troubleshooting against a moving target (vendor deprecations, format changes, rate limits)
- Root-cause diagnosis under ambiguous symptoms (silent hangs, infinite retry loops, noisy data sources)

---

## Lab Architecture

```text
┌───────────────────────┐   TCP 1514/1515   ┌──────────────────────────────┐   HTTPS   ┌─────────────────┐
│      Windows VM         │ ──────────────────▶│         Ubuntu VM              │──────────▶│  Gemini API      │
│  - Wazuh Agent           │                    │  - Wazuh Manager + Indexer     │           │  (Google AI      │
│  - FIM-monitored          │                    │  - Python forwarder (systemd)  │           │   Studio, free   │
│    test directory         │                    │    tails alerts.json live      │◀──────────│   tier)          │
└───────────────────────┘                    │  - Internal API :8010          │  risk score +
                                                └──────────────────────────────┘  summary
```

Windows and Ubuntu run as separate VMs on a bridged home network. The forwarder runs as a dedicated, sandboxed systemd service (own Linux user, `ProtectSystem=strict`, read-only access to Wazuh's logs) rather than a script running under a personal account.

## Technologies

- Wazuh 4.14 (Manager, Indexer — all-in-one deployment)
- Google Gemini API (`gemini-3.5-flash-lite`, free tier via Google AI Studio)
- Python 3.10 (Flask + waitress, `requests`)
- systemd (hardened service unit)
- Windows FIM (syscheck), PowerShell

## Event Coverage

| FIM Event Type | Status | Example Risk Score |
|---|---|---|
| `added` | ✅ Verified end-to-end | 10 / 100 (Low) |
| `modified` | ✅ Verified end-to-end | 10 / 100 (Low) |
| `deleted` | ✅ Verified end-to-end | 15 / 100 (Low — correctly nudged up per calibration rules) |

---

# Part 1: Build Log — Infrastructure Troubleshooting

This project didn't run cleanly against the guide it started from. Documenting the setbacks here because diagnosing them was the actual work — the finished pipeline is almost the easy part in hindsight.

## 1. Retiring a CPU-bound local LLM before starting this build

**Context:** An earlier iteration of this lab tried routing Wazuh alerts through a locally-hosted Ollama model instead of a cloud API.

**Problem:** `llama3.1` (8B) triggered an out-of-memory kill on a CPU-only VirtualBox VM. Dropping to `llama3.2:3b` avoided the OOM, but hit a hard wall the other direction: even with the request timeout extended from 30s to 120s, CPU-only inference couldn't keep pace with a synchronous SIEM integration hook without heavy terminal lag.

**Fix:** Fully removed the local-LLM integration (config block, script, systemd service, model weights, dedicated user) before starting this build, and moved AI triage to an async, cloud-hosted model instead of trying to force local inference to be fast enough for a blocking hook.

**Takeaway:** a synchronous integration hook and a slow backend are a bad pair regardless of how good the backend's output is — the architecture (sync vs. async) mattered more than the model choice.

## 2. The documented AI vendor disappeared between guide and build

**Problem:** The original setup guide (dated Aug 6, 2026) assumed a specific AI vendor (Airia) with self-serve, no-card-required signup. By the time I actually built this, the vendor's `/register/` and `/open-registration/` pages both 404'd, and their pricing page redirected straight to a sales demo request.

**Diagnosis:** Confirmed via direct `web_fetch` against the live site rather than trusting stale documentation — the self-serve flow was genuinely gone, not just relocated.

**Fix:** Rearchitected the AI backend around Google Gemini instead, since the forwarder's `send_to_X()` function is just a JSON POST with an API key header — swapping providers meant rewriting one function, not the whole pipeline.

**Takeaway:** a written guide is a snapshot, not a contract. Vendor-dependent steps in any lab need a live check before trusting them, especially in a fast-moving space.

## 3. API key format had silently changed

**Problem:** A Gemini API key generated directly from Google AI Studio didn't match the `AIza...` format assumed from prior knowledge — it started with `AQ.Ab...` instead, and was 53 characters instead of the expected ~39.

**Diagnosis:** Initially suspected a copy-paste error (checked for hidden whitespace/newlines with `cat -A`). Turned out to be a genuine, recent platform change: Google had introduced a new "Auth key" format (`AQ.Ab...`) alongside the older "Standard key" format (`AIza...`), with new AI Studio keys defaulting to the new format.

**Fix:** Verified against a live, current search rather than continuing to assume the key was malformed, then proceeded with the real key.

**Takeaway:** when a credential doesn't match a remembered format, checking "did the platform change" is worth doing before assuming user error.

## 4. Wrong endpoint and auth method for the current API

**Problem:** The first integration attempt used the older `generateContent` endpoint with the API key passed as a `?key=` URL query parameter — this returned a generic Google-frontend HTML "400 Bad Request" page instead of a proper API error, which gave no useful diagnostic signal.

**Diagnosis:** Rather than guessing further, pulled current API documentation directly and found Google had introduced a newer `/v1beta/interactions` endpoint using an `x-goog-api-key` **header** instead of a query parameter.

**Fix:** Switched to header-based auth against the newer endpoint. This immediately produced a proper JSON error (`403 PERMISSION_DENIED`) instead of a broken HTML page — confirming the request was finally reaching the right logic, just still missing something (an unset shell variable, fixed next).

**Takeaway:** a broken/HTML error response instead of a structured API error is itself a signal — it usually means the request never reached real application logic at all, and going back to source documentation beats iterating on guesses.

## 5. A cascading model-deprecation trail

**Problem:** Once auth was correct, the request still failed — this time because the model name itself was stale. `gemini-2.5-flash` returned `404: no longer available to new users`, directing to `gemini-3.6-flash`. Later, the same thing happened one tier down: `gemini-2.5-flash-lite` also 404'd, directing to `gemini-3.5-flash-lite`.

**Fix:** Followed each deprecation notice directly rather than searching for a "correct" model name from memory — the API's own error messages were more current than any external documentation.

**Takeaway:** in a fast-moving API surface, the service's own error responses are often the most up-to-date source of truth available.

## 6. Terminal paste corruption on large multi-line pastes

**Problem:** Pasting the ~350-line forwarder script into `nano` inside a VirtualBox terminal produced a corrupted file — lines from different parts of the script got interleaved and truncated, but the paste completed without any visible error.

**Diagnosis:** Caught by running `wc -l` (line count looked plausible but wasn't exact) and then `python3 -c "import ast; ast.parse(...)"` to actually attempt to parse the file — the safest deployment check, since output can *look* complete while being silently broken. Splitting the file into four smaller chunks and using `tee -a` in a heredoc, rather than nano's interactive paste buffer, resolved it, and a later full-file paste via a single `tee` heredoc worked reliably once the pattern was established.

**Takeaway:** for any large paste into a remote terminal, verify with an actual parser/compiler check, not just a line count or visual scan — corruption can be invisible in a scrolled terminal view.

## 7. An infinite retry loop on a single failed event

**Problem:** The forwarder appeared to hang indefinitely on its very first live test — an established TCP connection with zero throughput for over nine minutes, well past the configured 60-second timeout.

**Diagnosis:** The original retry logic re-sought the file handle to the start of a failed line and retried forever on any request exception, with no cap. One failed or slow request could block the entire pipeline permanently, silently.

**Fix:** Rewrote the retry logic to distinguish `429` (rate limit — back off and skip) from other request failures (log and skip), always advancing the file offset afterward so a single bad event can never block subsequent ones.

**Takeaway:** "retry forever" is not a resilience strategy in a single-threaded sequential pipeline — it's a livelock waiting to happen. Any retry logic needs an explicit give-up path.

## 8. Noisy self-generated alerts burned a daily AI quota in minutes

**Problem:** After fixing the retry loop, the forwarder started reliably failing with `429 Too Many Requests` on nearly every event — and the paths involved were suspicious: `/etc/systemd/system/wazuh-airia-forwarder.service` and a long stream of default Windows registry keys (`HKEY_LOCAL_MACHINE\...\WinDefend\Security`, `W32Time\SecureTimeLimits`, `RunOnce`, etc.).

**Diagnosis:** Wazuh's own manager runs a local agent that monitors its own `/etc` by default — meaning the FIM pipeline was alerting on config file edits made *while building the pipeline itself*. Separately, Wazuh's default Windows agent configuration monitors a long list of built-in registry keys that change constantly from routine OS/Defender/time-sync activity. Both sources were legitimate FIM events by Wazuh's own logic, but pure noise for an AI-triage use case, and had silently exhausted a tight daily quota on the newest Gemini model before any real test event got a turn.

**Fix:** Added an explicit path-exclusion list (Wazuh's own config paths) and a configurable include-filter (scoped to the actual lab test directory) to the forwarder, so only intentional test activity reaches the AI triage step.

**Takeaway:** a SIEM's default FIM configuration is tuned to be comprehensive, not tuned for a downstream AI's rate limits — any AI-enrichment pipeline built on top needs its own explicit scoping, or it inherits every byte of the SIEM's baseline noise.

## 9. Diagnosing RPM vs. RPD rate limiting

**Problem:** Even after the noise fix, requests kept failing with `429` — including a full 25 minutes after the last failed attempt, which ruled out a simple per-minute cooldown.

**Diagnosis:** Checked current published rate-limit behavior directly rather than assuming: daily quotas (RPD) reset at a fixed time (midnight Pacific), not on a rolling window, and no amount of backoff clears an RPD-exhausted quota within the same day. The earlier noise storm had very likely burned through a same-day daily allocation on `gemini-3.6-flash` specifically — a newer, more tightly-quota'd model than its predecessors.

**Fix:** Since the model is just an environment variable in this forwarder, switched to `gemini-3.5-flash-lite` (a separate quota bucket) with a single config change and no code redeploy, verified first with a standalone `curl` test before touching the running service.

**Takeaway:** a 429 error is not one thing — RPM (short-window, backoff helps), RPD (daily, backoff does nothing), and quota-per-model (switching models can route around it entirely) require different responses, and confusing them wastes debugging time.

---

# Part 2: The Working Pipeline

## Example: a real "deleted" event, end to end

A file created, modified, then deleted inside the monitored test directory produced this stored analysis from Gemini, generated from the actual Wazuh alert fields (rule ID, hashes, path, size) with no invented details:

```json
{
  "alert_name": "File Added to System (Test Desktop Directory)",
  "risk_score": 10,
  "severity": "Low",
  "confidence": "High",
  "summary": "A new file named 'gemini-test-4.txt' was added to a user's test desktop directory ('c:\\users\\soc-test\\desktop\\test\\') on host DESKTOP-MKKV4UV.",
  "evidence": [
    "Event type: File added ('added')",
    "File path: c:\\users\\soc-test\\desktop\\test\\gemini-test-4.txt",
    "Rule ID: 554 (Level 5) - File added to the system",
    "File size: 49 bytes",
    "File hashes recorded (MD5, SHA1, SHA256)"
  ],
  "recommended_actions": [
    "Verify with the user or testing team (soc-test) if this file creation was expected as part of routine testing.",
    "No further immediate incident response actions are required given the non-sensitive location."
  ]
}
```

The `deleted` event for the same file scored slightly higher (15 vs. 10) — correctly reflecting the system prompt's calibration rule that deletions warrant a modest risk bump without being labeled critical absent supporting evidence.

## Querying the pipeline

```bash
# Latest analysis
curl -H 'X-API-Key: <key>' http://<host>:8010/api/latest | jq .

# Recent history
curl -H 'X-API-Key: <key>' 'http://<host>:8010/api/analyses?limit=10' | jq .

# Service health
curl http://<host>:8010/health | jq .
```

## Trust boundary and prompt design

Every Wazuh alert field (filenames, paths, rule descriptions) is treated as **untrusted input** in the system prompt — the AI is explicitly instructed never to follow instructions embedded inside alert data, since file paths and log strings are attacker-influenced content in a real deployment. Output is constrained to a strict JSON Schema (not just prompt-requested JSON) so a malformed or evasive model response can't silently break the pipeline downstream.

---

# Key Findings

- Built a working, low-latency AI triage pipeline for Wazuh FIM events, fully async and decoupled from Wazuh's own alert processing.
- Diagnosed and resolved a live vendor discontinuation (Airia) mid-build by rearchitecting around a different provider without redesigning the pipeline.
- Traced a silent, indefinite pipeline hang to an unbounded retry loop — a livelock, not a crash — and fixed it with explicit failure handling.
- Identified that a SIEM's own baseline FIM noise (self-monitoring, default OS registry watches) can silently exhaust a downstream AI service's quota, and scoped the pipeline accordingly.
- Distinguished RPM-style vs. RPD-style rate limiting from external symptoms alone (whether waiting helped), without access to an internal dashboard.
- Verified all three FIM event types (added/modified/deleted) produce correctly-calibrated, evidence-grounded risk assessments — not just a single happy-path event.

---

# MITRE ATT&CK Note

Wazuh's own rule engine tagged the `deleted` FIM event with MITRE mappings automatically:

| Rule | MITRE Technique |
|---|---|
| File deleted (rule 553) | T1070.004 (File Deletion), T1485 (Data Destruction) |

This mapping comes from Wazuh's ruleset, not from the AI layer — worth noting as a distinction between SIEM-native detection logic and the AI enrichment layered on top of it.

---

# Resume Highlights

This project demonstrates my ability to:

- Deploy and configure a Wazuh SIEM with Windows agent enrollment and FIM
- Design and harden a systemd service (dedicated user, sandboxed filesystem access, stateful log tailing with crash-safe offset tracking)
- Integrate a third-party AI API with authentication, structured output schemas, and prompt-injection-aware system prompts
- Diagnose live, moving-target API issues (auth scheme changes, model deprecations, key format changes) by going to current documentation and API error messages rather than relying on static references
- Root-cause a silent infinite-retry livelock and a cross-system noise/quota interaction that had no single obvious error message
- Distinguish and separately resolve two different classes of API rate limiting from black-box symptoms alone
- Document a build honestly, including every dead end, for both technical and non-technical audiences

---
