# Behavioural Case Study — 2026-11-13 14:00:00 → 2026-11-13 16:08:10

**Data:** 1,254 PAN-OS TRAFFIC sessions from 30 sources. Any deployment-specific operator/test sources should be excluded before export.

## Method and limits

Every source is reconstructed from its raw sessions: first packet time, destination-port sequence, application ID, byte counts, durations, end reasons, inter-arrival timing and activity phases. Automation is inferred from those patterns, because PAN TRAFFIC logs carry no payload, HTTP headers, user-agent, TLS SNI or keystrokes.

| Signal | Automated | Human / interactive |
|---|---|---|
| Timing | fixed gaps, CV < 0.3, or >1 session/s | irregular, long think-time gaps |
| Payload | fixed size, zero-byte, no completed session | varied sizes, real TLS/HTTP sessions |
| Target | one port or full sweep | few endpoints, repeated navigation |
| Duration | seconds, torn down by client | minutes to hours, graceful FIN |

**LLM-driven agents cannot be proven or excluded from TRAFFIC logs.** An LLM using a browser/tool looks like a slow interactive human at this layer: varied gaps, HTTPS, few endpoints. Distinguishing it needs HTTP request logs, user-agent, JA3/JA4, payload capture or honeypot command history.

## Verdict summary

| Behaviour family | Sources |
|---|---:|
| scheduled beacon / bot check-in | 2 |
| incomplete protocol crawler | 1 |
| interactive TLS/console session | 1 |
| SIP registration/scanner bot | 1 |
| internal outbound flow | 1 |
| RDP credential/exploit bot | 1 |
| SMB credential/exploit bot | 1 |

Flagged sources: **8** of 30. Full per-source verdicts are in `behavior.json` and on `/behavior`.

## Case studies

### 1. `203.0.113.45` — incomplete protocol crawler (automated)

**Bulgaria** · risk 52.0 · label `port_scan` · automation score **75/100** · confidence high

Flags: `fast_scan`, `wide_sweep`

Active 14:00:00 → 14:19:57 (20 min, 20 active minutes); 400 sessions, 72.0 KB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:00:00 | 664 | incomplete | 180 | 1s | tcp-rst-from-client |
| 14:00:03 | 809 | incomplete | 180 | 1s | tcp-rst-from-client |
| 14:00:06 | 99 | incomplete | 180 | 1s | tcp-rst-from-client |
| 14:00:09 | 193 | incomplete | 180 | 1s | tcp-rst-from-client |
| 14:00:12 | 119 | incomplete | 180 | 1s | tcp-rst-from-client |
| 14:00:15 | 440 | incomplete | 180 | 1s | tcp-rst-from-client |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:00:00–14:19:57 | 19.9 | 400 | 0.33 | 493, 150, 310, 409 | incomplete |

**Fingerprint**

- ports: 334 distinct; top `493` = 0.8% of sessions; sequentiality 0.01
- timing: median gap 3 s, mean 3.0 s, CV 0.0; 1 activity phase(s)
- interaction: app `incomplete` (100.0%), proto `tcp`, 180.0 B/session, zero-byte 0.0%, duration mean 1.0 s / max 1 s
- endings: `tcp-rst-from-client` ×400

**Why this verdict**

- 334 distinct destination ports, 100.0% identified as incomplete
- no single target port dominates (top port 493 at 0.8%)
- ~20.1 sessions/min, median gap 3.0 s
- small fixed-size probes, no completed application session

### 2. `203.0.113.10` — interactive TLS/console session (human-like — verify owner)

**Sri Lanka** · risk 34.1 · label `beacon` · automation score **5/100** · confidence medium

Flags: `probe`, `web_console`, `beacon`

Active 14:02:00 → 15:44:00 (102 min, 18 active minutes); 18 sessions, 7.9 MB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:02:00 | 64297 | ssl | 420,000 | 60s | aged-out |
| 14:08:00 | 64297 | ssl | 422,000 | 60s | aged-out |
| 14:14:00 | 64297 | ssl | 424,000 | 60s | aged-out |
| 14:20:00 | 64297 | ssl | 426,000 | 60s | aged-out |
| 14:26:00 | 64297 | ssl | 428,000 | 60s | aged-out |
| 14:32:00 | 64297 | ssl | 430,000 | 60s | aged-out |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:02:00–14:02:00 | 0.0 | 1 | 1.0 | 64297 | ssl |
| 2 | 14:08:00–14:08:00 | 0.0 | 1 | 1.0 | 64297 | ssl |
| 3 | 14:14:00–14:14:00 | 0.0 | 1 | 1.0 | 64297 | ssl |
| 4 | 14:20:00–14:20:00 | 0.0 | 1 | 1.0 | 64297 | ssl |
| 5 | 14:26:00–14:26:00 | 0.0 | 1 | 1.0 | 64297 | ssl |
| 6 | 14:32:00–14:32:00 | 0.0 | 1 | 1.0 | 64297 | ssl |
| 7 | 14:38:00–14:38:00 | 0.0 | 1 | 1.0 | 64297 | ssl |
| 8 | 14:44:00–14:44:00 | 0.0 | 1 | 1.0 | 64297 | ssl |

**Fingerprint**

- ports: 1 distinct; top `64297` = 100.0% of sessions; sequentiality 0.0
- timing: median gap 360 s, mean 360.0 s, CV 0.0; 18 activity phase(s)
- interaction: app `ssl` (100.0%), proto `tcp`, 437000.0 B/session, zero-byte 0.0%, duration mean 60.0 s / max 60 s
- endings: `aged-out` ×18

**Why this verdict**

- 18 TLS sessions, 7.9 MB over 1.7 h
- median gap 360 s, 18 quiet/navigation phases
- long sessions (mean 60 s, max 60 s) with graceful FINs
- only 1 destination port(s), dominated by 64297 (100.0%)

### 3. `203.0.113.99` — SIP registration/scanner bot (low-rate; heuristic label 'flood')

**India** · risk 30.4 · label `flood` · automation score **35/100** · confidence high

Flags: `service_flood`, `beacon`

Active 14:00:10 → 14:39:40 (40 min, 40 active minutes); 80 sessions, 72.0 KB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:00:10 | 5060 | sip | 900 | 2s | aged-out |
| 14:00:40 | 5060 | sip | 900 | 2s | aged-out |
| 14:01:10 | 5060 | sip | 900 | 2s | aged-out |
| 14:01:40 | 5060 | sip | 900 | 2s | aged-out |
| 14:02:10 | 5060 | sip | 900 | 2s | aged-out |
| 14:02:40 | 5060 | sip | 900 | 2s | aged-out |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:00:10–14:39:40 | 39.5 | 80 | 0.03 | 5060 | sip |

**Fingerprint**

- ports: 1 distinct; top `5060` = 100.0% of sessions; sequentiality 0.0
- timing: median gap 30 s, mean 30.0 s, CV 0.0; 1 activity phase(s)
- interaction: app `sip` (100.0%), proto `udp`, 900.0 B/session, zero-byte 0.0%, duration mean 2.0 s / max 2 s
- endings: `aged-out` ×80

**Why this verdict**

- 80 sessions on 5060/udp (100.0% of source traffic)
- effective rate 2.0/min, peak 1 sessions/s, mean 900 B per session
- median gap 30.00 s, CV 0.0

### 4. `10.0.0.10` — internal outbound flow (C2/exfil vs update — verify)

**United States** · risk 20.0 · label `outbound_anomaly` · automation score **50/100** · confidence medium

Flags: `outbound_anomaly`

Active 14:01:00 → 14:29:00 (28 min, 8 active minutes); 8 sessions, 62.8 MB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:01:00 | 53 | dns | 7,500,000 | 30s | aged-out |
| 14:05:00 | 443 | ssl | 7,600,000 | 30s | aged-out |
| 14:09:00 | 443 | ssl | 7,700,000 | 30s | aged-out |
| 14:13:00 | 53 | dns | 7,800,000 | 30s | aged-out |
| 14:17:00 | 443 | ssl | 7,900,000 | 30s | aged-out |
| 14:21:00 | 443 | ssl | 8,000,000 | 30s | aged-out |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:01:00–14:01:00 | 0.0 | 1 | 1.0 | 53 | dns |
| 2 | 14:05:00–14:05:00 | 0.0 | 1 | 1.0 | 443 | ssl |
| 3 | 14:09:00–14:09:00 | 0.0 | 1 | 1.0 | 443 | ssl |
| 4 | 14:13:00–14:13:00 | 0.0 | 1 | 1.0 | 53 | dns |
| 5 | 14:17:00–14:17:00 | 0.0 | 1 | 1.0 | 443 | ssl |
| 6 | 14:21:00–14:21:00 | 0.0 | 1 | 1.0 | 443 | ssl |
| 7 | 14:25:00–14:25:00 | 0.0 | 1 | 1.0 | 53 | dns |
| 8 | 14:29:00–14:29:00 | 0.0 | 1 | 1.0 | 443 | ssl |

**Fingerprint**

- ports: 2 distinct; top `443` = 62.5% of sessions; sequentiality 0.0
- timing: median gap 240 s, mean 240.0 s, CV 0.0; 8 activity phase(s)
- interaction: app `ssl` (62.5%), proto `tcp`, 7850000.0 B/session, zero-byte 0.0%, duration mean 30.0 s / max 30 s
- endings: `aged-out` ×8

**Why this verdict**

- 8 outbound sessions, 62.8 MB over 0.5 h
- top destination port 443 (62.5% of this source), app `ssl`
- peak 1 sessions/s, median gap 240.0 s, CV 0.0
- fixed-interval side flows were flagged as beacons by the research stage

### 5. `198.51.100.23` — RDP credential/exploit bot

**Netherlands** · risk 19.5 · label `credential_attack` · automation score **65/100** · confidence medium

Flags: `credential_attack`, `beacon`

Active 14:00:05 → 15:39:45 (100 min, 100 active minutes); 300 sessions, 124.5 KB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:00:05 | 3389 | ms-rdp | 415 | 16s | tcp-rst-from-client |
| 14:00:25 | 3389 | ms-rdp | 415 | 16s | tcp-rst-from-client |
| 14:00:45 | 3389 | ms-rdp | 415 | 16s | tcp-rst-from-client |
| 14:01:05 | 3389 | ms-rdp | 415 | 16s | tcp-rst-from-client |
| 14:01:25 | 3389 | ms-rdp | 415 | 16s | tcp-rst-from-client |
| 14:01:45 | 3389 | ms-rdp | 415 | 16s | tcp-rst-from-client |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:00:05–15:39:45 | 99.7 | 300 | 0.05 | 3389 | ms-rdp |

**Fingerprint**

- ports: 1 distinct; top `3389` = 100.0% of sessions; sequentiality 0.0
- timing: median gap 20 s, mean 20.0 s, CV 0.0; 1 activity phase(s)
- interaction: app `ms-rdp` (100.0%), proto `tcp`, 415.0 B/session, zero-byte 0.0%, duration mean 16.0 s / max 16 s
- endings: `tcp-rst-from-client` ×300

**Why this verdict**

- 300 sessions all to 3389/RDP
- median gap 20.0 s, CV 0.0, peak 1/s
- mean payload 415 B, duration 16.0 s, no completed session

### 6. `192.0.2.77` — SMB credential/exploit bot

**Russia** · risk 18.2 · label `credential_attack` · automation score **65/100** · confidence medium

Flags: `credential_attack`, `beacon`

Active 14:00:20 → 15:44:05 (104 min, 105 active minutes); 250 sessions, 150.0 KB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:00:20 | 445 | ms-ds-smb-base | 600 | 12s | tcp-rst-from-client |
| 14:00:45 | 445 | ms-ds-smb-base | 600 | 12s | tcp-rst-from-client |
| 14:01:10 | 445 | ms-ds-smb-base | 600 | 12s | tcp-rst-from-client |
| 14:01:35 | 445 | ms-ds-smb-base | 600 | 12s | tcp-rst-from-client |
| 14:02:00 | 445 | ms-ds-smb-base | 600 | 12s | tcp-rst-from-client |
| 14:02:25 | 445 | ms-ds-smb-base | 600 | 12s | tcp-rst-from-client |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:00:20–15:44:05 | 103.8 | 250 | 0.04 | 445 | ms-ds-smb-base |

**Fingerprint**

- ports: 1 distinct; top `445` = 100.0% of sessions; sequentiality 0.0
- timing: median gap 25 s, mean 25.0 s, CV 0.0; 1 activity phase(s)
- interaction: app `ms-ds-smb-base` (100.0%), proto `tcp`, 600.0 B/session, zero-byte 0.0%, duration mean 12.0 s / max 12 s
- endings: `tcp-rst-from-client` ×250

**Why this verdict**

- 250 sessions all to 445/SMB
- median gap 25.0 s, CV 0.0, peak 1/s
- mean payload 600 B, duration 12.0 s, no completed session

### 7. `198.51.100.5` — scheduled beacon / bot check-in

**Germany** · risk 12.6 · label `beacon` · automation score **70/100** · confidence high

Flags: `beacon`

Active 14:00:08 → 14:14:01 (14 min, 15 active minutes); 120 sessions, 144.0 KB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:00:08 | 80 | web-browsing | 1,200 | 1s | tcp-rst-from-client |
| 14:00:15 | 443 | web-browsing | 1,200 | 1s | tcp-rst-from-client |
| 14:00:22 | 8080 | web-browsing | 1,200 | 1s | tcp-rst-from-client |
| 14:00:29 | 8443 | web-browsing | 1,200 | 1s | tcp-rst-from-client |
| 14:00:36 | 80 | web-browsing | 1,200 | 1s | tcp-rst-from-client |
| 14:00:43 | 443 | web-browsing | 1,200 | 1s | tcp-rst-from-client |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:00:08–14:14:01 | 13.9 | 120 | 0.14 | 80, 443, 8080, 8443 | web-browsing |

**Fingerprint**

- ports: 4 distinct; top `80` = 25.0% of sessions; sequentiality 0.0
- timing: median gap 7 s, mean 7.0 s, CV 0.0; 1 activity phase(s)
- interaction: app `web-browsing` (100.0%), proto `tcp`, 1200.0 B/session, zero-byte 0.0%, duration mean 1.0 s / max 1 s
- endings: `tcp-rst-from-client` ×120

**Why this verdict**

- 120 sessions at median 7 s (CV 0.0)
- fixed cadence over 0.2 h
- port 80 (unknown)

### 8. `198.51.100.88` — scheduled beacon / bot check-in

**United States** · risk 12.1 · label `beacon` · automation score **70/100** · confidence high

Flags: `beacon`

Active 14:00:30 → 15:50:30 (110 min, 12 active minutes); 12 sessions, 38.4 KB, peak 1 sessions/s.

**First contact**

| time | dport | app | bytes | elapsed | end |
|---|---:|---|---:|---:|---|
| 14:00:30 | 5900 | vnc | 3,200 | 25s | tcp-rst-from-client |
| 14:10:30 | 5900 | vnc | 3,200 | 25s | tcp-rst-from-client |
| 14:20:30 | 5900 | vnc | 3,200 | 25s | tcp-rst-from-client |
| 14:30:30 | 5900 | vnc | 3,200 | 25s | tcp-rst-from-client |
| 14:40:30 | 5900 | vnc | 3,200 | 25s | tcp-rst-from-client |
| 14:50:30 | 5900 | vnc | 3,200 | 25s | tcp-rst-from-client |

**Progression**

| phase | window | min | sessions | rate/s | top ports | apps |
|---:|---|---:|---:|---:|---|---|
| 1 | 14:00:30–14:00:30 | 0.0 | 1 | 1.0 | 5900 | vnc |
| 2 | 14:10:30–14:10:30 | 0.0 | 1 | 1.0 | 5900 | vnc |
| 3 | 14:20:30–14:20:30 | 0.0 | 1 | 1.0 | 5900 | vnc |
| 4 | 14:30:30–14:30:30 | 0.0 | 1 | 1.0 | 5900 | vnc |
| 5 | 14:40:30–14:40:30 | 0.0 | 1 | 1.0 | 5900 | vnc |
| 6 | 14:50:30–14:50:30 | 0.0 | 1 | 1.0 | 5900 | vnc |
| 7 | 15:00:30–15:00:30 | 0.0 | 1 | 1.0 | 5900 | vnc |
| 8 | 15:10:30–15:10:30 | 0.0 | 1 | 1.0 | 5900 | vnc |

**Fingerprint**

- ports: 1 distinct; top `5900` = 100.0% of sessions; sequentiality 0.0
- timing: median gap 600 s, mean 600.0 s, CV 0.0; 12 activity phase(s)
- interaction: app `vnc` (100.0%), proto `tcp`, 3200.0 B/session, zero-byte 0.0%, duration mean 25.0 s / max 25 s
- endings: `tcp-rst-from-client` ×12

**Why this verdict**

- 12 sessions at median 600 s (CV 0.0)
- fixed cadence over 1.8 h
- port 5900 (VNC)

## Cross-case patterns

1. **Port sweeps / protocol crawlers (1 sources).** Examples: `203.0.113.45`. These touch many distinct ports with small, uniform probes. A protocol-specific crawler may keep one App-ID while walking random high ports, so port-based rules alone can miss it.
2. **Credential / exploit hammering (2 sources).** Examples: `198.51.100.23`, `192.0.2.77`. Repeated sessions on one authentication service, fixed payload size and short durations indicate a tool rather than a person typing passwords.
3. **Scheduled check-ins (2 sources).** Examples: `198.51.100.5`, `198.51.100.88`. Low inter-arrival variance (CV < 0.3) across many sessions is machine scheduling. Isolated members can look low-risk; only the cohort reveals the pattern.
4. **Flood-labelled sources (1 sources).** Examples: `203.0.113.99`. A 'flood' label here reflects target concentration (for example SIP/5060), not necessarily packet rate. Check cadence before calling it volumetric.
5. **Console / interactive sessions (1 sources).** Examples: `203.0.113.10`. Long TLS sessions with minute-scale gaps can be an operator, a compromised console or a tool driving a browser. Verify ownership before calling it malicious; this layer cannot distinguish an LLM agent from a careful human.

## Answering 'bot, LLM or person?'

- **Bots: likely** for high-rate scans, credential hammering and fixed-cadence beacons. Timing and payload constancy are strong automation signals, not proof of intent.
- **Humans: possible** for console-like sessions; traffic logs show pauses and real TLS payloads, but cannot identify a person.
- **LLM agents: unproven either way.** A cautious LLM-driven attacker can mimic human gaps and use HTTPS, producing the same console-like pattern. To settle it you need one of: reverse-proxy access logs with user-agent, TLS fingerprint (JA3/JA4), HTTP request bodies, or T-Pot shell/command history.

## What to collect next

1. THREAT logs and IDS alerts for the same window (exploit/malware stages).
2. HTTP/TLS metadata: user-agent, SNI, JA3/JA4, request paths.
3. Honeypot payloads and Cowrie/Dionaea session transcripts.
4. A 24 h+ TRAFFIC window to measure persistence and re-visits per source.
5. Ownership confirmation for any console or internal host before escalation.
