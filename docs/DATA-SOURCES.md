# Data sources and field mapping

## Where the data comes from

Velma analyzes **firewall session metadata**, not packet captures.

```text
attacker ──► Palo Alto PA-series firewall ──► T-Pot honeypot VLAN
                    │
                    └── TRAFFIC log (one row per session)
```

- The **honeypot** is a T-Pot installation (Cowrie, Dionaea, Honeyd, etc.).
  Every inbound connection is unauthorized by definition.
- The **Palo Alto firewall** is configured monitor-only for that segment. It
  records session metadata and forwards/permits traffic to the honeypots.
- Velma reads a **PAN-OS TRAFFIC log CSV export**. The firewall is the sensor;
  the honeypot provides the target and the reason to treat the traffic as hostile.
- There is no packet capture, no payload, no user-agent, no TLS fingerprint,
  no Cowrie command log and no IDS/THREAT log in the default pipeline.

This distinction matters: a verdict like “credential bot” describes session
behaviour, not a confirmed login or exploit.

## CSV columns used

The loader (`tools/pan_research.py`) reads these headers. Extra columns are
ignored; missing optional columns become empty values.

| CSV column | Meaning | Used for |
|---|---|---|
| `Receive Time` | session end/receive timestamp (`YYYY/MM/DD HH:MM:SS`) | ordering, rates, timeline |
| `Source address` | original source IP | source identity |
| `Destination address` | destination IP (honeypot/NAT address) | destination analysis |
| `Source Port` | original source port | session detail |
| `Destination Port` | destination service port | service, port sweep, auth detection |
| `Application` | PAN App-ID (e.g. `ms-rdp`, `ssl`, `sip`) | app mix, phase classification |
| `IP Protocol` | `tcp`, `udp`, `icmp` (or PAN numeric form) | protocol stats |
| `Action` | `allow`, `deny`, etc. | monitor-only; “allow” is normal |
| `Bytes` | total session bytes | volume, payload-size fingerprint |
| `Bytes Sent` / `Bytes Received` | direction split | optional detail |
| `Packets` | packet count | optional detail |
| `Elapsed Time (sec)` | session duration | timing fingerprint |
| `Rule` | firewall rule name | raw events, zone context |
| `Source Zone` / `Destination Zone` | e.g. `INTERNET` → `SERVER_LAN` | inbound vs outbound |
| `Session End Reason` | `tcp-rst-from-client`, `aged-out`, `tcp-fin`, … | how the interaction ended |
| `Source Country` | PAN geo-IP country | case card / dossier label |

Optional PAN columns (`NAT Source IP`, `NAT Destination IP`, `Session ID`,
`Repeat Count`, `Threat/Content Type`, `Type`, etc.) are preserved by the export
but are not required to run the analysis.

## Zones and NAT

A typical deployment:

- `INTERNET` → `SERVER_LAN`: attacker reaches a public/NAT address; the firewall
  forwards to a honeypot VM.
- `SERVER_LAN` → `INTERNET`: outbound flows from an internal host. These are
  flagged as `outbound_anomaly` only when one destination exceeds 50 MB, and are
  marked **“verify owner”** rather than “malicious”.
- Public/NAT address and inside addresses are deployment-specific. Do not commit
  them. Use placeholders in docs and `.env` files.

Velma identifies sources by the original `Source address`. NAT is not used to
merge identities, because multiple external hosts can share a NAT address.

## `events.json` contract

`pan_research.py` writes:

```json
{
  "203.0.113.45": [
    [1794550371, "198.51.100.10", "3389", "51544", "tcp", "ms-rdp",
     "allow", 415, 16, "tcp-rst-from-client", "SERVER_WEB_IN"]
  ]
}
```

Tuple order:

```text
0 timestamp (epoch seconds)
1 destination IP
2 destination port
3 source port
4 protocol
5 application
6 action
7 bytes
8 elapsed seconds
9 session end reason
10 rule
```

The source IP is the dictionary key. This compact shape keeps a 65k-session
dataset manageable in memory and in JSON.

## `research.json` contract (outline)

```json
{
  "meta":       { "start": "...", "end": "...", "sessions": 0, "sources": 0 },
  "dossiers":   [ { "src": "...", "risk": 0, "sessions": 0, "ports": [], ... } ],
  "campaigns":  [ ... ],
  "coordinated":[ ... ]
}
```

Per-source dossiers include counts, ports, apps, end reasons, entropy, timing,
beacons, chain stages, risk and weak labels. See the generator in
`tools/pan_research.py` for every field.

## Exporting from PAN-OS

1. **Monitor → Traffic**.
2. Filter to the honeypot destination zone or the relevant rules.
3. Choose the analysis window (start with 24 h; longer windows need more RAM).
4. Export **CSV** with the columns above.
5. Save under `exports/` locally — this directory is git-ignored.

```bash
python3 tools/run_pipeline.sh exports/pan-2026-11-13.csv analysis
python3 tools/velma_web.py --data analysis --host 127.0.0.1 --port 8080
```

For multi-day data, export in chunks and concatenate them, keeping one header.

## Optional live syslog capture

`tools/syslog_capture.py` is a small debug helper that listens for PAN syslog over
UDP/TCP (for example UDP 1514 when 514 is unavailable) and writes newline-delimited
messages. It is **not** wired into the analysis pipeline. Live ingestion is left
to a production log shipper (Alloy/Vector/Fluent Bit → Loki/Elasticsearch).

```bash
python3 tools/syslog_capture.py --port 1514 --out data/syslog-capture/udp1514.log
```

## Demo data

`tools/make_demo_data.py` generates a synthetic PAN CSV using only RFC 5737
documentation ranges and a private `10.0.0.10` host. It includes a scanner, RDP
and SMB credential bots, a SIP bot, VNC and web beacons, a TLS console session,
an outbound flow and benign background sources. It is safe to commit.

## Privacy and safety

- Never commit real firewall exports, `analysis/` output or `events.json`.
- Public IPs can identify victims or the operator; treat them as sensitive.
- The app is read-only and serves precomputed JSON; it does not query PAN-OS.
- Monitor-only means there is no “blocked” metric. Do not present “allow” rows as
  successful compromises.
