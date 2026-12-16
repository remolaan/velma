# How the investigation view works

Velma is designed to answer four questions about a source:

1. **When did it start?**
2. **What did it touch?**
3. **What was it trying to do?**
4. **How did it stop?**

The `/investigate/<ip>` page turns one source’s sessions into a vertical path.
Each circle is a **node**. A node is either a single moment (first contact, stop)
or a gap-based activity phase (port sweep, credentials, console, beacon, …).

## Reading a node

| Node | Meaning |
|---|---|
| **Actor** | the source IP, country, risk, automation score, verdict and evidence |
| **First contact** | the first raw session: time, destination port, app, bytes, end reason |
| **Port sweep** | many distinct destination ports in the phase |
| **RDP/SMB/SSH credential attempts** | repeated sessions on an authentication service |
| **TLS console / web activity** | SSL/web-app sessions, often interactive or tool-driven |
| **Scheduled check-in** | low-variance timing across many sessions |
| **SIP / UDP flood** | SIP 5060 or similar UDP service abuse |
| **Outbound web + DNS flow** | inside host talking to the internet (verify owner) |
| **Service probing** | mixed/ambiguous activity |
| **Traffic stops** | last session and its end reason |

Labels under a node show the phase time range, session count, top application
and up to three top ports. Click a node to open the drawer with:

- metrics (sessions, ports, bytes, duration, top port/app),
- evidence bullets,
- a sample of raw sessions (time, port, app, bytes, end reason),
- links to the full event search, dossier and case file.

## Phase construction

Implemented in `tools/velma_web.py` (`build_story`, `_hunt_phases`,
`_hunt_kind`):

1. Sort all sessions for the source by timestamp.
2. Split wherever the gap is **> 240 seconds**.
3. Cap at **9 phases**; if there are more, merge the pairs with the smallest gap.
4. Classify each phase.
5. Merge consecutive phases of the **same kind** when the gap is **≤ 1800 s**
   (30 min), so “console, then more console” becomes one readable node.
6. Add an actor node, a first-contact node and a stop node.
7. Store up to eight sample sessions per node for the drawer.

Classification order matters:

```text
outbound verdict  → outbound
port 5060 / sip   → flood
≥ 20 unique ports → scan
CV ≤ 0.3, ≥ 5 sessions, span ≥ 600 s, ≤ 3 ports → beacon
auth port hit     → credential attempt (RDP, SMB, SSH, FTP, VNC, MSSQL, …)
ssl / web App-ID  → console
otherwise         → probe
```

Thresholds are heuristics, not proof. They are visible in the code so an analyst
can tune them for their environment.

## The graph controls

- **Click a node** — show its evidence; the timeline moves to the end of that phase.
- **Replay** — animate the path; nodes illuminate as their time is reached.
- **Scrubber** — move through the case manually.
- **Minimap rail** — jump to any node; the coloured dots match node kinds.
- **Drag / wheel** — pan and zoom the SVG.
- **Fit** — show the whole path. **Top** — return to the beginning.
- **Space** — start/pause replay when focus is not in an input.

Everything is plain SVG/JavaScript; there is no external chart library or CDN.

## Behaviour verdicts

`tools/pan_behavior.py` produces a separate, more detailed assessment per source:

- first and last contact, active minutes, peak second/minute,
- inter-arrival mean/median/CV, duration, bytes per session, zero-byte ratio,
- port sequence, sequential/random port behaviour, session endings,
- automation score (0–100) and confidence (`low`/`medium`/`high`),
- verdict families:
  - incomplete protocol crawler / port scanner
  - RDP / SMB / SSH credential bot
  - VNC / service bot
  - scheduled beacon / bot check-in
  - SIP registration/scanner bot
  - interactive TLS/console session (human-like — verify owner)
  - internal outbound flow (C2/exfil vs update — verify)
  - background / insufficient signal

The verdict is an **inference**, not an attribution. A slow interactive attacker
and a throttled automation framework can produce the same firewall metadata.
Payload, user-agent, TLS fingerprint, keyboard cadence and honeypot login results
are absent by design.

## ML triage

`tools/pan_ml.py` trains, in pure Python:

- a **binary logistic regression** for “automated vs background”,
- **one-vs-rest logistic regression** for behaviour classes,
- a first-order **Markov chain** over 5-minute stages.

The `/models` page shows the sigmoid, a feature scatter, probability distribution,
coefficients, class meanings, pattern rules, automation-score breakdown, a worked
example and the Markov matrix. Metrics are deliberately compact: labels are weak
supervision derived from the same rules, so precision/recall are triage-quality
indicators, not ground truth.

## Recommended analyst workflow

1. Open `/investigate` and sort the case wall by automation/risk.
2. Search an IP or filter by credential bots, scanners, beacons, console.
3. Open the case. Read the story sentence at the top.
4. Replay the path once to see the order of actions.
5. Click the scanning/credential node and inspect sample sessions.
6. Check the **stop** node: `tcp-rst-from-client` usually means the tool gave up;
   `aged-out` can mean a long session or missing teardown.
7. Stay on `/investigate/<ip>` and use **Evidence & sessions** for the full
   session log, beacon details and pagination.
8. Open `/events?src=<ip>` to search or export the raw evidence.
9. Verify ownership before labelling an inside host or a console session.
