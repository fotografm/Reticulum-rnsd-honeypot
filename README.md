# Reticulum rnsd Honeypot

A low-footprint honeypot for **TCP 4242** — the default port of Reticulum's
`TCPServerInterface`. It runs the real Reticulum daemon (`rnsd`) as a listening
node, captures everything that connects, and turns each connection into a
queryable record that separates genuine Reticulum peers from internet scanner
noise.

## How it works

Three small pieces, each a plain systemd service:

1. **`rnsd` listener** — the real Reticulum daemon, configured with a
   `TCPServerInterface` on `0.0.0.0:4242`, a **throwaway identity**, and
   **transport disabled** (it observes; it never relays). It accepts incoming TCP
   connections and logs Reticulum-level events (announces, link/path requests)
   for anything that speaks valid RNS.

2. **Packet capture** — `tcpdump` records every byte on port 4242 to rotating
   pcap files. This is the ground truth: source IPs, timing, and the raw payload
   of *everything*, whether it's real Reticulum or a random HTTP probe.

3. **Collector** — a small Python script (stdlib + `tshark`) parses the pcaps and
   the rnsd log into **one record per connection**, stored as **JSONL + SQLite**.
   Each connection is classified:
   - `rns` — real Reticulum (HDLC `0x7E` framing)
   - `scanner-ascii` — HTTP/TLS/banner probes (mostly printable ASCII)
   - `empty` — connected but sent nothing
   - `unknown` — binary, but not RNS framing

   It correlates each connection with its rnsd log events by source `ip:port`,
   records the real client IP, and makes **no outbound network calls** — GeoIP /
   reputation enrichment is deliberately left to an off-box step so the exposed
   machine never phones home.

Two data layers you can always fall back on: the **pcap** is the raw truth for
content; the **rnsd log** is the RNS-level interpretation.

## ⚠️ Security — read this first

This honeypot is a **deliberately-exposed listener that parses attacker-controlled
bytes with a real network daemon**. Treat the machine as **expendable and
potentially compromised**, and isolate it accordingly — this is the single most
important part of running it safely:

- Run it on its **own isolated network segment** — a dedicated VLAN, subnet, or a
  small throwaway VM — **not** on your trusted LAN.
- Firewall it so that **only inbound TCP 4242** reaches it, and its **egress is
  restricted**. At a minimum, **block it from reaching any of your internal /
  private networks** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and the
  firewall/router itself. If the honeypot is compromised, it must not be able to
  pivot to anything you care about.
- Do the **analysis and presentation elsewhere** — pull the JSONL/SQLite off-box;
  don't stand up dashboards or extra services on the honeypot itself.
- Keep the host (and hypervisor, if virtualised) patched; snapshot a clean state
  and roll back periodically.

Any stateful firewall will do — the implementation is up to you. The principle is:
**inbound 4242 only, and no egress into your trusted networks.**

## Requirements

- A Linux host or VM on an isolated segment (developed on Debian 13).
- `python3`, `tcpdump`, `tshark`, and the Reticulum stack (`rns`).
- `tcpflow` — optional, for the live payload view and the dashboard.

## Install

```sh
# 1. Packages (answer "No" to tshark's "should non-superusers capture?" prompt)
sudo apt install -y pipx tcpdump tshark
pipx install rns          # provides rnsd

# 2. rnsd config
mkdir -p ~/.reticulum
cp config/reticulum-config-example ~/.reticulum/config

# 3. Collector
sudo install -m 0755 honeypot-collector.py /usr/local/bin/honeypot-collector.py

# 4. systemd units — EDIT THEM FIRST:
#    - honeypot-capture.service: set IFACE to this host's interface (see `ip -br addr`)
#    - rnsd-honeypot.service:    set User= to the account that owns ~/.reticulum
#    - honeypot-collector.service: set HP_RNSD_LOG if rnsd runs as a non-root user
sudo cp systemd/*.service systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rnsd-honeypot.service honeypot-capture.service honeypot-collector.timer

# 5. Port-forward inbound TCP 4242 from the internet to this host on your
#    firewall/router — subject to the isolation rules in the Security section above.
```

## Usage

Query the catalogue on the host:

```sh
# tally by type
sudo sqlite3 /var/log/honeypot/honeypot.db \
  "select classification, count(*) from connections group by 1;"

# recent connections
sudo sqlite3 /var/log/honeypot/honeypot.db \
  "select src_ip, src_port, classification, client_bytes \
   from connections order by first_ts desc limit 20;"
```

Live view:

```sh
sudo tcpdump  -i <iface> -nn -A port 4242     # raw wire
sudo tcpflow -i <iface> -c port 4242 | sed -u 's/\x1b\[[0-9;]*m//g'   # reassembled payload; sed strips tcpflow's ANSI colour so it's readable on any terminal
tail -f ~/.reticulum/logfile                  # RNS-level events
```

Re-run the collector on demand (it normally runs every 10 min via the timer):

```sh
sudo python3 /usr/local/bin/honeypot-collector.py         # incremental
sudo python3 /usr/local/bin/honeypot-collector.py --all   # include the still-writing pcap
```

Outputs land in `/var/log/honeypot/`: rotating `pcap/`, `connections.jsonl`,
`honeypot.db`. Paths are overridable via `HP_PCAP_DIR` / `HP_RNSD_LOG` /
`HP_OUT_DIR`.

## How classification works

Reticulum's `TCPInterface` frames data with HDLC — flag byte `0x7E`. A connection
is tagged `rns` when the client payload begins with / contains `0x7E` framing,
`scanner-ascii` when it's mostly printable ASCII (HTTP/TLS/banner probes), `empty`
when nothing was sent, and `unknown` otherwise. The pcap keeps the raw bytes
regardless, so any connection can be re-examined by hand.

## Notes

- **Observe, not relay:** `enable_transport = No` — the node never routes traffic
  for anyone; it only listens and records.
- **Throwaway identity:** rnsd generates a fresh identity on first run; nothing
  persistent or reused.
- **No phone-home:** the collector makes zero outbound connections. Enrich with
  GeoIP / reputation off-box if you want it.

## Observing real peers (optional)

Out of the box the honeypot only catches whatever *dials in* to 4242 — mostly
internet scanners. Reticulum doesn't discover-and-connect to listening TCP
servers, so joining a network doesn't make peers connect to you. To watch **real
RNS traffic**, add an **outbound** client interface to a public Reticulum hub (see
the commented block in `config/reticulum-config-example`):

```
[[RNS Testnet Hub]]
  type = TCPClientInterface
  interface_enabled = yes
  target_host = <hub-host-or-ip>
  target_port = <hub-port>
```

`enable_transport` stays `No`, so you remain a **passive leaf** — you receive the
network's announces and path traffic but never relay for anyone. Note the traffic
then arrives on this **outbound** connection to the hub, *not* on the 4242
listener, so it shows up in the **rnsd log** (and the announce feed below), not in
the 4242 pcap/DB. Current community and testnet hubs are listed at
<https://reticulum.network> and via the Reticulum community — they come and go, so
pick a live one.

## Live dashboard (optional)

`honeypot-dashboard.py` is a tiny stdlib-only web UI that streams four live feeds
into a 2×2 grid over Server-Sent Events: the rnsd log, `tcpflow` on the hub link,
`tcpflow` on 4242, and a live **LXMF / propagation / nomadnet announce feed**
(`lxmf-announce-feed.py`, which attaches to the running rnsd as a shared-instance
client). The **:4242 pane** first replays the captured pcap history
(`HP_PCAP_DIR`, oldest-first) so it survives restarts, then follows live with each
line timestamped (`ts` from `moreutils`); per-pane scrollback is an optional `max`
in the `FEEDS` dict.

> ⚠️ This runs a service **on** the honeypot, which is the one thing the Security
> section says to avoid. It's deliberately minimal, **read-only**, makes no
> outbound calls, and every feed line is inserted with `textContent` (never HTML)
> so attacker-controlled bytes on the wire can't inject script into your browser.
> **Bind it to localhost or a management interface only — never expose it to the
> internet**, and prefer running it off-box if you can.

```sh
sudo install -m 0755 honeypot-dashboard.py lxmf-announce-feed.py /usr/local/bin/
sudo cp systemd/honeypot-dashboard.service /etc/systemd/system/
# Edit the Environment= lines in the unit: HP_IFACE, HP_LOGFILE, HP_HOST/HP_PORT,
# HP_RNS_PY (a python that can 'import RNS', e.g. your pipx venv python),
# HP_RNS_USER (the account that owns ~/.reticulum, so the announce feed can attach).
sudo systemctl daemon-reload
sudo systemctl enable --now honeypot-dashboard.service
```

Config is all via environment (`HP_IFACE`, `HP_LOGFILE`, `HP_HOST`, `HP_PORT`,
`HP_RNS_PY`, `HP_RNS_USER`, `HP_PCAP_DIR`); the four panes are an editable `FEEDS`
dict at the top of the script, each with an optional `max` scrollback. The live
`:4242` timestamps need `ts` (`sudo apt install moreutils`). Note `rns` installed
via `pipx` lives in a venv whose `python` isn't on root's `PATH` — point
`HP_RNS_PY` at it (find it from the `rnsd` entry-point's shebang).

## License

[MIT](LICENSE) © 2026 fotografm.
