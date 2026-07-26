#!/usr/bin/env python3
"""
honeypot-collector — turn the Port-4242 rnsd honeypot's pcaps + rnsd log into
structured per-connection records (JSONL + SQLite). Runs ON the honeypot.

OPSEC: makes NO outbound network calls. GeoIP/reputation enrichment is deliberately
left to an off-box step, so the breached box never phones home.

Sources
  pcaps    : /var/log/honeypot/pcap/4242-*.pcap   (tcpdump, tcp port 4242)
  rnsd log : ~/.reticulum/logfile                 (rnsd -s, verbose)
Outputs
  /var/log/honeypot/connections.jsonl   (append-only, one JSON object per connection)
  /var/log/honeypot/honeypot.db         (SQLite: connections + processed_pcaps)

Deps: python3 stdlib + tshark (already installed).
Idempotent — each rotated pcap is parsed once (tracked in SQLite); the newest
(still-being-written) pcap is skipped unless you pass --all.

Usage:  sudo python3 honeypot-collector.py           # incremental
        sudo python3 honeypot-collector.py --all      # include the live pcap too
"""
import os, sys, re, json, glob, time, sqlite3, subprocess
from pathlib import Path

PCAP_DIR      = os.environ.get("HP_PCAP_DIR", "/var/log/honeypot/pcap")
RNSD_LOG      = os.environ.get("HP_RNSD_LOG", "/home/user/.reticulum/logfile")
OUT_DIR       = os.environ.get("HP_OUT_DIR",  "/var/log/honeypot")
JSONL         = os.path.join(OUT_DIR, "connections.jsonl")
DB            = os.path.join(OUT_DIR, "honeypot.db")
HONEYPOT_PORT = 4242
MAX_PAYLOAD   = 512          # bytes of client->server payload to retain

def db_init():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS connections(
      key TEXT PRIMARY KEY,            -- <pcapbasename>:<tcp.stream>
      first_ts REAL, last_ts REAL, duration REAL,
      src_ip TEXT, src_port INTEGER,
      client_bytes INTEGER, server_bytes INTEGER,
      syn INTEGER, fin INTEGER,
      classification TEXT,             -- rns | scanner-ascii | empty | unknown
      payload_hex TEXT,                -- first bytes client->server
      rnsd_events TEXT,                -- JSON list of matched rnsd log lines
      pcap TEXT
    );
    CREATE TABLE IF NOT EXISTS processed_pcaps(name TEXT PRIMARY KEY, ts REAL);
    CREATE INDEX IF NOT EXISTS idx_src ON connections(src_ip);
    CREATE INDEX IF NOT EXISTS idx_class ON connections(classification);
    """)
    con.commit()
    return con

def parse_rnsd_log():
    """Best-effort map 'ip:port' -> [rnsd log lines mentioning that client]."""
    events = {}
    if not os.path.exists(RNSD_LOG):
        return events
    pat = re.compile(r"Honeypot TCP 4242/(\d{1,3}(?:\.\d{1,3}){3}):(\d+)")
    try:
        with open(RNSD_LOG, errors="replace") as f:
            for line in f:
                m = pat.search(line)
                if m:
                    events.setdefault(f"{m.group(1)}:{m.group(2)}", []).append(line.strip())
    except OSError as e:
        sys.stderr.write(f"warn: cannot read rnsd log {RNSD_LOG}: {e}\n")
    return events

def tshark_rows(pcap):
    cmd = ["tshark", "-r", pcap, "-n", "-Y", f"tcp.port=={HONEYPOT_PORT}",
           "-T", "fields",
           "-e", "tcp.stream", "-e", "frame.time_epoch",
           "-e", "ip.src", "-e", "tcp.srcport", "-e", "tcp.dstport",
           "-e", "tcp.len", "-e", "tcp.flags.syn", "-e", "tcp.flags.fin",
           "-e", "tcp.payload", "-E", "separator=|"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as e:
        sys.stderr.write(f"warn: tshark failed on {pcap}: {e}\n")
        return
    for line in out.stdout.splitlines():
        yield (line.split("|") + [""] * 9)[:9]

def classify(payload: bytes) -> str:
    if not payload:
        return "empty"
    # RNS TCPInterface frames with HDLC: flag byte 0x7E (and escape 0x7D).
    if payload[:1] == b"\x7e" or payload.count(b"\x7e") >= 2:
        return "rns"
    printable = sum(32 <= c < 127 for c in payload)
    if printable / len(payload) > 0.8:
        return "scanner-ascii"     # HTTP/TLS-hello/banner probes etc.
    return "unknown"

def process_pcap(con, pcap, rnsd_events):
    base = os.path.basename(pcap)
    streams = {}
    for sid, ts, src, sport, dport, tlen, syn, fin, data in tshark_rows(pcap):
        if not sid:
            continue
        s = streams.setdefault(sid, dict(first=None, last=None, src_ip=None,
                                         src_port=None, cbytes=0, sbytes=0,
                                         syn=0, fin=0, payload=b""))
        try:
            t = float(ts)
            s["first"] = t if s["first"] is None else min(s["first"], t)
            s["last"]  = t if s["last"]  is None else max(s["last"], t)
        except ValueError:
            pass
        try:
            length = int(tlen) if tlen else 0
        except ValueError:
            length = 0
        to_honeypot = (dport == str(HONEYPOT_PORT))   # packet toward :4242 = client->server
        if to_honeypot:
            if src:
                s["src_ip"] = src
                s["src_port"] = int(sport) if sport.isdigit() else None
            s["cbytes"] += length
            if data and len(s["payload"]) < MAX_PAYLOAD:
                try:
                    s["payload"] += bytes.fromhex(data.replace(":", ""))
                except ValueError:
                    pass
        else:
            s["sbytes"] += length
        if syn == "1": s["syn"] = 1
        if fin == "1": s["fin"] = 1

    cur, n_new = con.cursor(), 0
    for sid, s in streams.items():
        if not s["src_ip"]:
            continue
        payload = s["payload"][:MAX_PAYLOAD]
        rec = dict(
            key=f"{base}:{sid}",
            first_ts=s["first"], last_ts=s["last"],
            duration=(s["last"] - s["first"]) if s["first"] and s["last"] else None,
            src_ip=s["src_ip"], src_port=s["src_port"],
            client_bytes=s["cbytes"], server_bytes=s["sbytes"],
            syn=s["syn"], fin=s["fin"],
            classification=classify(payload),
            payload_hex=payload.hex(),
            rnsd_events=rnsd_events.get(f'{s["src_ip"]}:{s["src_port"]}', []),
            pcap=base,
        )
        try:
            cur.execute(
                """INSERT OR IGNORE INTO connections
                   (key,first_ts,last_ts,duration,src_ip,src_port,client_bytes,
                    server_bytes,syn,fin,classification,payload_hex,rnsd_events,pcap)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (rec["key"], rec["first_ts"], rec["last_ts"], rec["duration"],
                 rec["src_ip"], rec["src_port"], rec["client_bytes"], rec["server_bytes"],
                 rec["syn"], rec["fin"], rec["classification"], rec["payload_hex"],
                 json.dumps(rec["rnsd_events"]), rec["pcap"]))
            if cur.rowcount:
                n_new += 1
                with open(JSONL, "a") as j:
                    j.write(json.dumps(rec) + "\n")
        except sqlite3.Error as e:
            sys.stderr.write(f"warn: db error {rec['key']}: {e}\n")
    con.commit()
    return n_new

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    con = db_init()
    done = {r[0] for r in con.execute("SELECT name FROM processed_pcaps")}
    rnsd_events = parse_rnsd_log()
    pcaps = sorted(glob.glob(os.path.join(PCAP_DIR, "4242-*.pcap")))
    force_all = "--all" in sys.argv
    live = pcaps[-1] if (pcaps and not force_all) else None   # skip the writing file
    total_new = total_pcaps = 0
    for p in pcaps:
        name = os.path.basename(p)
        if name in done or p == live:
            continue
        total_new += process_pcap(con, p, rnsd_events)
        con.execute("INSERT OR IGNORE INTO processed_pcaps VALUES(?,?)", (name, time.time()))
        con.commit()
        total_pcaps += 1
    print(f"processed {total_pcaps} pcap(s), {total_new} new connection(s).")
    print(f"  DB    : {DB}")
    print(f"  JSONL : {JSONL}")
    # quick standing tally
    rows = con.execute("SELECT classification, COUNT(*) FROM connections GROUP BY classification").fetchall()
    if rows:
        print("  totals by classification: " + ", ".join(f"{c}={n}" for c, n in rows))

if __name__ == "__main__":
    main()
