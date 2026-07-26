#!/usr/bin/env python3
# Optional live dashboard for the rnsd honeypot: a 2x2 web grid that streams feeds
# over Server-Sent Events. Python stdlib only, READ-ONLY.
#
# SECURITY MODEL: running any service on the exposed honeypot cuts against the
# "do presentation off-box" rule in the README. This is deliberately minimal and
# read-only, and every feed line is inserted into the page via textContent (never
# HTML), so attacker-controlled bytes on the wire cannot inject script into your
# browser. Bind it to localhost or a management interface ONLY and never expose it
# to the internet. Running it off-box (streaming from the honeypot) is safer still.
#
# Config via environment:
#   HP_IFACE     capture interface           (default eth0)
#   HP_LOGFILE   rnsd logfile path           (default ~/.reticulum/logfile)
#   HP_HOST      bind address                (default 127.0.0.1)
#   HP_PORT      bind port                   (default 8000)
#   HP_RNS_PY    python that can import RNS   (default python3; set to a pipx/venv python)
#   HP_RNS_USER  run the announce feed as this user (default: current user)
#   HP_PCAP_DIR  dir of rotating 4242 pcaps  (default /var/log/honeypot/pcap; feeds :4242 history)
import json, os, re, signal, subprocess, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IFACE    = os.environ.get("HP_IFACE", "eth0")
LOGFILE  = os.environ.get("HP_LOGFILE", os.path.expanduser("~/.reticulum/logfile"))
HOST     = os.environ.get("HP_HOST", "127.0.0.1")
PORT     = int(os.environ.get("HP_PORT", "8000"))
RNS_PY   = os.environ.get("HP_RNS_PY", "python3")
RNS_USER = os.environ.get("HP_RNS_USER", "")
PCAP     = os.environ.get("HP_PCAP_DIR", "/var/log/honeypot/pcap")
ANSI     = re.compile(r"\x1b\[[0-9;]*m")
HERE     = os.path.dirname(os.path.abspath(__file__))

def as_user(cmd):
    return (["runuser","-u",RNS_USER,"--"] + cmd) if RNS_USER else cmd

# ---- Edit these four panes to taste. mode "stream" = long-running (append);
#      mode "poll" = re-run every 'interval' seconds and replace the pane.
#      The "hub" pane assumes an outbound client interface to a testnet hub on
#      4965 (see the config example) — change the port to match yours. ----
FEEDS = {
  "logfile":  {"title": "rnsd logfile - RNS events", "mode": "stream",
               "cmd": ["stdbuf","-oL","tail","-n","200","-F",LOGFILE]},
  "hub":      {"title": "tcpflow :4965 - outbound hub link", "mode": "stream",
               "cmd": ["tcpflow","-i",IFACE,"-c","-X","/dev/null","port","4965"]},
  "bait4242": {"title": "tcpflow :4242 - honeypot listener (history + timestamped live)", "mode": "stream", "max": 100000,
               "cmd": ["bash","-c",
                       'echo "=== captured 4242 history (oldest first, reassembled) ==="; '
                       'for f in $(ls -1 ' + PCAP + '/4242-*.pcap 2>/dev/null | sort); do tcpflow -r "$f" -c -X /dev/null port 4242 2>/dev/null; done; '
                       'echo "=== live (each line timestamped on arrival; needs moreutils ts) ==="; '
                       'tcpflow -i ' + IFACE + ' -c -X /dev/null port 4242 2>/dev/null | ts "%F %T"']},
  "announces":{"title": "live announces - LXMF / propagation / nomadnet", "mode": "stream",
               "cmd": as_user([RNS_PY, os.path.join(HERE,"lxmf-announce-feed.py")])},
}
ORDER = ["logfile","hub","bait4242","announces"]

def clean(s): return ANSI.sub("", s).replace("\r","")

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>rnsd honeypot - live</title>
<style>
 html,body{margin:0;height:100%;background:#0b0e13;color:#cfe3ff;font:12px/1.35 ui-monospace,Menlo,Consolas,monospace}
 #grid{display:grid;grid-template-columns:1fr 1fr;grid-template-rows:1fr 1fr;gap:6px;height:100vh;box-sizing:border-box;padding:6px}
 .q{display:flex;flex-direction:column;border:1px solid #223;border-radius:8px;overflow:hidden;background:#0e131b}
 .q h2{margin:0;padding:6px 10px;font-size:12px;font-weight:600;background:#152033;color:#8ecbff;border-bottom:1px solid #223}
 .q pre{margin:0;flex:1;overflow:auto;padding:8px 10px;white-space:pre-wrap;word-break:break-all}
 .dot{float:right}
</style></head><body><div id=grid></div>
<script>
const FEEDS=__FEEDS__, MAX=600;   // per-feed cap via f.max (see FEEDS)
for(const f of FEEDS){
  const q=document.createElement('div');q.className='q';
  q.innerHTML='<h2><span class="t"></span><span class="dot">o</span></h2><pre></pre>';
  q.querySelector('.t').textContent=f.title;
  document.getElementById('grid').appendChild(q);
  const pre=q.querySelector('pre'), dot=q.querySelector('.dot'), cap=f.max||MAX;
  const es=new EventSource('/stream/'+f.id);
  es.onopen =()=>{dot.textContent='\\u25cf';dot.style.color='#5f5';};
  es.onerror=()=>{dot.textContent='\\u25cf';dot.style.color='#f55';};
  es.onmessage=e=>{
    if(f.mode==='poll'){pre.textContent=e.data;return;}
    pre.textContent+=e.data+'\\n';
    const L=pre.textContent.split('\\n');
    if(L.length>cap)pre.textContent=L.slice(-cap).join('\\n');
    pre.scrollTop=pre.scrollHeight;
  };
}
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _sse(self):
        self.send_response(200)
        self.send_header("Content-Type","text/event-stream")
        self.send_header("Cache-Control","no-cache")
        self.end_headers()
    def _send(self, text):
        out="".join("data: "+clean(l)+"\n" for l in text.split("\n"))+"\n"
        self.wfile.write(out.encode("utf-8","replace")); self.wfile.flush()
    def do_GET(self):
        if self.path in ("/","/index.html"):
            feeds=[{"id":k,"title":FEEDS[k]["title"],"mode":FEEDS[k]["mode"],"max":FEEDS[k].get("max",0)} for k in ORDER]
            body=PAGE.replace("__FEEDS__", json.dumps(feeds)).encode()
            self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Content-Length",str(len(body))); self.end_headers()
            self.wfile.write(body); return
        if self.path.startswith("/stream/"):
            fid=self.path[len("/stream/"):]
            if fid not in FEEDS: self.send_error(404); return
            self._sse(); spec=FEEDS[fid]
            try:
                self._stream(spec) if spec["mode"]=="stream" else self._poll(spec)
            except (BrokenPipeError,ConnectionResetError): pass
            return
        self.send_error(404)
    def _stream(self, spec):
        p=subprocess.Popen(spec["cmd"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                           text=True,errors="replace",bufsize=1,start_new_session=True)
        try:
            for line in iter(p.stdout.readline, ""): self._send(line.rstrip("\n"))
        finally:
            try: os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except Exception: pass
            try: p.wait(timeout=3)
            except Exception:
                try: os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                except Exception: pass
    def _poll(self, spec):
        while True:
            try:
                out=subprocess.run(spec["cmd"],capture_output=True,text=True,
                                   errors="replace",timeout=10).stdout or "(no output)"
            except Exception as e:
                out="(feed error: %s)" % e
            self._send(out.rstrip("\n")); time.sleep(spec.get("interval",5))

if __name__=="__main__":
    srv=ThreadingHTTPServer((HOST,PORT),H); srv.daemon_threads=True
    print("dashboard on http://%s:%d" % (HOST,PORT)); srv.serve_forever()
