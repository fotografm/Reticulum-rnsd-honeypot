#!/usr/bin/env python3
# Live announce feed for the honeypot dashboard's 4th pane.
#
# Attaches to the already-running rnsd as a shared-instance CLIENT (it does not
# re-bind interfaces) and prints LXMF / propagation / nomadnet announces as they
# arrive across the network. Launch it with a python that can `import RNS` — e.g.
# your pipx/venv python (find it from the rnsd entry-point's shebang).
#
# Env: HP_RNSD_CONFIG = rnsd config dir if not the default ~/.reticulum
import os, time, RNS

CONFIG = os.environ.get("HP_RNSD_CONFIG") or None   # None -> RNS default (~/.reticulum)

def decode_name(app_data):
    if not app_data:
        return ""
    try:
        from RNS.vendor import umsgpack
        v = umsgpack.unpackb(app_data)
        if isinstance(v, (list, tuple)) and v:
            v = v[0]
        return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
    except Exception:
        pass
    try:
        return app_data.decode("utf-8", "replace")
    except Exception:
        return app_data.hex()

class Handler:
    def __init__(self, aspect, tag):
        self.aspect_filter = aspect
        self.tag = tag
    def received_announce(self, destination_hash, announced_identity, app_data):
        print("%s  %-4s  %s  %s" % (time.strftime("%H:%M:%S"), self.tag,
              RNS.prettyhexrep(destination_hash), decode_name(app_data)), flush=True)

RNS.Reticulum(CONFIG)   # connects to the running shared instance; does not re-bind interfaces
RNS.Transport.register_announce_handler(Handler("lxmf.delivery", "LXMF"))
RNS.Transport.register_announce_handler(Handler("lxmf.propagation", "PROP"))
RNS.Transport.register_announce_handler(Handler("nomadnetwork.node", "NODE"))
print("listening for announces (LXMF delivery / propagation / nomadnet nodes)...", flush=True)
while True:
    time.sleep(1)
