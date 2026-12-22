#!/usr/bin/env python3
"""Turn a NODE_LINK (vless Reality or hy2 share link) into a sing-box
client config with a local SOCKS5 inbound on 127.0.0.1:1080.
Writes proxy.json; prints nothing sensitive."""
import json
import os
import sys
import urllib.parse

link = os.environ.get("NODE_LINK", "").strip()
if not link:
    print("[proxy] NODE_LINK empty, direct connection")
    sys.exit(0)

u = urllib.parse.urlparse(link)
q = dict(urllib.parse.parse_qsl(u.query))
host, port = u.hostname, u.port

if u.scheme in ("vless",):
    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": urllib.parse.unquote(u.username or ""),
        "flow": q.get("flow", ""),
        "tls": {
            "enabled": True,
            "server_name": q.get("sni", ""),
            "utls": {"enabled": True, "fingerprint": q.get("fp", "chrome")},
            "reality": {
                "enabled": True,
                "public_key": q.get("pbk", ""),
                "short_id": q.get("sid", ""),
            },
        },
    }
elif u.scheme in ("hy2", "hysteria2"):
    tls = {"enabled": True, "server_name": q.get("sni", "")}
    if q.get("pinSHA256"):
        tls["certificate_sha256"] = [q["pinSHA256"]]
    if q.get("insecure") == "1":
        tls["insecure"] = True
    outbound = {
        "type": "hysteria2",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "password": urllib.parse.unquote(u.username or ""),
        "tls": tls,
    }
else:
    print(f"[proxy] unsupported link scheme: {u.scheme}")
    sys.exit(1)

config = {
    "log": {"level": "warn"},
    "inbounds": [
        {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080}
    ],
    "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
    "route": {"final": "proxy"},
}
with open("proxy.json", "w") as f:
    json.dump(config, f)
print(f"[proxy] sing-box client config ready ({u.scheme} via {host}:{port})")
