#!/usr/bin/env python3
"""Wispbyte keepalive via SeleniumBase UC mode (same approach as
eooce/katabump-renew: uc_open_with_reconnect + uc_gui_click_captcha,
which passes Cloudflare Turnstile far better than plain Playwright).

Strict success check: only counts when the browser left the login page
and client-area content is visible. Failure exits non-zero + TG alert.

Env:
  LOGIN_ACCOUNTS  one account per line: email:password
  TG_BOT_TOKEN / TG_CHAT_ID  optional Telegram alerts
  SERVER_IDS      optional, comma-separated server ids to open after login
  NODE_LINK       optional, own node link(s), one per line
"""
import os
import sys
import time
import urllib.parse
import urllib.request

from seleniumbase import SB

# --- own-node proxy: NODE_LINK -> sing-box mixed inbound 127.0.0.1:1081 ---
import json
import subprocess
import tarfile


def _parse_node(link: str, tag: str) -> dict:
    u = urllib.parse.urlparse(link)
    q = dict(urllib.parse.parse_qsl(u.query))
    if u.scheme == "vless":
        return {
            "type": "vless", "tag": tag, "server": u.hostname,
            "server_port": u.port,
            "uuid": urllib.parse.unquote(u.username or ""),
            "flow": q.get("flow", ""),
            "tls": {"enabled": True, "server_name": q.get("sni", ""),
                    "utls": {"enabled": True,
                             "fingerprint": q.get("fp", "chrome")},
                    "reality": {"enabled": True,
                                "public_key": q.get("pbk", ""),
                                "short_id": q.get("sid", "")}},
        }
    if u.scheme in ("hy2", "hysteria2"):
        tls = {"enabled": True, "server_name": q.get("sni", "")}
        if q.get("pinSHA256"):
            tls["certificate_sha256"] = [q["pinSHA256"]]
        if q.get("insecure") == "1":
            tls["insecure"] = True
        return {
            "type": "hysteria2", "tag": tag, "server": u.hostname,
            "server_port": u.port,
            "password": urllib.parse.unquote(u.username or ""),
            "tls": tls,
        }
    raise ValueError(f"unsupported link scheme: {u.scheme}")


def start_node_proxy() -> str:
    """If NODE_LINK is set (one link per line), start sing-box client
    with urltest auto-select and return the local proxy URL."""
    links = [ln.strip() for ln in
             os.environ.get("NODE_LINK", "").splitlines() if ln.strip()]
    if not links:
        print("[keepalive] NODE_LINK empty, direct connection")
        return ""
    outbounds = [_parse_node(link, f"node{i + 1}")
                 for i, link in enumerate(links)]
    if len(outbounds) > 1:
        outbounds.append({
            "type": "urltest", "tag": "proxy",
            "outbounds": [o["tag"] for o in outbounds],
            "url": "https://www.google.com/generate_204",
            "interval": "1m", "tolerance": 50,
        })
    else:
        outbounds[0]["tag"] = "proxy"
    outbounds.append({"type": "direct", "tag": "direct"})
    config = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 1081}],
        "outbounds": outbounds,
        "route": {"final": "proxy"},
    }
    with open("proxy.json", "w") as f:
        json.dump(config, f)
    if not os.path.exists("./sing-box-bin"):
        url = ("https://github.com/SagerNet/sing-box/releases/download/"
               "v1.14.5/sing-box-1.14.5-linux-amd64.tar.gz")
        urllib.request.urlretrieve(url, "sing-box.tar.gz")
        with tarfile.open("sing-box.tar.gz") as tar:
            member = next(m for m in tar.getmembers()
                          if m.name.endswith("/sing-box"))
            src = tar.extractfile(member)
            with open("sing-box-bin", "wb") as out:
                out.write(src.read())
        os.chmod("sing-box-bin", 0o755)
    subprocess.run(["./sing-box-bin", "check", "-c", "proxy.json"],
                   check=True)
    subprocess.Popen(["./sing-box-bin", "run", "-c", "proxy.json"],
                     stdout=open("sing-box.log", "w"),
                     stderr=subprocess.STDOUT)
    for _ in range(15):
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": "http://127.0.0.1:1081",
                     "https": "http://127.0.0.1:1081"}))
            ip = opener.open("https://api.ip.sb/ip", timeout=8).read().decode().strip()
            print(f"[keepalive] node proxy up, exit IP {ip}")
            break
        except Exception:
            time.sleep(2)
    else:
        print("[keepalive] node proxy exit check failed, continuing anyway")
    return "http://127.0.0.1:1081"


LOGIN_URL = "https://wispbyte.com/client"
CLIENT_MARKERS = ("Servers", "My Servers", "Logout", "Sign out", "Dashboard")


def tg(text: str) -> None:
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    text = f"{text}\n时间：{now} (北京时间)"
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat:
        return
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    try:
        urllib.request.urlopen(
            f"https://api.telegram.org/bot{token}/sendMessage", data=data, timeout=15
        )
    except Exception as e:
        print(f"[keepalive] telegram notify failed: {e}")


def tg_photo(path: str, caption: str) -> None:
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat or not os.path.exists(path):
        return
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    caption = f"{caption}\n时间：{now} (北京时间)"
    boundary = "----keepaliveboundary"
    with open(path, "rb") as f:
        photo = f.read()
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="chat_id"\r\n\r\n{chat}\r\n'
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="caption"\r\n\r\n{caption}\r\n'
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="photo"; filename="login.png"\r\n'
        f"Content-Type: image/png\r\n\r\n"
    ).encode() + photo + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendPhoto",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        urllib.request.urlopen(req, timeout=30)
    except Exception as e:
        print(f"[keepalive] telegram photo failed: {e}")


def turnstile_token(sb):
    try:
        return sb.execute_script(
            "var el=document.querySelector('input[name=\"cf-turnstile-response\"]');"
            "return el ? el.value : null;"
        )
    except Exception:
        return None


def handle_turnstile(sb) -> bool:
    """Wait for / click the Turnstile widget until a token appears."""
    if turnstile_token(sb) is None:
        return True  # no widget
    for attempt in range(6):
        if turnstile_token(sb):
            print(f"[keepalive] Turnstile passed (attempt {attempt})")
            return True
        print(f"[keepalive] uc_gui_click_captcha attempt {attempt + 1}")
        try:
            sb.uc_gui_click_captcha()
        except Exception as e:
            print(f"[keepalive] uc_gui_click_captcha error: {e}")
        time.sleep(3)
    return bool(turnstile_token(sb))


def login_one(email: str, password: str, proxy: str = "") -> tuple[bool, str]:
    kwargs = {"uc": True, "headless": False}
    if proxy:
        kwargs["proxy"] = proxy
    try:
        with SB(**kwargs) as sb:
            sb.uc_open_with_reconnect(LOGIN_URL, reconnect_time=8)
            time.sleep(5)

            # Already logged in?
            if "/login" not in sb.get_current_url().lower():
                text = sb.get_text("body")
                if any(m in text for m in CLIENT_MARKERS):
                    shot = f"login-success-{email}.png"
                    sb.save_screenshot(shot)
                    tg_photo(shot, f"Wispbyte 保活成功：{email}")
                    return True, "already logged in"

            sb.wait_for_element_visible(
                'input[type="email"], input[name="email"]', timeout=30
            )
            sb.type('input[type="email"], input[name="email"]', email)
            sb.type('input[type="password"]', password)
            time.sleep(2)

            if not handle_turnstile(sb):
                sb.save_screenshot(f"fail-{email}-turnstile.png")
                return False, "Turnstile 验证未通过（6 次点击无 token）"

            sb.click(
                'button[type="submit"], button:contains("Log In"), '
                'button:contains("Login"), button:contains("Sign in")'
            )

            deadline = time.time() + 45
            while time.time() < deadline:
                time.sleep(3)
                url = sb.get_current_url().lower()
                text = sb.get_text("body")
                if "invalid" in text.lower() and "password" in text.lower():
                    sb.save_screenshot(f"fail-{email}-credentials.png")
                    return False, "账号或密码错误（页面返回 Invalid）"
                if "/login" not in url and any(m in text for m in CLIENT_MARKERS):
                    time.sleep(5)
                    for sid in filter(
                        None, os.environ.get("SERVER_IDS", "").split(",")
                    ):
                        try:
                            sb.open(
                                "https://wispbyte.com/client/servers/"
                                f"{sid.strip()}/console"
                            )
                            time.sleep(5)
                            shot = f"server-{sid.strip()}.png"
                            sb.save_screenshot(shot)
                            tg_photo(
                                shot,
                                f"Wispbyte 服务器页面：{sid.strip()}（{email}）",
                            )
                        except Exception as e:
                            print(f"[keepalive] open server {sid} failed: {e}")
                    shot = f"login-success-{email}.png"
                    sb.save_screenshot(shot)
                    tg_photo(shot, f"Wispbyte 保活成功：{email}")
                    return True, f"登录成功，当前页面 {sb.get_current_url()}"
            sb.save_screenshot(f"fail-{email}-timeout.png")
            return False, f"登录后没进客户区，停在 {sb.get_current_url()}"
    except Exception as e:
        return False, f"异常: {e}"


def main() -> int:
    accounts = []
    for line in os.environ.get("LOGIN_ACCOUNTS", "").splitlines():
        line = line.strip()
        if line and ":" in line:
            email, password = line.split(":", 1)
            accounts.append((email.strip(), password))
    if not accounts:
        print("[keepalive] LOGIN_ACCOUNTS 未设置")
        tg("Wispbyte 保活失败：LOGIN_ACCOUNTS 未设置")
        return 1

    proxy = start_node_proxy()
    failures = []
    for email, password in accounts:
        ok, msg = False, ""
        for attempt in range(1, 4):
            ok, msg = login_one(email, password, proxy)
            print(f"[keepalive] {email} attempt {attempt}: {msg}")
            if ok or "密码错误" in msg:
                break
            time.sleep(10)
        if ok:
            pass  # success photo + caption already sent from login_one
        else:
            failures.append(email)
            tg(f"Wispbyte 保活失败：{email}\n{msg}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
