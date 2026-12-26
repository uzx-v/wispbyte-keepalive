#!/usr/bin/env python3
"""Wispbyte keepalive via SeleniumBase UC mode (same approach as
eooce/katabump-renew: uc_open_with_reconnect + uc_gui_click_captcha,
which passes Cloudflare Turnstile far better than plain Playwright).

Strict success check: only counts when the browser left the login page
and client-area content is visible. Failure exits non-zero + TG alert.

Env:
  LOGIN_ACCOUNTS  one per line: email:password, or
                  discord:email:password for Discord OAuth login.
                  Append |server_id to bind a server to that account,
                  e.g. email:password|0b070b20
  TG_BOT_TOKEN / TG_CHAT_ID  optional Telegram alerts
  SERVER_IDS      optional fallback, paired with LOGIN_ACCOUNTS by
                  line order (1st account -> 1st id, 2nd -> 2nd).
                  Without a binding the script auto-discovers the
                  servers that belong to the logged-in account.
  NODE_LINK       optional, own node link(s), one per line
"""
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import threading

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
            "interval": "30s", "tolerance": 50,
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
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(
            {"http": "http://127.0.0.1:1081",
             "https": "http://127.0.0.1:1081"}))
    for _ in range(6):
        for url in ("https://api.ip.sb/ip", "https://ipinfo.io/ip",
                    "https://www.google.com/generate_204"):
            try:
                resp = opener.open(url, timeout=8)
                body = resp.read().decode(errors="ignore").strip()
                print(f"[keepalive] node proxy up, check {url} -> "
                      f"{body or resp.status}")
                return "http://127.0.0.1:1081"
            except Exception:
                continue
        time.sleep(3)
    # A dead proxy makes every page load blank, which used to surface
    # only as "email input was not present after 30 seconds". Fall
    # back to a direct connection instead of forcing the browser
    # through a node that cannot reach anything (e.g. NODE_LINK
    # still holds a link whose keys were regenerated).
    print("[keepalive] node proxy exit check failed, "
          "falling back to direct connection")
    try:
        tail = open("sing-box.log").read().splitlines()[-10:]
        print("[keepalive] sing-box log tail:\n" + "\n".join(tail))
    except Exception:
        pass
    return ""


LOGIN_URL = "https://wispbyte.com/client"
CLIENT_MARKERS = ("Your servers", "Dashboard", "Servers")


# Telegram requests go through the own-node proxy when it is up
# (GitHub runner -> api.telegram.org direct gets reset sometimes),
# with direct connection as fallback and retries on both routes.
TG_PROXY = ""


def _tg_open(req, timeout=60) -> bool:
    routes = []
    if TG_PROXY:
        routes.append(("proxy", urllib.request.build_opener(
            urllib.request.ProxyHandler(
                {"http": TG_PROXY, "https": TG_PROXY}))))
    routes.append(("direct", urllib.request.build_opener()))
    last_err = None
    for name, opener in routes:
        for attempt in range(1, 4):
            try:
                # Request objects are single-use after a failure; rebuild
                retry = urllib.request.Request(
                    req.full_url, data=req.data,
                    headers=dict(req.header_items()))
                with opener.open(retry, timeout=timeout) as resp:
                    body = resp.read().decode(errors="ignore")
                if '"ok":true' in body.replace(" ", ""):
                    print(f"[keepalive] telegram sent via {name} "
                          f"(attempt {attempt})")
                    return True
                last_err = f"unexpected response: {body[:200]}"
            except Exception as e:
                last_err = e
            print(f"[keepalive] telegram via {name} attempt {attempt} "
                  f"failed: {last_err}")
            time.sleep(3 * attempt)
    print(f"[keepalive] telegram failed on all routes: {last_err}")
    return False


def tg(text: str) -> bool:
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    text = f"{text}\n时间：{now} (北京时间)"
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat:
        return False
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    return _tg_open(req, timeout=30)


def tg_photo(path: str, caption: str) -> bool:
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat or not os.path.exists(path):
        return False
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    caption = f"{caption}\n时间：{now} (北京时间)"
    # Re-encode as JPEG: a 2560px PNG collage is several MB and the
    # upload is what got reset; JPEG is a few hundred KB.
    photo = None
    filename, content_type = "login.jpg", "image/jpeg"
    try:
        import io
        from PIL import Image
        img = Image.open(path).convert("RGB")
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=82)
        photo = buf.getvalue()
        print(f"[keepalive] photo {path}: {os.path.getsize(path)} -> "
              f"{len(photo)} bytes jpeg")
    except Exception as e:
        print(f"[keepalive] jpeg re-encode failed ({e}), sending png")
        with open(path, "rb") as f:
            photo = f.read()
        filename, content_type = "login.png", "image/png"
    boundary = "----keepaliveboundary"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="chat_id"\r\n\r\n{chat}\r\n'
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="caption"\r\n\r\n{caption}\r\n'
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="photo"; '
        f'filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode() + photo + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendPhoto",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    if _tg_open(req, timeout=60):
        return True
    # Photo could not be delivered: at least the text must arrive.
    print("[keepalive] photo failed, sending text fallback")
    return tg(caption + "\n（截图发送失败，Actions 的 screenshots "
              "附件里有原图）")


def turnstile_token(sb):
    try:
        return sb.execute_script(
            "var el=document.querySelector('input[name=\"cf-turnstile-response\"]');"
            "return el ? el.value : null;"
        )
    except Exception:
        return None


def handle_turnstile(sb) -> bool:
    """Wait for a Turnstile token, clicking only if it stalls.

    On Wispbyte the widget is invisible/managed: it shows
    "verifying" then auto-passes and fills the token with no
    checkbox to click. Clicking at it immediately (the old code)
    wastes time and can disturb the silent check, so first just
    poll for the token; only fall back to uc_gui_click_captcha
    if 8s pass with no token (dirty IP / interactive mode).
    """
    if turnstile_token(sb) is None:
        return True  # no widget
    deadline = time.time() + 8
    while time.time() < deadline:
        if turnstile_token(sb):
            print("[keepalive] Turnstile passed (silent)")
            return True
        time.sleep(1)
    for attempt in range(4):
        print(f"[keepalive] uc_gui_click_captcha attempt {attempt + 1}")
        try:
            sb.uc_gui_click_captcha()
        except Exception as e:
            print(f"[keepalive] uc_gui_click_captcha error: {e}")
        for _ in range(4):
            time.sleep(1)
            if turnstile_token(sb):
                print(f"[keepalive] Turnstile passed "
                      f"(click {attempt + 1})")
                return True
    return bool(turnstile_token(sb))


# Screenshots are collected during the run and sent to Telegram as
# one collage at the end, instead of one message per screenshot.
COLLECTED_SHOTS = []  # list of (path, label)


_SHOTS_LOCK = threading.Lock()


def collect_shot(path: str, label: str) -> None:
    if os.path.exists(path):
        with _SHOTS_LOCK:
            COLLECTED_SHOTS.append((path, label))


def send_collage(caption: str) -> None:
    """Stitch all collected screenshots into one image and send it."""
    if not COLLECTED_SHOTS:
        return
    if len(COLLECTED_SHOTS) == 1:
        tg_photo(COLLECTED_SHOTS[0][0], caption)
        return
    try:
        from PIL import Image, ImageDraw, ImageFont
    except Exception as e:
        print(f"[keepalive] Pillow unavailable ({e}), sending separately")
        for path, label in COLLECTED_SHOTS:
            tg_photo(path, f"{caption}\n{label}")
        return
    cell_w = 1280
    label_h = 52
    cells = []
    for path, label in COLLECTED_SHOTS:
        img = Image.open(path).convert("RGB")
        ratio = cell_w / img.width
        img = img.resize((cell_w, int(img.height * ratio)))
        cell = Image.new("RGB", (cell_w, img.height + label_h), (24, 24, 28))
        cell.paste(img, (0, label_h))
        draw = ImageDraw.Draw(cell)
        try:
            font = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 30)
        except Exception:
            font = ImageFont.load_default()
        draw.text((16, 10), label, fill=(255, 255, 255), font=font)
        cells.append(cell)
    cols = 2
    rows = (len(cells) + cols - 1) // cols
    row_h = [max(c.height for c in cells[r * cols:(r + 1) * cols])
             for r in range(rows)]
    collage = Image.new("RGB", (cols * cell_w, sum(row_h)), (24, 24, 28))
    y = 0
    for r in range(rows):
        for c in range(cols):
            idx = r * cols + c
            if idx < len(cells):
                collage.paste(cells[idx], (c * cell_w, y))
        y += row_h[r]
    collage.save("collage.png")
    print(f"[keepalive] collage {collage.width}x{collage.height} "
          f"from {len(cells)} screenshots")
    tg_photo("collage.png", caption)


def dismiss_consent(sb) -> None:
    """Close the cookie-consent popup so it does not cover screenshots."""
    for sel in ('button:contains("Do not consent")',
                'button:contains("Consent")'):
        try:
            if sb.is_element_visible(sel):
                sb.click(sel)
                time.sleep(2)
                return
        except Exception:
            continue


EMAIL_SELECTOR = ('input[type="email"], input[name="email"], '
                  'input[autocomplete="email"], '
                  'input[placeholder*="mail" i]')


def page_state(sb) -> dict:
    """Snapshot of what the browser actually shows, for diagnostics."""
    try:
        return sb.execute_script(
            "return {url: location.href, title: document.title,"
            " text: (document.body ? document.body.innerText : '')"
            "        .slice(0, 300),"
            " email: !!document.querySelector(arguments[0]),"
            " challenge: /just a moment|verify you are human|"
            "checking your browser|attention required/i"
            "   .test(document.body ? document.body.innerText : '')"
            "   || !!document.querySelector("
            "        'iframe[src*=\"challenges.cloudflare.com\"]')};",
            EMAIL_SELECTOR,
        ) or {}
    except Exception as e:
        return {"url": "?", "title": "?", "text": f"<state error: {e}>",
                "email": False, "challenge": False}


def wait_login_form(sb, email: str) -> tuple[bool, str]:
    """Wait until the login form (or a logged-in dashboard) appears.

    The old code waited a flat 30s for the email input and died with
    a bare selector timeout when Cloudflare showed an interstitial,
    the proxy was dead, or the page simply loaded slowly. Now:
    poll for up to ~60s, click through a Cloudflare challenge if one
    is shown, reopen the page once halfway, and on failure save a
    screenshot plus the page title/URL/text so the TG alert says
    what actually happened.
    """
    deadline = time.time() + 60
    reopened = False
    clicked = 0
    while time.time() < deadline:
        state = page_state(sb)
        if state.get("email"):
            return True, "form"
        url = (state.get("url") or "").lower()
        text = state.get("text") or ""
        if "/login" not in url and any(m in text for m in CLIENT_MARKERS):
            return True, "already"
        if state.get("challenge") and clicked < 4:
            clicked += 1
            print(f"[keepalive] Cloudflare challenge page, "
                  f"uc_gui_click_captcha {clicked}")
            try:
                sb.uc_gui_click_captcha()
            except Exception as e:
                print(f"[keepalive] uc_gui_click_captcha error: {e}")
            time.sleep(3)
            continue
        if not reopened and time.time() > deadline - 30:
            reopened = True
            print("[keepalive] login form not visible yet, reopening")
            try:
                sb.uc_open_with_reconnect(LOGIN_URL, reconnect_time=8)
            except Exception as e:
                print(f"[keepalive] reopen failed: {e}")
        time.sleep(2)
    state = page_state(sb)
    shot = f"fail-{email}-no-form.png"
    try:
        sb.save_screenshot(shot)
        collect_shot(shot, f"{email} login form missing")
    except Exception:
        pass
    snippet = " ".join((state.get("text") or "").split())[:200]
    return False, (f"登录页没出现邮箱输入框，停在 {state.get('url')} "
                   f"标题「{state.get('title')}」页面文字：{snippet}")


def discover_server_ids(sb) -> list:
    """Server ids linked from this account's own pages only."""
    found = []

    def collect():
        try:
            source = sb.get_page_source()
        except Exception:
            return
        for sid in re.findall(r"/client/servers/([0-9a-fA-F]{8})\b", source):
            sid = sid.lower()
            if sid not in found:
                found.append(sid)

    collect()
    if not found:
        try:
            if sb.is_element_visible('a:contains("Your servers")'):
                sb.click('a:contains("Your servers")')
                time.sleep(5)
                collect()
        except Exception:
            pass
    return found


def post_login(sb, email: str, label: str, server_ids) -> None:
    """Screenshot the dashboard, then only this account's servers."""
    time.sleep(2)
    dismiss_consent(sb)
    shot = f"login-success-{email}.png"
    sb.save_screenshot(shot)
    collect_shot(shot, f"{email} dashboard{label}")

    ids = [s.strip().lower() for s in (server_ids or []) if s.strip()]
    if not ids:
        ids = discover_server_ids(sb)
        print(f"[keepalive] {email} auto-discovered servers: {ids}")
    for sid in ids:
        try:
            sb.open(f"https://wispbyte.com/client/servers/{sid}/console")
            # Status shows Unknown/Connecting for a few seconds
            # before settling to Online/Offline; wait for that so
            # the screenshot does not look like the server is down.
            text = ""
            for _ in range(10):
                time.sleep(1)
                text = sb.get_text("body")
                if "Server not found" in text or "Online" in text \
                        or "Offline" in text:
                    break
            dismiss_consent(sb)
            if "Server not found" in text:
                print(f"[keepalive] {sid} does not belong to {email}, skipped")
                tg(f"Wispbyte 服务器 {sid} 不属于账号 {email}，已跳过，"
                   "请检查账号与服务器的对应关系")
                continue
            shot = f"server-{sid}.png"
            sb.save_screenshot(shot)
            collect_shot(shot, f"{email} server {sid}")
        except Exception as e:
            print(f"[keepalive] open server {sid} failed: {e}")


def wait_login_result(sb, email: str, server_ids, seconds: int):
    """Poll after submitting. Returns (ok, msg), or None if the
    page is still sitting on the login form with no verdict."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        time.sleep(1)
        url = sb.get_current_url().lower()
        text = sb.get_text("body")
        if "invalid" in text.lower() and "password" in text.lower():
            sb.save_screenshot(f"fail-{email}-credentials.png")
            collect_shot(f"fail-{email}-credentials.png",
                         f"{email} credentials fail")
            return False, "账号或密码错误（页面返回 Invalid）"
        if "/login" not in url and any(m in text for m in CLIENT_MARKERS):
            post_login(sb, email, "", server_ids)
            return True, f"登录成功，当前页面 {sb.get_current_url()}"
    return None



def fill_field(sb, selector: str, value: str) -> None:
    """Type into a field, falling back to JS value-setting.

    With two browsers running in parallel the email box sometimes
    reports "not clickable" (consent overlay / layout shift) even
    though it is in the DOM. Setting the value via the native
    setter + input/change events works for React-style forms.
    """
    try:
        sb.type(selector, value, timeout=5)
        return
    except Exception as e:
        print(f"[keepalive] type {selector} failed ({e}), JS fill")
    sb.execute_script(
        "var el=document.querySelector(arguments[0]);"
        "if(!el) throw new Error('field not found');"
        "el.focus();"
        "var setter=Object.getOwnPropertyDescriptor("
        "  window.HTMLInputElement.prototype,'value').set;"
        "setter.call(el, arguments[1]);"
        "el.dispatchEvent(new Event('input',{bubbles:true}));"
        "el.dispatchEvent(new Event('change',{bubbles:true}));",
        selector, value)

def login_one(email: str, password: str, proxy: str = "",
              server_ids=None) -> tuple[bool, str]:
    kwargs = {"uc": True, "headless": False}
    if proxy:
        kwargs["proxy"] = proxy
    try:
        with SB(**kwargs) as sb:
            sb.uc_open_with_reconnect(LOGIN_URL, reconnect_time=8)

            ok_form, form_state = wait_login_form(sb, email)
            if not ok_form:
                return False, form_state
            if form_state == "already":
                post_login(sb, email, "", server_ids)
                return True, "already logged in"

            dismiss_consent(sb)
            fill_field(sb, EMAIL_SELECTOR, email)
            fill_field(sb, 'input[type="password"]', password)

            if not handle_turnstile(sb):
                sb.save_screenshot(f"fail-{email}-turnstile.png")
                collect_shot(f"fail-{email}-turnstile.png", f"{email} turnstile fail")
                return False, "Turnstile 验证未通过（静默等待+4 次点击无 token）"

            sb.click(
                'button[type="submit"], button:contains("Log In"), '
                'button:contains("Login"), button:contains("Sign in")'
            )
            result = wait_login_result(sb, email, server_ids, 30)
            if result is not None:
                return result
            sb.save_screenshot(f"fail-{email}-timeout.png")
            collect_shot(f"fail-{email}-timeout.png", f"{email} login timeout")
            return False, f"登录后没进客户区，停在 {sb.get_current_url()}"
    except Exception as e:
        return False, f"异常: {e}"


def login_discord_one(email: str, password: str, proxy: str = "",
                      server_ids=None) -> tuple[bool, str]:
    """Log in via the Discord OAuth button on the Wispbyte login page."""
    kwargs = {"uc": True, "headless": False}
    if proxy:
        kwargs["proxy"] = proxy
    try:
        with SB(**kwargs) as sb:
            sb.uc_open_with_reconnect(LOGIN_URL, reconnect_time=8)
            time.sleep(5)
            ok_form, form_state = wait_login_form(sb, email)
            if not ok_form:
                return False, form_state
            if form_state == "already":
                post_login(sb, email, "（Discord）", server_ids)
                return True, "already logged in"

            # Click the Discord login button / link
            clicked = False
            for sel in (
                'a:contains("Discord")', 'button:contains("Discord")',
                'a[href*="discord"]',
            ):
                try:
                    if sb.is_element_visible(sel):
                        sb.click(sel)
                        clicked = True
                        break
                except Exception:
                    continue
            if not clicked:
                sb.save_screenshot(f"fail-{email}-discord-btn.png")
                return False, "登录页没找到 Discord 登录按钮"

            # Discord login / authorize page
            for _ in range(10):
                time.sleep(3)
                if "discord.com" in sb.get_current_url():
                    break
            time.sleep(3)
            if sb.is_element_visible('input[name="email"]'):
                sb.type('input[name="email"]', email)
                sb.type('input[name="password"]', password)
                time.sleep(1)
                # Discord may show its own captcha
                try:
                    sb.uc_gui_click_captcha()
                except Exception:
                    pass
                time.sleep(2)
                sb.click('button[type="submit"]')
                time.sleep(5)

            # 2FA check
            text = sb.get_text("body").lower()
            if "two-factor" in text or "authenticator" in text or "验证码" in text:
                sb.save_screenshot(f"fail-{email}-discord-2fa.png")
                return False, "Discord 需要二次验证，脚本过不了"

            # Authorize button on OAuth consent page
            for _ in range(10):
                if "wispbyte.com" in sb.get_current_url():
                    break
                for sel in (
                    'button:contains("Authorize")',
                    'button:contains("授权")',
                    'button[type="submit"]',
                ):
                    try:
                        if sb.is_element_visible(sel):
                            sb.click(sel)
                            break
                    except Exception:
                        continue
                time.sleep(3)

            deadline = time.time() + 45
            while time.time() < deadline:
                time.sleep(3)
                url = sb.get_current_url().lower()
                text = sb.get_text("body")
                if "wispbyte.com" in url and "/login" not in url and \
                        any(m in text for m in CLIENT_MARKERS):
                    post_login(sb, email, "（Discord）", server_ids)
                    return True, f"Discord 登录成功，当前页面 {sb.get_current_url()}"
            sb.save_screenshot(f"fail-{email}-discord-timeout.png")
            return False, f"Discord 登录后没进客户区，停在 {sb.get_current_url()}"
    except Exception as e:
        return False, f"异常: {e}"


def parse_accounts():
    accounts = []
    for line in os.environ.get("LOGIN_ACCOUNTS", "").splitlines():
        line = line.strip()
        if line and ":" in line:
            bound_ids = []
            if "|" in line:
                line, _, bound = line.rpartition("|")
                bound_ids = [x.strip() for x in bound.split(",")
                             if x.strip()]
            if line.lower().startswith("discord:"):
                email, password = line[len("discord:"):].split(":", 1)
                accounts.append(("discord", email.strip(),
                                 password, bound_ids))
            else:
                email, password = line.split(":", 1)
                accounts.append(("email", email.strip(),
                                 password, bound_ids))
    return accounts


def run_account(idx, accounts, proxy):
    mode, email, password, bound_ids = accounts[idx]
    env_ids = [x.strip() for x in
               os.environ.get("SERVER_IDS", "").split(",") if x.strip()]
    # A server belongs to exactly one account: never open every
    # SERVER_IDS entry under every login.
    if bound_ids:
        server_ids = bound_ids
    elif len(env_ids) == len(accounts):
        server_ids = [env_ids[idx]]
    elif len(accounts) == 1:
        server_ids = env_ids
    else:
        server_ids = []
    print(f"[keepalive] {email} -> servers {server_ids or 'auto'}",
          flush=True)
    ok, msg = False, ""
    for attempt in range(1, 4):
        attempt_proxy = proxy if attempt < 3 else ""
        if attempt == 3 and proxy:
            print(f"[keepalive] {email} final attempt direct",
                  flush=True)
        if mode == "discord":
            ok, msg = login_discord_one(
                email, password, attempt_proxy, server_ids)
        else:
            ok, msg = login_one(
                email, password, attempt_proxy, server_ids)
        print(f"[keepalive] {email} attempt {attempt}: {msg}",
              flush=True)
        if ok or "密码错误" in msg:
            break
        time.sleep(5)
    line = (f"✅ {email} 保活成功" if ok
            else f"❌ {email} 保活失败：{msg}")
    return email, ok, line, msg


def child_main(idx: int) -> int:
    """One account in its own process.

    Two SeleniumBase UC browsers in threads of one process fight
    over window/profile state ("Active window was already
    closed"); separate processes are fully isolated.
    """
    accounts = parse_accounts()
    proxy = os.environ.get("KEEPALIVE_PROXY", "")
    email, ok, line, msg = run_account(idx, accounts, proxy)
    print("RESULT_JSON " + json.dumps(
        {"email": email, "ok": ok, "line": line, "msg": msg,
         "shots": COLLECTED_SHOTS}, ensure_ascii=False), flush=True)
    return 0 if ok else 1


def main() -> int:
    accounts = parse_accounts()
    if not accounts:
        print("[keepalive] LOGIN_ACCOUNTS 未设置")
        tg("Wispbyte 保活失败：LOGIN_ACCOUNTS 未设置")
        return 1

    proxy = start_node_proxy()
    global TG_PROXY
    TG_PROXY = proxy
    if len(accounts) > 1:
        # Pre-warm the UC driver once, sequentially. Two children
        # patching/launching it at the same time hits
        # "Text file busy" on the driver binary.
        try:
            print("[keepalive] pre-warming UC driver", flush=True)
            with SB(uc=True, headless=False) as sb:
                sb.open("about:blank")
        except Exception as e:
            print(f"[keepalive] driver pre-warm failed: {e}",
                  flush=True)
    env = dict(os.environ, KEEPALIVE_PROXY=proxy or "")
    procs = []
    for i in range(len(accounts)):
        if i:
            # Stagger starts: both children patching/launching the
            # UC driver in the same instant hits "Text file busy".
            time.sleep(3)
        procs.append(subprocess.Popen(
            [sys.executable, os.path.abspath(__file__),
             "--child", str(i)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=env))
    outcomes = []
    for proc in procs:
        out, _ = proc.communicate()
        result = None
        for ln in out.splitlines():
            if ln.startswith("RESULT_JSON "):
                result = json.loads(ln[len("RESULT_JSON "):])
            else:
                print(ln, flush=True)
        if result is None:
            result = {"email": "?", "ok": False,
                      "line": "❌ 子进程异常退出", "msg": out[-300:],
                      "shots": []}
        COLLECTED_SHOTS.extend(
            [tuple(x) for x in result.get("shots", [])])
        if not result["ok"]:
            tg(f"Wispbyte 保活失败：{result['email']}\n"
               f"{result['msg']}")
        outcomes.append(result)
    results = [r["line"] for r in outcomes]
    send_collage("Wispbyte 保活截图（合图）\n" + "\n".join(results))
    return 1 if any(not r["ok"] for r in outcomes) else 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        sys.exit(child_main(int(sys.argv[2])))
    sys.exit(main())
