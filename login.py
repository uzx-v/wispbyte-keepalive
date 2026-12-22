#!/usr/bin/env python3
"""Wispbyte keepalive: log in to the client panel every few days.

Strict success check (the old script's flaw was reporting success while
still sitting on the login page): a login only counts when the browser
has left the login page AND the client area content is visible.
Anything else is a failure, exits non-zero, and sends a Telegram alert.

Env:
  LOGIN_ACCOUNTS  one account per line: email:password
  TG_BOT_TOKEN    optional, Telegram bot token for alerts
  TG_CHAT_ID      optional, Telegram chat id for alerts
  SERVER_IDS      optional, comma-separated server ids to open after login
"""
import os
import sys
import time
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

LOGIN_URL = "https://wispbyte.com/client"
CLIENT_MARKERS = ("Servers", "My Servers", "Logout", "Sign out", "Dashboard")


def tg(text: str) -> None:
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat:
        return
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    try:
        urllib.request.urlopen(
            f"https://api.telegram.org/bot{token}/sendMessage", data=data, timeout=15
        )
    except Exception as e:  # alerting must never mask the real result
        print(f"[keepalive] telegram notify failed: {e}")


def page_text(page) -> str:
    try:
        return page.inner_text("body", timeout=5000)
    except Exception:
        return ""


def wait_turnstile(page, timeout_s: int = 90) -> bool:
    """Wait until the Turnstile widget produces a token (or is absent)."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        token = page.evaluate(
            """() => {
                const el = document.querySelector(
                    'input[name="cf-turnstile-response"]');
                return el ? el.value : null;
            }"""
        )
        if token is None:  # no widget on the page
            return True
        if token:
            return True
        # Nudge: move mouse and click the Turnstile checkbox if present.
        try:
            page.mouse.move(300, 300)
            frame = page.frame_locator(
                'iframe[src*="challenges.cloudflare.com"]'
            )
            frame.locator("input[type=checkbox], .cb-lb, label").first.click(
                timeout=2000
            )
        except Exception:
            pass
        page.wait_for_timeout(3000)
    return False


def login_one(browser, email: str, password: str) -> tuple[bool, str]:
    proxy_server = os.environ.get("PROXY_SERVER", "").strip()
    context = browser.new_context(
        proxy={"server": proxy_server} if proxy_server else None,
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/156.0.8078.47 Safari/537.36"
        ),
        viewport={"width": 1366, "height": 900},
    )
    page = context.new_page()
    page.add_init_script(
        "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})"
    )
    try:
        page.goto(LOGIN_URL, wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(3000)

        email_input = page.locator('input[type="email"], input[name="email"]').first
        password_input = page.locator('input[type="password"]').first
        email_input.fill(email, timeout=15000)
        password_input.fill(password, timeout=15000)

        if not wait_turnstile(page):
            page.screenshot(path=f"fail-{email}-turnstile.png")
            return False, "Turnstile 验证超时（没出 token）"

        submit = page.locator(
            'button[type="submit"], button:has-text("Login"), '
            'button:has-text("Sign in"), button:has-text("Log in")'
        ).first
        submit.click(timeout=15000)

        # Strict success: left the login page and client area is visible.
        deadline = time.time() + 45
        while time.time() < deadline:
            page.wait_for_timeout(3000)
            url = page.url.lower()
            text = page_text(page)
            if "invalid" in text.lower() and "password" in text.lower():
                page.screenshot(path=f"fail-{email}-credentials.png")
                return False, "账号或密码错误（页面返回 Invalid）"
            if "/login" not in url and any(m in text for m in CLIENT_MARKERS):
                # Stay a few seconds so the login is registered, and open
                # the server pages if ids were given.
                page.wait_for_timeout(5000)
                for sid in filter(None, os.environ.get("SERVER_IDS", "").split(",")):
                    try:
                        page.goto(
                            f"https://wispbyte.com/client/servers/{sid.strip()}/console",
                            wait_until="domcontentloaded",
                            timeout=30000,
                        )
                        page.wait_for_timeout(5000)
                    except Exception as e:
                        print(f"[keepalive] open server {sid} failed: {e}")
                return True, f"登录成功，当前页面 {page.url}"
        page.screenshot(path=f"fail-{email}-timeout.png")
        return False, f"登录后没进客户区，停在 {page.url}"
    except Exception as e:
        try:
            page.screenshot(path=f"fail-{email}-error.png")
        except Exception:
            pass
        return False, f"异常: {e}"
    finally:
        context.close()


def main() -> int:
    raw = os.environ.get("LOGIN_ACCOUNTS", "").strip()
    accounts = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        email, password = line.split(":", 1)
        accounts.append((email.strip(), password))
    if not accounts:
        print("[keepalive] LOGIN_ACCOUNTS 未设置")
        tg("Wispbyte 保活失败：LOGIN_ACCOUNTS 未设置")
        return 1

    failures = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=False,
            args=[
                "--no-sandbox",
                "--disable-blink-features=AutomationControlled",
                "--disable-dev-shm-usage",
            ],
        )
        for email, password in accounts:
            ok, msg = False, ""
            for attempt in range(1, 4):
                ok, msg = login_one(browser, email, password)
                print(f"[keepalive] {email} attempt {attempt}: {msg}")
                if ok or "密码错误" in msg:
                    break
                time.sleep(10)
            print(f"[keepalive] {email}: {'OK' if ok else 'FAIL'} - {msg}")
            if ok:
                tg(f"Wispbyte 保活成功：{email}")
            else:
                failures.append(f"{email}: {msg}")
                tg(f"Wispbyte 保活失败：{email}\n{msg}")
        browser.close()

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
