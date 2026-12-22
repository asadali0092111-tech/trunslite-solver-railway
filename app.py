"""Turnstile Solver + KataBump Direct Login API"""
import asyncio
import logging
import os
import re

import aiohttp
from quart import Quart, request, jsonify
from hypercorn.asyncio import serve
from hypercorn.config import Config

from turnstile_solver import TurnstileSolver, TurnstileSolverServer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s"
)
log = logging.getLogger("api")

PORT = int(os.getenv("PORT", "8080"))
API_SECRET = os.getenv("API_SECRET", "")
HEADLESS = os.getenv("HEADLESS", "true").lower() in ("1", "true", "yes")
INTERNAL_PORT = 18088

KATABUMP_LOGIN_URL = "https://dashboard.katabump.com/auth/login"
KATABUMP_SITE_KEY = "0x4AAAAAAA1IssKDXD0TRMjP"

app = Quart(__name__)
server = TurnstileSolverServer(
    host="127.0.0.1",
    port=INTERNAL_PORT,
    disable_access_logs=True
)

solver = TurnstileSolver(
    server=server,
    headless=HEADLESS,
    browser="chrome",
    reload_page_on_captcha_overrun_event=True,
    browser_args=[
        "--disable-features=LocalNetworkAccessChecks,LocalNetworkAccessPermissionPolicy,"
        "BlockInsecurePrivateNetworkRequests,PrivateNetworkAccessSendPreflights,"
        "PrivateNetworkAccessRespectPreflightResults"
    ]
)
server.solver = solver

# Allow OPTIONS
_orig_before = server._before_request
async def _before_request():
    if request.method == "OPTIONS":
        return None
    return await _orig_before()
server.app.before_request_funcs[None] = [
    f for f in server.app.before_request_funcs.get(None, []) if f != _orig_before
] + [_before_request]

lock = asyncio.Semaphore(int(os.getenv("MAX_CONCURRENT", "1")))


async def wait_cf_challenge(page, attempts=15):
    for _ in range(attempts):
        try:
            title = await page.title()
            if "Just a moment" in title:
                await asyncio.sleep(2)
                continue
            return True
        except Exception:
            await asyncio.sleep(1)
    return False


@app.before_serving
async def startup():
    asyncio.create_task(server.run())
    await server.wait_for_server(timeout=30)
    log.info("internal server ready")


@app.get("/")
async def index():
    return jsonify(
        service="Turnstile Solver + KataBump Login API",
        endpoints={
            "/solve": "GET/POST → {site_url, site_key} → token + cf_clearance",
            "/login": "GET/POST → {email, password} → token + cf_clearance + login + cookies"
        }
    )


@app.get("/health")
async def health():
    return jsonify(status="ok" if not server.down else "starting"), (
        200 if not server.down else 503
    )


@app.route("/solve", methods=["GET", "POST"])
async def solve():
    if API_SECRET and request.headers.get("secret") != API_SECRET:
        return jsonify(status="failed", error="Forbidden"), 403

    data = (await request.get_json(silent=True) or {}) if request.method == "POST" else {}
    data = {**request.args, **data}

    url = data.get("site_url") or data.get("url")
    key = data.get("site_key") or data.get("sitekey") or KATABUMP_SITE_KEY

    if not url:
        return jsonify(status="failed", error="site_url is required"), 400
    if server.down:
        return jsonify(status="failed", error="solver not ready"), 503

    cf_clearance = None
    all_cookies = {}
    user_agent = None
    result = None

    try:
        async with lock:
            browser, pw = await solver.get_browser()
            try:
                ctx, _ = await solver.get_browser_context(browser=browser)
                page = await ctx.new_page()

                result = await solver.solve(site_url=url, site_key=key, page=page)

                if result and result.token:
                    try:
                        await page.goto(url, wait_until="domcontentloaded", timeout=30000)
                        await wait_cf_challenge(page)
                        await asyncio.sleep(2)
                    except Exception as e:
                        log.warning(f"clearance visit failed: {e}")

                cookies = await ctx.cookies()
                for c in cookies:
                    all_cookies[c["name"]] = c["value"]
                    if c["name"] == "cf_clearance":
                        cf_clearance = c["value"]

                try:
                    user_agent = await page.evaluate("() => navigator.userAgent")
                except Exception:
                    pass

            finally:
                await browser.close()
                await pw.stop()

    except Exception as e:
        log.exception("solve failed")
        return jsonify(status="failed", error=str(e)), 500

    if not result or not result.token:
        return jsonify(status="failed", error=getattr(solver, "error", "no token")), 500

    return jsonify(
        status="success",
        token=result.token,
        cf_clearance=cf_clearance,
        cookies=all_cookies,
        user_agent=user_agent,
        elapsed=result.elapsed.total_seconds() if result.elapsed else None
    )


@app.route("/login", methods=["GET", "POST"])
async def login():
    """
    1. Get token + cf_clearance from solver
    2. Direct POST to KataBump login API
    """
    if API_SECRET and request.headers.get("secret") != API_SECRET:
        return jsonify(status="failed", error="Forbidden"), 403

    data = (await request.get_json(silent=True) or {}) if request.method == "POST" else {}
    data = {**request.args, **data}

    email = data.get("email")
    password = data.get("password") or data.get("pass")

    if not email or not password:
        return jsonify(status="failed", error="email and password are required"), 400
    if server.down:
        return jsonify(status="failed", error="solver not ready"), 503

    token = None
    cf_clearance = None
    user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    all_cookies = {}

    # ========== Step 1: Get Token + cf_clearance ==========
    try:
        async with lock:
            browser, pw = await solver.get_browser()
            try:
                ctx, _ = await solver.get_browser_context(browser=browser)
                page = await ctx.new_page()

                log.info("[LOGIN] Solving Turnstile...")
                result = await solver.solve(
                    site_url=KATABUMP_LOGIN_URL,
                    site_key=KATABUMP_SITE_KEY,
                    page=page
                )

                if not result or not result.token:
                    return jsonify(status="failed", error="Failed to get Turnstile token"), 500

                token = result.token
                log.info("[LOGIN] Token received")

                # Try getting cf_clearance
                try:
                    await page.goto(KATABUMP_LOGIN_URL, wait_until="domcontentloaded", timeout=30000)
                    await wait_cf_challenge(page)
                    await asyncio.sleep(2)
                except Exception as e:
                    log.warning(f"[LOGIN] Clearance visit failed: {e}")

                cookies = await ctx.cookies()
                for c in cookies:
                    all_cookies[c["name"]] = c["value"]
                    if c["name"] == "cf_clearance":
                        cf_clearance = c["value"]

                try:
                    user_agent = await page.evaluate("() => navigator.userAgent")
                except Exception:
                    pass

            finally:
                await browser.close()
                await pw.stop()

    except Exception as e:
        log.exception("solve part failed")
        return jsonify(status="failed", error=str(e)), 500

    # ========== Step 2: Direct POST ==========
    headers = {
        "User-Agent": user_agent,
        "Origin": "https://dashboard.katabump.com",
        "Referer": "https://dashboard.katabump.com/auth/login",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "sec-ch-ua": '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "same-origin",
        "sec-fetch-user": "?1",
        "Upgrade-Insecure-Requests": "1",
    }

    cookie_parts = []
    if cf_clearance:
        cookie_parts.append(f"cf_clearance={cf_clearance}")
    if "kata_t" in all_cookies:
        cookie_parts.append(f"kata_t={all_cookies['kata_t']}")
    if "referral" in all_cookies:
        cookie_parts.append(f"referral={all_cookies['referral']}")
    if cookie_parts:
        headers["Cookie"] = "; ".join(cookie_parts)

    form_data = {
        "email": email,
        "password": password,
        "cf-turnstile-response": token,
        "remember": "true"
    }

    login_success = False
    final_url = None
    response_cookies = {}
    error_message = None
    status_code = None

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                KATABUMP_LOGIN_URL,
                data=form_data,
                headers=headers,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:

                status_code = resp.status
                location = resp.headers.get("Location", "")
                final_url = location if location else str(resp.url)

                for cookie in resp.cookies.values():
                    response_cookies[cookie.key] = cookie.value

                log.info(f"[LOGIN] HTTP {status_code} | Location: {location}")

                if status_code in (301, 302, 303, 307, 308):
                    if "error=captcha" in location:
                        login_success = False
                        error_message = "Captcha rejected"
                    elif "error=" in location:
                        login_success = False
                        error_message = f"Login error → {location}"
                    else:
                        login_success = True
                elif status_code == 200:
                    text = await resp.text()
                    if "captcha" in text.lower() or "error" in text.lower():
                        login_success = False
                        error_message = "Login failed (possible captcha)"
                    else:
                        login_success = True
                else:
                    login_success = False
                    error_message = f"Unexpected status code: {status_code}"

    except Exception as e:
        log.exception("direct POST failed")
        return jsonify(status="failed", error=f"POST failed: {str(e)}"), 500

    final_cookies = {**all_cookies, **response_cookies}

    return jsonify(
        status="success" if login_success else "failed",
        login_success=login_success,
        status_code=status_code,
        final_url=final_url,
        error=error_message,
        token=token,
        cf_clearance=cf_clearance,
        cookies=final_cookies,
        user_agent=user_agent,
        message="Login successful" if login_success else "Login failed"
    )


async def main():
    cfg = Config()
    cfg.bind = [f"0.0.0.0:{PORT}"]
    cfg.keep_alive_timeout = 180
    await serve(app, cfg)


if __name__ == "__main__":
    asyncio.run(main())