"""Turnstile Solver + KataBump Auto Login (Railway Ready)"""
import asyncio
import logging
import os
import re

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
        "PrivateNetworkAccessRespectPreflightResults",
        "--no-sandbox",
        "--disable-dev-shm-usage",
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


async def wait_cf_challenge(page, attempts=18):
    for _ in range(attempts):
        try:
            title = await page.title()
            if "Just a moment" not in title:
                return True
            await asyncio.sleep(1.8)
        except Exception:
            await asyncio.sleep(1)
    return False


async def extract_sitekey(page):
    try:
        sk = await page.evaluate("""() => {
            const el = document.querySelector('[data-sitekey]');
            return el ? el.getAttribute('data-sitekey') : null;
        }""")
        if sk:
            return sk
    except:
        pass
    try:
        content = await page.content()
        m = re.search(r'0x4[A-Za-z0-9_-]{20,}', content)
        if m:
            return m.group(0)
    except:
        pass
    return KATABUMP_SITE_KEY


@app.before_serving
async def startup():
    asyncio.create_task(server.run())
    await server.wait_for_server(timeout=40)
    log.info("internal server ready")


@app.get("/")
async def index():
    return jsonify(
        service="Turnstile Solver + KataBump Login API",
        endpoints={
            "/solve": "GET/POST {site_url, site_key} → token + cf_clearance",
            "/login": "GET/POST {email, password} → full login + cookies"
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

    url = data.get("site_url") or data.get("url") or KATABUMP_LOGIN_URL
    key = data.get("site_key") or data.get("sitekey") or KATABUMP_SITE_KEY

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
                        await page.goto(url, wait_until="domcontentloaded", timeout=35000)
                        await wait_cf_challenge(page)
                        await asyncio.sleep(2)
                    except Exception as e:
                        log.warning(f"clearance visit: {e}")

                for c in await ctx.cookies():
                    all_cookies[c["name"]] = c["value"]
                    if c["name"] == "cf_clearance":
                        cf_clearance = c["value"]

                try:
                    user_agent = await page.evaluate("() => navigator.userAgent")
                except:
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
    Full login in SAME browser session:
    1. Open page
    2. Solve Turnstile
    3. Fill email + password
    4. Submit
    5. Return cookies
    """
    if API_SECRET and request.headers.get("secret") != API_SECRET:
        return jsonify(status="failed", error="Forbidden"), 403

    data = (await request.get_json(silent=True) or {}) if request.method == "POST" else {}
    data = {**request.args, **data}

    email = data.get("email")
    password = data.get("password") or data.get("pass")

    if not email or not password:
        return jsonify(status="failed", error="email and password required"), 400
    if server.down:
        return jsonify(status="failed", error="solver not ready"), 503

    result = None
    cf_clearance = None
    all_cookies = {}
    user_agent = None
    login_success = False
    final_url = None
    error_msg = None

    try:
        async with lock:
            browser, pw = await solver.get_browser()
            try:
                ctx, _ = await solver.get_browser_context(browser=browser)

                await ctx.set_extra_http_headers({
                    "Accept-Language": "en-US,en;q=0.9",
                    "sec-ch-ua": '"Google Chrome";v="131", "Not/A)Brand";v="8", "Chromium";v="131"',
                    "sec-ch-ua-mobile": "?0",
                    "sec-ch-ua-platform": '"Windows"',
                })

                page = await ctx.new_page()

                log.info("[LOGIN] Opening page...")
                await page.goto(KATABUMP_LOGIN_URL, wait_until="domcontentloaded", timeout=60000)
                await wait_cf_challenge(page)
                await asyncio.sleep(2.5)

                sitekey = await extract_sitekey(page)
                log.info(f"[LOGIN] sitekey = {sitekey}")

                # Solve Turnstile in this same page
                result = await solver.solve(
                    site_url=KATABUMP_LOGIN_URL,
                    site_key=sitekey,
                    page=page
                )

                if not result or not result.token:
                    return jsonify(status="failed", error="Turnstile solve failed"), 500

                log.info("[LOGIN] Turnstile solved")

                # Inject token
                await page.evaluate("""(token) => {
                    let el = document.querySelector('[name="cf-turnstile-response"]');
                    if (!el) {
                        el = document.createElement('input');
                        el.type = 'hidden';
                        el.name = 'cf-turnstile-response';
                        const form = document.querySelector('form');
                        if (form) form.appendChild(el);
                    }
                    el.value = token;
                }""", result.token)

                await asyncio.sleep(1)

                # Fill email
                filled_email = False
                for sel in ['input[type="email"]', 'input[name="email"]', 'input[type="text"]']:
                    try:
                        loc = page.locator(sel).first
                        if await loc.count() > 0:
                            await loc.fill(email, timeout=10000)
                            filled_email = True
                            break
                    except:
                        continue

                if not filled_email:
                    return jsonify(status="failed", error="Email input not found"), 500

                await asyncio.sleep(0.6)

                # Fill password
                filled_pass = False
                for sel in ['input[type="password"]', 'input[name="password"]']:
                    try:
                        loc = page.locator(sel).first
                        if await loc.count() > 0:
                            await loc.fill(password, timeout=10000)
                            filled_pass = True
                            break
                    except:
                        continue

                if not filled_pass:
                    return jsonify(status="failed", error="Password input not found"), 500

                await asyncio.sleep(0.8)

                # Submit
                log.info("[LOGIN] Submitting...")
                submitted = False
                for sel in [
                    'button[type="submit"]',
                    'button:has-text("Login")',
                    'button:has-text("Sign in")',
                    'button:has-text("Log in")',
                    'input[type="submit"]'
                ]:
                    try:
                        btn = page.locator(sel).first
                        if await btn.count() > 0:
                            await btn.click(timeout=8000)
                            submitted = True
                            break
                    except:
                        continue

                if not submitted:
                    await page.keyboard.press("Enter")

                # Wait for navigation
                try:
                    await page.wait_for_load_state("networkidle", timeout=20000)
                except:
                    await asyncio.sleep(5)

                final_url = page.url
                log.info(f"[LOGIN] Final URL → {final_url}")

                if "error=captcha" in final_url:
                    login_success = False
                    error_msg = "Captcha rejected"
                elif "error=" in final_url:
                    login_success = False
                    error_msg = f"Error: {final_url}"
                elif "/auth/login" not in final_url:
                    login_success = True
                else:
                    login_success = False
                    error_msg = "Still on login page"

                # Collect cookies
                for c in await ctx.cookies():
                    all_cookies[c["name"]] = c["value"]
                    if c["name"] == "cf_clearance":
                        cf_clearance = c["value"]

                try:
                    user_agent = await page.evaluate("() => navigator.userAgent")
                except:
                    user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

            finally:
                await browser.close()
                await pw.stop()

    except Exception as e:
        log.exception("login failed")
        return jsonify(status="failed", error=str(e)), 500

    return jsonify(
        status="success" if login_success else "failed",
        login_success=login_success,
        final_url=final_url,
        error=error_msg,
        token=result.token if result else None,
        cf_clearance=cf_clearance,
        cookies=all_cookies,
        user_agent=user_agent,
        message="Login successful" if login_success else "Login failed"
    )


async def main():
    cfg = Config()
    cfg.bind = [f"0.0.0.0:{PORT}"]
    cfg.keep_alive_timeout = 200
    await serve(app, cfg)


if __name__ == "__main__":
    asyncio.run(main())