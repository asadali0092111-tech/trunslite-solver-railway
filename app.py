"""Turnstile Solver API + KataBump Auto Login (Improved Headers)"""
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


async def extract_sitekey(page):
    try:
        sitekey = await page.evaluate("""() => {
            const el = document.querySelector('[data-sitekey]');
            return el ? el.getAttribute('data-sitekey') : null;
        }""")
        if sitekey:
            return sitekey
    except Exception:
        pass

    try:
        content = await page.content()
        m = re.search(r'0x4[A-Za-z0-9_-]{20,}', content)
        if m:
            return m.group(0)
    except Exception:
        pass

    return KATABUMP_SITE_KEY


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
            "/solve": "POST/GET {site_url, site_key} → token + cf_clearance",
            "/login": "POST/GET {email, password} → auto login + cookies"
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
    key = data.get("site_key") or data.get("sitekey")

    if not url or not key:
        return jsonify(status="failed", error="site_url and site_key are required"), 400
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
    Full auto login for KataBump
    Params: email, password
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

    result = None
    cf_clearance = None
    all_cookies = {}
    user_agent = None
    login_success = False
    final_url = None
    error_message = None

    try:
        async with lock:
            browser, pw = await solver.get_browser()
            try:
                ctx, _ = await solver.get_browser_context(browser=browser)

                # Realistic headers (matching your inspect)
                await ctx.set_extra_http_headers({
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                    "sec-ch-ua": '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
                    "sec-ch-ua-mobile": "?0",
                    "sec-ch-ua-platform": '"Windows"',
                    "Upgrade-Insecure-Requests": "1",
                })

                page = await ctx.new_page()

                log.info(f"[LOGIN] Opening {KATABUMP_LOGIN_URL}")
                await page.goto(KATABUMP_LOGIN_URL, wait_until="domcontentloaded", timeout=45000)
                await wait_cf_challenge(page)
                await asyncio.sleep(2)

                # Extract sitekey
                sitekey = await extract_sitekey(page)
                log.info(f"[LOGIN] Sitekey: {sitekey}")

                # Solve Turnstile
                result = await solver.solve(
                    site_url=KATABUMP_LOGIN_URL,
                    site_key=sitekey,
                    page=page
                )

                if not result or not result.token:
                    return jsonify(status="failed", error="Failed to solve Turnstile"), 500

                log.info("[LOGIN] Turnstile solved successfully")

                # Fill form
                await page.fill('input[type="email"], input[name="email"]', email)
                await page.fill('input[type="password"], input[name="password"]', password)

                # Inject token
                await page.evaluate(f"""(token) => {{
                    let el = document.querySelector('[name="cf-turnstile-response"]');
                    if (!el) {{
                        el = document.createElement('input');
                        el.type = 'hidden';
                        el.name = 'cf-turnstile-response';
                        document.querySelector('form')?.appendChild(el);
                    }}
                    el.value = token;
                }}""", result.token)

                # Submit
                log.info("[LOGIN] Submitting form...")
                try:
                    await page.click('button[type="submit"]', timeout=8000)
                except Exception:
                    await page.keyboard.press("Enter")

                # Wait for navigation
                try:
                    await page.wait_for_load_state("networkidle", timeout=15000)
                except Exception:
                    await asyncio.sleep(5)

                final_url = page.url
                log.info(f"[LOGIN] Final URL: {final_url}")

                # Success detection
                if "error=captcha" in final_url:
                    login_success = False
                    error_message = "Captcha rejected"
                elif "error=" in final_url:
                    login_success = False
                    error_message = f"Login error in URL: {final_url}"
                elif "/auth/login" not in final_url:
                    login_success = True
                else:
                    # still on login page
                    login_success = False
                    error_message = "Still on login page"

                # Collect all cookies
                cookies = await ctx.cookies()
                for c in cookies:
                    all_cookies[c["name"]] = c["value"]
                    if c["name"] == "cf_clearance":
                        cf_clearance = c["value"]

                try:
                    user_agent = await page.evaluate("() => navigator.userAgent")
                except Exception:
                    user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"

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
        error=error_message,
        token=result.token if result else None,
        cf_clearance=cf_clearance,
        cookies=all_cookies,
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