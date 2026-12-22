"""Turnstile Solver API + KataBump Auto Login"""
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
KATABUMP_SITE_KEY = "0x4AAAAAAA1IssKDXD0TRMjP"  # fallback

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

# Allow OPTIONS without secret
_orig_before = server._before_request

async def _before_request():
    if request.method == "OPTIONS":
        return None
    return await _orig_before()

server.app.before_request_funcs[None] = [
    f for f in server.app.before_request_funcs.get(None, []) if f != _orig_before
] + [_before_request]

lock = asyncio.Semaphore(int(os.getenv("MAX_CONCURRENT", "1")))


async def wait_cf_challenge(page, attempts=12):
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
    """Try to find Turnstile sitekey from the page."""
    try:
        # data-sitekey attribute
        sitekey = await page.evaluate("""() => {
            const el = document.querySelector('[data-sitekey]');
            return el ? el.getAttribute('data-sitekey') : null;
        }""")
        if sitekey:
            return sitekey
    except Exception:
        pass

    try:
        # from scripts / turnstile.render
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

                # Visit real site for cf_clearance
                if result and result.token:
                    try:
                        await page.goto(url, wait_until="domcontentloaded", timeout=25000)
                        await wait_cf_challenge(page)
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
    Auto login to KataBump.
    Params: email, password
    Returns: cookies after successful login + token + cf_clearance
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

    try:
        async with lock:
            browser, pw = await solver.get_browser()
            try:
                ctx, _ = await solver.get_browser_context(browser=browser)
                page = await ctx.new_page()

                log.info(f"Opening {KATABUMP_LOGIN_URL}")
                await page.goto(KATABUMP_LOGIN_URL, wait_until="domcontentloaded", timeout=30000)
                await wait_cf_challenge(page)
                await asyncio.sleep(1.5)

                # Get sitekey
                sitekey = await extract_sitekey(page)
                log.info(f"Using sitekey: {sitekey}")

                # Solve Turnstile
                result = await solver.solve(
                    site_url=KATABUMP_LOGIN_URL,
                    site_key=sitekey,
                    page=page
                )

                if not result or not result.token:
                    return jsonify(status="failed", error="Failed to solve Turnstile"), 500

                log.info("Turnstile solved, filling form...")

                # Fill email & password
                await page.fill('input[type="email"], input[name="email"]', email)
                await page.fill('input[type="password"], input[name="password"]', password)

                # Inject token if needed
                await page.evaluate(f"""() => {{
                    const el = document.querySelector('[name="cf-turnstile-response"]');
                    if (el) el.value = "{result.token}";
                }}""")

                # Click login
                try:
                    await page.click('button[type="submit"]', timeout=5000)
                except Exception:
                    # fallback
                    await page.keyboard.press("Enter")

                await asyncio.sleep(4)
                final_url = page.url
                log.info(f"After submit URL: {final_url}")

                # Check success
                if "error=captcha" in final_url:
                    login_success = False
                elif "login" not in final_url.lower() or "dashboard" in final_url or "servers" in final_url:
                    login_success = True
                else:
                    # soft check
                    login_success = "error=" not in final_url

                # Collect cookies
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
        log.exception("login failed")
        return jsonify(status="failed", error=str(e)), 500

    return jsonify(
        status="success" if login_success else "failed",
        login_success=login_success,
        final_url=final_url,
        token=result.token if result else None,
        cf_clearance=cf_clearance,
        cookies=all_cookies,
        user_agent=user_agent,
        message="Login successful" if login_success else "Login may have failed (check final_url)"
    )


async def main():
    cfg = Config()
    cfg.bind = [f"0.0.0.0:{PORT}"]
    cfg.keep_alive_timeout = 180
    await serve(app, cfg)


if __name__ == "__main__":
    asyncio.run(main())