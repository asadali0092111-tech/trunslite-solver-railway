"""Turnstile Solver API - Updated to also return cf_clearance + cookies"""
import asyncio
import logging
import os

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
API_SECRET = os.getenv("API_SECRET", "")  # optional
HEADLESS = os.getenv("HEADLESS", "true").lower() in ("1", "true", "yes")
INTERNAL_PORT = 18088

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

# Allow OPTIONS (CORS preflight) without secret
_orig_before = server._before_request

async def _before_request():
    if request.method == "OPTIONS":
        return None
    return await _orig_before()

server.app.before_request_funcs[None] = [
    f for f in server.app.before_request_funcs.get(None, []) if f != _orig_before
] + [_before_request]

lock = asyncio.Semaphore(int(os.getenv("MAX_CONCURRENT", "1")))


async def wait_cf_challenge(page, attempts=10):
    """Wait until the Cloudflare 'Just a moment' interstitial is gone (same idea as the cf_clearance package)."""
    for _ in range(attempts):
        try:
            title = await page.title()
        except Exception:
            await asyncio.sleep(1)
            continue
        if "Just a moment" in title:
            await asyncio.sleep(2)
            continue
        return True
    return False


async def fetch_cf_clearance(ctx, url):
    """Open the real site in the same context and return cf_clearance once the challenge passes."""
    page = await ctx.new_page()
    try:
        await page.goto(url, wait_until="domcontentloaded", timeout=30000)
        await wait_cf_challenge(page)
        await asyncio.sleep(1)
        for c in await ctx.cookies([url]):
            if c["name"] == "cf_clearance":
                return c["value"]
    except Exception as e:
        log.warning(f"cf_clearance fetch failed: {e}")
    finally:
        await page.close()
    return None


@app.before_serving
async def startup():
    asyncio.create_task(server.run())
    await server.wait_for_server(timeout=30)
    log.info("internal server ready")


@app.get("/")
async def index():
    return jsonify(
        service="Turnstile Solver API",
        solve="POST /solve {site_url, site_key}",
        note="Also returns cf_clearance + cookies when available"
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

    try:
        async with lock:
            browser, pw = await solver.get_browser()
            try:
                ctx, _ = await solver.get_browser_context(browser=browser)
                page = await ctx.new_page()

                # Solve Turnstile
                result = await solver.solve(site_url=url, site_key=key, page=page)

                # Visit the real site so Cloudflare can issue cf_clearance
                if result and result.token:
                    await fetch_cf_clearance(ctx, url)

                # ★ Extract cookies after solve
                try:
                    cookies = await ctx.cookies()
                    for c in cookies:
                        all_cookies[c["name"]] = c["value"]
                        if c["name"] == "cf_clearance":
                            cf_clearance = c["value"]
                except Exception as e:
                    log.warning(f"Could not extract cookies: {e}")

                # Try to get User-Agent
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
        return jsonify(status="failed", error=solver.error), 500

    return jsonify(
        status="success",
        token=result.token,
        cf_clearance=cf_clearance,          # ← may be null
        cookies=all_cookies,               # ← all cookies
        user_agent=user_agent,
        elapsed=result.elapsed.total_seconds() if result.elapsed else None
    )


async def main():
    cfg = Config()
    cfg.bind = [f"0.0.0.0:{PORT}"]
    cfg.keep_alive_timeout = 120
    await serve(app, cfg)


if __name__ == "__main__":
    asyncio.run(main())