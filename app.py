"""Turnstile Solver API. Public API on 0.0.0.0:$PORT, internal callback server on 127.0.0.1:18088."""
import asyncio
import logging
import os

from quart import Quart, request, jsonify
from hypercorn.asyncio import serve
from hypercorn.config import Config

from turnstile_solver import TurnstileSolver, TurnstileSolverServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(name)s | %(message)s")
log = logging.getLogger("api")

PORT = int(os.getenv("PORT", "8080"))
API_SECRET = os.getenv("API_SECRET", "")  # optional; if set, header "secret" must match
HEADLESS = os.getenv("HEADLESS", "true").lower() in ("1", "true", "yes")
INTERNAL_PORT = 18088

app = Quart(__name__)
server = TurnstileSolverServer(host="127.0.0.1", port=INTERNAL_PORT, disable_access_logs=True)
solver = TurnstileSolver(server=server, headless=HEADLESS, browser="chrome",
                         reload_page_on_captcha_overrun_event=True,
                         # newer Chrome blocks https page -> http://127.0.0.1 callbacks (Local Network Access)
                         browser_args=["--disable-features=LocalNetworkAccessChecks,LocalNetworkAccessPermissionPolicy,"
                                       "BlockInsecurePrivateNetworkRequests,PrivateNetworkAccessSendPreflights,"
                                       "PrivateNetworkAccessRespectPreflightResults"])
server.solver = solver

# Browser CORS preflight (OPTIONS) carries no secret header; the library rejects it with 403,
# so the page's callbacks never arrive. Let OPTIONS through.
_orig_before = server._before_request
async def _before_request():
    if request.method == "OPTIONS":
        return None
    return await _orig_before()
server.app.before_request_funcs[None] = [
    f for f in server.app.before_request_funcs.get(None, []) if f != _orig_before
] + [_before_request]
lock = asyncio.Semaphore(int(os.getenv("MAX_CONCURRENT", "1")))  # each solve launches a browser


@app.before_serving
async def startup():
    asyncio.create_task(server.run())
    await server.wait_for_server(timeout=30)
    log.info("internal server ready")


@app.get("/")
async def index():
    return jsonify(service="Turnstile Solver API", solve="POST /solve {site_url, site_key}")


@app.get("/health")
async def health():
    return jsonify(status="ok" if not server.down else "starting"), (200 if not server.down else 503)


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
    try:
        async with lock:
            # library's own browser cleanup is buggy (playwright=None), so manage the browser here
            browser, pw = await solver.get_browser()
            try:
                ctx, _ = await solver.get_browser_context(browser=browser)
                page = await ctx.new_page()
                result = await solver.solve(site_url=url, site_key=key, page=page)
            finally:
                await browser.close()
                await pw.stop()
    except Exception as e:
        log.exception("solve failed")
        return jsonify(status="failed", error=str(e)), 500
    if not result or not result.token:
        return jsonify(status="failed", error=solver.error), 500
    return jsonify(status="success", token=result.token,
                   elapsed=result.elapsed.total_seconds() if result.elapsed else None)


async def main():
    cfg = Config()
    cfg.bind = [f"0.0.0.0:{PORT}"]
    cfg.keep_alive_timeout = 120
    await serve(app, cfg)


if __name__ == "__main__":
    asyncio.run(main())
