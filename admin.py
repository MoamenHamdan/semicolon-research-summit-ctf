"""Separate intentionally vulnerable Operations Console for the CTF only."""
import html
import os
from aiohttp import web

if not os.environ.get("FLAG_ADMIN_REWRITE"):
    raise RuntimeError("Missing .env; run ./generate_ctf_secrets.sh")


def shell(content):
    return f"""<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Operations Console</title><link rel=\"stylesheet\" href=\"/static/app.css\"></head><body><main class=\"shell\"><section class=\"console-head\"><p class=\"eyebrow\">SEMICOLON / RESEARCH OPERATIONS</p><h1>Operations Console</h1><p class=\"lead\">Restricted service for summit operations staff.</p></section>{content}</main><script src=\"/assets/console-shell.js\"></script></body></html>"""


async def index(request):
    rewritten = request.headers.get("X-Original-URL", "")
    if rewritten == "/console/audit/export":
        flag = html.escape(os.environ["FLAG_ADMIN_REWRITE"])
        return web.Response(text=shell(f'<section class="panel"><p class="eyebrow">AUDIT EXPORT</p><h2>Morning operations archive</h2><p>Export integrity reference: <code>{flag}</code></p></section>'), content_type="text/html")
    return web.Response(text=shell('<section class="panel"><h2>Staff authentication required.</h2><p>Use the corporate identity gateway to open protected operations reports.</p><p class="muted">Console routing and accessibility assets are loading.</p></section>'), content_type="text/html", status=403)


async def console_script(request):
    source = """const consoleBuild={name:'research-ops',version:'4.2.1',region:'summit-east'}; const routeLabels={overview:'Overview',auditExport:'Audit export',staff:'Staff roster'}; // Internal SPA navigation preserves the requested console route for the origin service.\nexport const originalRouteHeader='X-Original-URL';\nexport const routes={overview:'/console/overview',auditExport:'/console/audit/export',staff:'/console/staff'};\nwindow.researchConsole={consoleBuild,routeLabels,routes};\n"""
    return web.Response(text=source, content_type="application/javascript")


def create_admin():
    app = web.Application()
    app.add_routes([web.get("/", index), web.get("/welcome", index), web.get("/assets/console-shell.js", console_script), web.static("/static", "static")])
    return app


if __name__ == "__main__":
    web.run_app(create_admin(), host="0.0.0.0", port=9090)
