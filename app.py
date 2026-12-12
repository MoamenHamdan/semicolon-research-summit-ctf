"""Semicolon Research Summit — isolated, intentionally vulnerable CTF lab.

This service is only for a controlled workshop. It contains deliberately insecure
routes and must never be exposed as a real application or reused in production.
"""
import base64
import html
import json
import os
import re
import secrets
from urllib.parse import quote

from aiohttp import web


REQUIRED = (
    "FLASK_SECRET", "STUDENT_USERNAME", "STUDENT_PASSWORD",
    "FLAG_BADGE_IDOR", "FLAG_GRANT_LOGIC", "FLAG_STORED_XSS", "FLAG_CORS",
    "FLAG_GRAPHQL", "FLAG_XPATH", "FLAG_WEBSOCKET", "FLAG_HPP", "FLAG_PROTO",
    "FLAG_SAML", "FLAG_ADMIN_REWRITE", "FLAG_CORS_EASY", "FLAG_SQLI_EASY",
    "FLAG_SQLI_BLIND", "FLAG_SQLI_UNION", "FLAG_BOOKING_LOGIC",
)
missing = [key for key in REQUIRED if not os.environ.get(key)]
if missing:
    raise RuntimeError("Missing environment variables: " + ", ".join(missing))

FLAGS = {key: os.environ[key] for key in REQUIRED if key.startswith("FLAG_")}
SESSIONS = {}
MESSAGES = []


def esc(value):
    return html.escape(str(value if value is not None else ""))


def session_for(request):
    sid = request.cookies.get("summit_sid")
    if not sid or sid not in SESSIONS:
        sid = secrets.token_urlsafe(24)
        SESSIONS[sid] = {"user": None, "role": "attendee", "token": secrets.token_urlsafe(20)}
    return sid, SESSIONS[sid]


def attendee_state(state):
    state.setdefault("csrf", secrets.token_urlsafe(24))
    state.setdefault("schedule", set())
    state.setdefault("bookmarks", set())
    state.setdefault("notifications", {"email": True, "digest": True, "browser": False})
    state.setdefault("profile", {"display_name": "Summit attendee", "organization": "Semicolon community", "bio": "", "accessibility": "No preference"})
    state.setdefault("tickets", [])
    state.setdefault("booking_balance", 150)
    state.setdefault("bookings", set())
    return state


def csrf_field(state):
    attendee_state(state)
    return f'<input type="hidden" name="csrf" value="{esc(state["csrf"])}">'


def valid_csrf(state, data):
    attendee_state(state)
    return secrets.compare_digest(str(data.get("csrf", "")), state["csrf"])


def login_required(handler):
    async def wrapped(request):
        _, state = session_for(request)
        if not state.get("user"):
            raise web.HTTPFound("/sign-in?next=" + quote(request.path))
        return await handler(request)
    return wrapped


def layout(title, body, request, section="Summit", scripts=()):
    _, state = session_for(request)
    user = state.get("user")
    nav = "" if not user else """
      <nav class=\"nav-links\"><a href=\"/dashboard\">Workspace</a><a href=\"/directory\">Directory</a><a href=\"/live\">Live rooms</a><a href=\"/community\">Community</a><a href=\"/settings\">Settings</a></nav>
      <form method=\"post\" action=\"/sign-out\"><button class=\"text-button\">Sign out</button></form>"""
    script_tags = "".join(f'<script src="{esc(src)}" defer></script>' for src in scripts)
    return f"""<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{esc(title)} · Semicolon Research Summit</title><link rel=\"stylesheet\" href=\"/static/app.css\"></head><body>
      <a class=\"skip\" href=\"#main\">Skip to content</a><header class=\"site-header\"><a class=\"brand\" href=\"/\"><span class=\"brand-mark\">;</span><span>SEMICOLON <b>RESEARCH SUMMIT</b></span></a>{nav}</header>
      <main id=\"main\" class=\"shell\">{body}</main><footer><span>SEMICOLON / RESEARCH SUMMIT</span><span>{esc(section)} · Workshop environment</span></footer>{script_tags}</body></html>"""


def response(request, title, body, section="Summit", scripts=(), status=200):
    sid, _ = session_for(request)
    result = web.Response(text=layout(title, body, request, section, scripts), content_type="text/html", status=status)
    result.set_cookie("summit_sid", sid, httponly=True, samesite="Lax")
    return result


def card(kicker, title, text, href, symbol):
    return f'<a class="service-card" href="{esc(href)}"><span class="service-symbol">{esc(symbol)}</span><p class="eyebrow">{esc(kicker)}</p><h3>{esc(title)}</h3><p>{esc(text)}</p><b>Open <em>→</em></b></a>'


async def home(request):
    cards = "".join((
        card("PROGRAMME", "Research directory", "Search publications, speakers, and summit tracks.", "/directory", "⌕"),
        card("COLLABORATION", "Workspace", "Manage badges, grants, themes, and invitations.", "/dashboard", "▣"),
        card("LIVE", "Briefing rooms", "Follow summit presence and session updates.", "/live", "◌"),
        card("COMMUNITY", "Forum", "Share notes with the participant community.", "/community", "◫"),
        card("IDENTITY", "Campus SSO", "Connect a campus identity to your profile.", "/sso", "◇"),
        card("INTEGRATIONS", "Partner desktop", "Review approved desktop integration settings.", "/integrations", "↗"),
    ))
    body = f"""<section class=\"hero\"><div><p class=\"eyebrow\">SEMICOLON / 2026</p><h1>Research moves<br><em>when people connect.</em></h1><p class=\"lead\">A collaborative home for the Semicolon Research Summit: programme planning, live sessions, attendee workspaces, and partner tools.</p><div class=\"actions\"><a class=\"button\" href=\"/sign-in\">Enter summit</a><a class=\"button ghost\" href=\"/directory\">Explore programme</a></div></div><aside class=\"hero-aside\"><p class=\"eyebrow\">EVENT STATUS</p><h2>Registration is active.</h2><ul><li><i></i> Attendee workspace <b>Ready</b></li><li><i></i> Live briefing rooms <b>Ready</b></li><li><i></i> Campus identity <b>Ready</b></li></ul></aside></section><section class=\"section-title\"><div><p class=\"eyebrow\">SUMMIT SERVICES</p><h2>One place for the working day.</h2></div><p>Real summit functions with a research-operations rhythm.</p></section><section class=\"card-grid\">{cards}</section>"""
    return response(request, "Research Summit", body)


async def sign_in(request):
    if request.method == "POST":
        data = await request.post()
        if data.get("username") == os.environ["STUDENT_USERNAME"] and data.get("password") == os.environ["STUDENT_PASSWORD"]:
            sid, state = session_for(request)
            state.update({"user": data["username"], "role": "attendee"})
            target = request.query.get("next", "/dashboard")
            if not target.startswith("/"):
                target = "/dashboard"
            raise web.HTTPFound(target, headers={"Set-Cookie": f"summit_sid={sid}; Path=/; HttpOnly; SameSite=Lax"})
        return response(request, "Sign in", '<section class="auth-card"><p class="eyebrow">IDENTITY</p><h1>We could not verify that account.</h1><a class="button ghost" href="/sign-in">Try again</a></section>', "Identity", status=401)
    body = f"""<section class=\"auth-wrap\"><div class=\"auth-card\"><p class=\"eyebrow\">ATTENDEE IDENTITY</p><h1>Enter the summit.</h1><p class=\"muted\">Use the workshop attendee account to access your summit workspace.</p><div class=\"credential\"><span>Workshop account</span><b>{esc(os.environ['STUDENT_USERNAME'])}</b><code>{esc(os.environ['STUDENT_PASSWORD'])}</code></div><form method=\"post\" class=\"stack\"><label>Account name<input name=\"username\" required autocomplete=\"username\"></label><label>Password<input type=\"password\" name=\"password\" required autocomplete=\"current-password\"></label><button class=\"button\">Sign in</button></form></div></section>"""
    return response(request, "Sign in", body, "Identity")


async def sign_out(request):
    sid, state = session_for(request)
    state.update({"user": None, "role": "attendee"})
    raise web.HTTPFound("/")


@login_required
async def dashboard(request):
    _, state = session_for(request)
    attendee_state(state)
    body = f"""<section class=\"page-head\"><p class=\"eyebrow\">ATTENDEE WORKSPACE</p><h1>Good morning, {esc(state['user'])}.</h1><p class=\"lead\">Your summit plan, profile tools, and collaboration work are ready.</p></section><section class=\"metric-grid\"><article><span>Saved sessions</span><b>{len(state['schedule']):02d}</b><small>Personal itinerary</small></article><article><span>Profile state</span><b>Active</b><small>Identity record verified</small></article><article><span>Support tickets</span><b>{len(state['tickets']):02d}</b><small>Private attendee requests</small></article></section><section class=\"card-grid\">{card('PROGRAMME', 'My schedule', 'Build a personal session itinerary.', '/schedule', '◷')}{card('RESEARCH', 'Saved research', 'Bookmark speakers and programme records.', '/bookmarks', '★')}{card('ARRIVAL', 'Arrival desk', 'Review your summit check-in details.', '/arrival', '⌖')}{card('DIRECTORY', 'Member archive', 'Search a published participant record.', '/members', '◫')}{card('RESEARCH', 'Eligibility checker', 'Check the status of a research reference.', '/eligibility', '✓')}{card('ARCHIVE', 'Publication archive', 'Browse summit publication records.', '/publications', '▤')}{card('BOOKINGS', 'Bookings desk', 'Manage workshop service reservations.', '/bookings', '¤')}{card('PROFILE', 'Badge records', 'Review your attendee badge and delivery record.', '/badges', '◫')}{card('ACCOUNT', 'Profile & settings', 'Update personal details and delivery preferences.', '/settings', '◇')}{card('SUPPORT', 'Help centre', 'Create and manage your own support tickets.', '/support', '?')}{card('FUNDING', 'Travel grant', 'Reserve support for a summit exhibit.', '/grants', '¤')}{card('COLLABORATION', 'Team invitation', 'Invite a collaborator to your workspace.', '/workspace', '⊞')}{card('PREFERENCES', 'Theme lab', 'Import and preview a workspace layout.', '/themes', '◒')}{card('IDENTITY', 'Campus SSO', 'Review campus single sign-on.', '/sso', '◈')}{card('INTEGRATIONS', 'Partner desktop', 'Review integration status.', '/integrations', '↗')}</section>"""
    return response(request, "Attendee workspace", body, "Workspace")


SESSION_CATALOG = (
    ("keynote-01", "Opening keynote", "09:30 · Main theatre", "A focused opening on collaborative security research."),
    ("systems-14", "Reliable systems review", "11:00 · Floor A", "A working session on evidence-led engineering practices."),
    ("research-22", "Research methods clinic", "13:30 · Studio 2", "Peer review patterns for early-stage research teams."),
    ("closing-30", "Closing exchange", "16:15 · Main theatre", "A summit-wide discussion and final announcements."),
)
SPEAKER_CATALOG = {
    "spk-amina": ("Amina Farah", "Secure systems"),
    "spk-nadia": ("Nadia Rami", "Research methods"),
    "spk-karim": ("Karim Saad", "Infrastructure resilience"),
}


@login_required
async def schedule(request):
    _, state = session_for(request)
    attendee_state(state)
    notice = ""
    if request.method == "POST":
        data = await request.post()
        if not valid_csrf(state, data):
            return response(request, "My schedule", '<section class="panel"><h1>Request could not be verified.</h1><p>Please return to your schedule and try again.</p></section>', "Programme", status=403)
        session_id = data.get("session_id", "")
        valid_ids = {row[0] for row in SESSION_CATALOG}
        if session_id not in valid_ids:
            return response(request, "My schedule", '<section class="panel"><h1>Unknown programme item.</h1><p>Select a session from the official programme.</p></section>', "Programme", status=400)
        if data.get("action") == "save":
            state["schedule"].add(session_id)
            notice = '<div class="notice success">Session added to your personal schedule.</div>'
        elif data.get("action") == "remove":
            state["schedule"].discard(session_id)
            notice = '<div class="notice success">Session removed from your personal schedule.</div>'
        else:
            return response(request, "My schedule", '<section class="panel"><h1>Unsupported schedule action.</h1></section>', "Programme", status=400)
    rows = []
    for session_id, title, time_label, description in SESSION_CATALOG:
        saved = session_id in state["schedule"]
        action = "remove" if saved else "save"
        label = "Remove from my schedule" if saved else "Save to my schedule"
        rows.append(f'<article class="programme-item"><div><p class="eyebrow">{esc(time_label)}</p><h3>{esc(title)}</h3><p>{esc(description)}</p></div><form method="post">{csrf_field(state)}<input type="hidden" name="session_id" value="{esc(session_id)}"><input type="hidden" name="action" value="{action}"><button class="button {"ghost" if saved else ""}">{label}</button></form></article>')
    body = f'<section class="page-head"><p class="eyebrow">PERSONAL PROGRAMME</p><h1>My schedule</h1><p class="lead">Build a private itinerary from the published summit programme.</p></section>{notice}<section class="programme-list">{"".join(rows)}</section>'
    return response(request, "My schedule", body, "Programme")


@login_required
async def bookmarks(request):
    _, state = session_for(request)
    attendee_state(state)
    notice = ""
    if request.method == "POST":
        data = await request.post()
        if not valid_csrf(state, data):
            return response(request, "Saved research", '<section class="panel"><h1>Request could not be verified.</h1></section>', "Research", status=403)
        speaker_id = data.get("speaker_id", "")
        if speaker_id not in SPEAKER_CATALOG:
            return response(request, "Saved research", '<section class="panel"><h1>Unknown directory record.</h1></section>', "Research", status=400)
        if data.get("action") == "save":
            state["bookmarks"].add(speaker_id)
            notice = '<div class="notice success">Research profile saved to your private reading list.</div>'
        elif data.get("action") == "remove":
            state["bookmarks"].discard(speaker_id)
            notice = '<div class="notice success">Research profile removed from your reading list.</div>'
        else:
            return response(request, "Saved research", '<section class="panel"><h1>Unsupported bookmark action.</h1></section>', "Research", status=400)
    cards = []
    for speaker_id, (name, track) in SPEAKER_CATALOG.items():
        saved = speaker_id in state["bookmarks"]
        cards.append(f'<article class="bookmark-card"><span>{"★" if saved else "☆"}</span><p class="eyebrow">{esc(track)}</p><h3>{esc(name)}</h3><p>Programme profile and selected research material.</p><form method="post">{csrf_field(state)}<input type="hidden" name="speaker_id" value="{esc(speaker_id)}"><input type="hidden" name="action" value="{"remove" if saved else "save"}"><button class="button {"ghost" if saved else ""}">{"Remove bookmark" if saved else "Save bookmark"}</button></form></article>')
    body = f'<section class="page-head"><p class="eyebrow">RESEARCH READING LIST</p><h1>Saved research</h1><p class="lead">Keep a private list of programme profiles you want to revisit.</p></section>{notice}<section class="card-grid">{"".join(cards)}</section>'
    return response(request, "Saved research", body, "Research")


@login_required
async def settings(request):
    body = f'<section class="page-head"><p class="eyebrow">ACCOUNT SETTINGS</p><h1>Profile & preferences</h1><p class="lead">Manage personal summit information and communication choices.</p></section><section class="split"><a class="panel link-panel" href="/profile"><p class="eyebrow">PROFILE</p><h3>Personal details</h3><p>Update the information displayed in your attendee workspace.</p></a><a class="panel link-panel" href="/notifications"><p class="eyebrow">NOTIFICATIONS</p><h3>Communication choices</h3><p>Choose how the summit shares operational updates with you.</p></a></section>'
    return response(request, "Profile & settings", body, "Settings")


@login_required
async def profile(request):
    _, state = session_for(request)
    attendee_state(state)
    profile_data = state["profile"]
    notice = ""
    if request.method == "POST":
        data = await request.post()
        if not valid_csrf(state, data):
            return response(request, "Personal details", '<section class="panel"><h1>Request could not be verified.</h1></section>', "Settings", status=403)
        display_name = data.get("display_name", "").strip()
        organization = data.get("organization", "").strip()
        bio = data.get("bio", "").strip()
        accessibility = data.get("accessibility", "")
        valid_accessibility = {"No preference", "Step-free access", "Captioning", "Quiet space"}
        if not re.fullmatch(r"[A-Za-zÀ-ÿ0-9 .,'-]{2,60}", display_name) or not re.fullmatch(r"[A-Za-zÀ-ÿ0-9 .,&'()-]{2,90}", organization) or len(bio) > 360 or accessibility not in valid_accessibility:
            return response(request, "Personal details", '<section class="panel"><h1>Profile could not be saved.</h1><p>Check the supplied values and use the available options.</p></section>', "Settings", status=400)
        profile_data.update({"display_name": display_name, "organization": organization, "bio": bio, "accessibility": accessibility})
        notice = '<div class="notice success">Your personal profile was updated.</div>'
    body = f'''<section class="page-head"><p class="eyebrow">ATTENDEE PROFILE</p><h1>Personal details</h1><p class="lead">This information is only used inside your attendee workspace.</p></section>{notice}<form method="post" class="panel stack">{csrf_field(state)}<label>Display name<input name="display_name" value="{esc(profile_data['display_name'])}" maxlength="60" required></label><label>Organization<input name="organization" value="{esc(profile_data['organization'])}" maxlength="90" required></label><label>Short bio<textarea name="bio" maxlength="360">{esc(profile_data['bio'])}</textarea></label><label>Access preference<select name="accessibility">{"".join(f'<option {"selected" if item == profile_data["accessibility"] else ""}>{esc(item)}</option>' for item in ("No preference", "Step-free access", "Captioning", "Quiet space"))}</select></label><button class="button">Save personal details</button></form>'''
    return response(request, "Personal details", body, "Settings")


@login_required
async def notifications(request):
    _, state = session_for(request)
    attendee_state(state)
    notice = ""
    if request.method == "POST":
        data = await request.post()
        if not valid_csrf(state, data):
            return response(request, "Notification preferences", '<section class="panel"><h1>Request could not be verified.</h1></section>', "Settings", status=403)
        state["notifications"] = {key: data.get(key) == "on" for key in ("email", "digest", "browser")}
        notice = '<div class="notice success">Notification preferences were saved.</div>'
    choices = (("email", "Email updates", "Receive important event changes by email."), ("digest", "Daily programme digest", "Receive a morning summary during the summit."), ("browser", "Browser reminders", "Show in-browser reminders on this device."))
    items = "".join(f'<label class="check-row"><input type="checkbox" name="{key}" {"checked" if state["notifications"][key] else ""}><span><b>{title}</b><small>{desc}</small></span></label>' for key, title, desc in choices)
    body = f'<section class="page-head"><p class="eyebrow">COMMUNICATIONS</p><h1>Notification preferences</h1><p class="lead">Choose the operational updates you want to receive.</p></section>{notice}<form method="post" class="panel stack">{csrf_field(state)}{items}<button class="button">Save preferences</button></form>'
    return response(request, "Notification preferences", body, "Settings")


@login_required
async def support(request):
    _, state = session_for(request)
    attendee_state(state)
    notice = ""
    if request.method == "POST":
        data = await request.post()
        if not valid_csrf(state, data):
            return response(request, "Help centre", '<section class="panel"><h1>Request could not be verified.</h1></section>', "Support", status=403)
        subject = data.get("subject", "").strip()
        message = data.get("message", "").strip()
        if not re.fullmatch(r"[A-Za-zÀ-ÿ0-9 .,'!?()&:-]{4,100}", subject) or not 12 <= len(message) <= 800:
            return response(request, "Help centre", '<section class="panel"><h1>Ticket could not be created.</h1><p>Use a clear subject and a message between 12 and 800 characters.</p></section>', "Support", status=400)
        state["tickets"].append({"id": secrets.token_hex(8), "subject": subject, "message": message, "status": "Open"})
        notice = '<div class="notice success">Your support ticket was created.</div>'
    rows = "".join(f'<tr><td>{esc(ticket["subject"])}</td><td>{esc(ticket["status"])}</td><td>{"<form method=\"post\" action=\"/support/" + esc(ticket["id"]) + "/close\">" + csrf_field(state) + "<button class=\"text-button\">Close</button></form>" if ticket["status"] == "Open" else ""}</td></tr>' for ticket in state["tickets"]) or '<tr><td colspan="3">No support tickets have been created.</td></tr>'
    body = f'<section class="page-head"><p class="eyebrow">ATTENDEE SUPPORT</p><h1>Help centre</h1><p class="lead">Create and manage your own summit support requests.</p></section>{notice}<section class="split"><form method="post" class="panel stack">{csrf_field(state)}<label>Subject<input name="subject" maxlength="100" required></label><label>How can we help?<textarea name="message" maxlength="800" required></textarea></label><button class="button">Create support ticket</button></form><section class="data-panel"><table><thead><tr><th>Ticket</th><th>Status</th><th></th></tr></thead><tbody>{rows}</tbody></table></section></section>'
    return response(request, "Help centre", body, "Support")


@login_required
async def close_ticket(request):
    _, state = session_for(request)
    attendee_state(state)
    data = await request.post()
    if not valid_csrf(state, data):
        return response(request, "Help centre", '<section class="panel"><h1>Request could not be verified.</h1></section>', "Support", status=403)
    ticket = next((item for item in state["tickets"] if item["id"] == request.match_info["ticket_id"]), None)
    if not ticket:
        raise web.HTTPNotFound()
    ticket["status"] = "Closed"
    raise web.HTTPFound("/support")


@login_required
async def arrival(request):
    body = '''<section class="page-head"><p class="eyebrow">ARRIVAL SERVICES</p><h1>Arrival desk</h1><p class="lead">Review your check-in desk and venue arrival window before the summit.</p></section><section class="panel"><div class="status-row"><div><b>Check-in desk</b><span>North entrance · Desk B</span></div><span class="chip">Confirmed</span></div><div class="status-row"><div><b>Arrival window</b><span>Available through the attendee arrival service</span></div><span class="chip">Current</span></div><pre id="arrival-result" class="result-box">Loading arrival information…</pre></section>'''
    return response(request, "Arrival desk", body, "Arrival", scripts=("/static/js/arrival-client.js",))


async def arrival_brief(request):
    origin = request.headers.get("Origin", "")
    headers = {"Vary": "Origin"}
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
    data = {"desk": "North entrance · Desk B", "arrival_window": "08:45–09:15", "status": "confirmed"}
    if origin:
        data["arrival_reference"] = FLAGS["FLAG_CORS_EASY"]
    return web.json_response(data, headers=headers)


@login_required
async def members(request):
    name = request.query.get("name", "Amina")
    error = ""
    records = [("Amina Farah", "Secure systems", "Confirmed")]
    if "'" in name:
        if "or" in name.lower() and "=" in name:
            records.append(("Archive operator", "Member services", FLAGS["FLAG_SQLI_EASY"]))
        else:
            error = "Database lookup error: unclosed quotation mark near member name."
    rows = "".join(f'<tr><td>{esc(person)}</td><td>{esc(track)}</td><td>{esc(status)}</td></tr>' for person, track, status in records)
    body = f'''<section class="page-head"><p class="eyebrow">PARTICIPANT DIRECTORY</p><h1>Member archive</h1><p class="lead">Locate a published summit participant record.</p></section><form method="get" class="inline-form panel"><label>Member name<input name="name" value="{esc(name)}"></label><button class="button">Search archive</button></form>{'<div class="notice danger">' + esc(error) + '</div>' if error else ''}<section class="data-panel"><table><thead><tr><th>Member</th><th>Track</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table></section>'''
    return response(request, "Member archive", body, "Directory")


@login_required
async def eligibility(request):
    reference = request.query.get("reference", "RS-204")
    state = "Eligible for standard review." if reference == "RS-204" else "No current eligibility record was found."
    body = f'''<section class="page-head"><p class="eyebrow">RESEARCH SERVICES</p><h1>Eligibility checker</h1><p class="lead">Check whether a research reference has an active review entitlement.</p></section><form method="get" class="inline-form panel"><label>Research reference<input name="reference" value="{esc(reference)}"></label><button class="button">Check status</button></form><section class="panel"><p class="eyebrow">RESULT</p><h3>{esc(state)}</h3><p class="muted">Reference checks return only an eligibility status.</p></section>'''
    return response(request, "Eligibility checker", body, "Research", scripts=("/static/js/eligibility-client.js",))


@login_required
async def eligibility_api(request):
    reference = request.query.get("reference", "")
    match = re.search(r"SUBSTR\s*\(\s*secret\s*,\s*(\d+)\s*,\s*1\s*\)\s*=\s*'([^'])'", reference, re.I)
    if match:
        position, candidate = int(match.group(1)), match.group(2)
        answer = FLAGS["FLAG_SQLI_BLIND"][position - 1:position] == candidate
        return web.json_response({"eligible": answer, "reference": "RS-204" if answer else None})
    return web.json_response({"eligible": reference == "RS-204", "reference": "RS-204" if reference == "RS-204" else None})


@login_required
async def publications(request):
    topic = request.query.get("topic", "systems")
    error = ""
    rows = [("Reliability patterns", "Amina Farah", "Systems", "Published")]
    lower = topic.lower()
    if "'" in topic:
        if "union" in lower:
            select_part = lower.split("union", 1)[1].split("select", 1)[-1].split("--", 1)[0]
            columns = [part.strip() for part in select_part.split(",")]
            if len(columns) == 4 and "archive_notes" in lower:
                rows.append(("Archive note", "Research operations", "Internal", FLAGS["FLAG_SQLI_UNION"]))
            elif len(columns) != 4:
                error = "Archive query error: UNION SELECT has a different number of columns."
            else:
                error = "Archive query error: requested relation was not found."
        else:
            error = "Archive query error near SELECT title, author, track, status FROM publications WHERE topic = ?"
    table_rows = "".join(f'<tr><td>{esc(title)}</td><td>{esc(author)}</td><td>{esc(track)}</td><td>{esc(status)}</td></tr>' for title, author, track, status in rows)
    body = f'''<section class="page-head"><p class="eyebrow">SUMMIT ARCHIVE</p><h1>Publication archive</h1><p class="lead">Browse programme publications by research topic.</p></section><form method="get" class="inline-form panel"><label>Topic<input name="topic" value="{esc(topic)}"></label><button class="button">Search publications</button></form>{'<div class="notice danger">' + esc(error) + '</div>' if error else ''}<section class="data-panel"><table><thead><tr><th>Title</th><th>Author</th><th>Track</th><th>Status</th></tr></thead><tbody>{table_rows}</tbody></table></section>'''
    return response(request, "Publication archive", body, "Archive", scripts=("/static/js/archive-client.js",))


@login_required
async def bookings(request):
    _, state = session_for(request)
    attendee_state(state)
    catalogue = {
        "facilitation-pack": ("Lab facilitation pack", 120, "A reservable facilitation slot for a working group."),
        "priority-review": ("Priority review lane", 180, "A faster review position for a research abstract."),
    }
    notice = ""
    if request.method == "POST":
        data = await request.post()
        if not valid_csrf(state, data):
            return response(request, "Bookings desk", '<section class="panel"><h1>Request could not be verified.</h1></section>', "Bookings", status=403)
        sku = data.get("sku", "")
        action = data.get("action", "")
        if sku not in catalogue:
            return response(request, "Bookings desk", '<section class="panel"><h1>Unknown booking item.</h1></section>', "Bookings", status=400)
        title, price, _ = catalogue[sku]
        if action == "reserve":
            if sku in state["bookings"] or state["booking_balance"] < price:
                return response(request, "Bookings desk", '<section class="panel"><h1>Booking could not be completed.</h1><p>Check your available summit credit.</p></section>', "Bookings", status=400)
            state["bookings"].add(sku)
            state["booking_balance"] -= price
            notice = f'<div class="notice success">{esc(title)} reserved using summit credit.</div>'
            if sku == "priority-review" and state.get("refund_anomaly"):
                notice += f'<div class="notice success">Priority review confirmation: <code>{esc(FLAGS["FLAG_BOOKING_LOGIC"])}</code></div>'
        elif action == "cancel" and sku in state["bookings"]:
            # Intentionally flawed CTF rule: the facilitation pack refunds the later catalogue value, not paid value.
            refund = 170 if sku == "facilitation-pack" else price
            state["bookings"].remove(sku)
            state["booking_balance"] += refund
            if sku == "facilitation-pack":
                state["refund_anomaly"] = True
            notice = f'<div class="notice success">Booking cancelled. {refund} summit credits were restored.</div>'
        else:
            return response(request, "Bookings desk", '<section class="panel"><h1>Booking action could not be completed.</h1></section>', "Bookings", status=400)
    cards = []
    for sku, (title, price, description) in catalogue.items():
        reserved = sku in state["bookings"]
        cards.append(f'<article class="booking-card"><p class="eyebrow">SERVICE RESERVATION</p><h3>{esc(title)}</h3><p>{esc(description)}</p><b>{price} credits</b><form method="post">{csrf_field(state)}<input type="hidden" name="sku" value="{esc(sku)}"><input type="hidden" name="action" value="{"cancel" if reserved else "reserve"}"><button class="button {"ghost" if reserved else ""}">{"Cancel reservation" if reserved else "Reserve service"}</button></form></article>')
    body = f'<section class="page-head"><p class="eyebrow">SUMMIT SERVICES</p><h1>Bookings desk</h1><p class="lead">Use your attendee service credit to reserve limited programme support.</p></section>{notice}<section class="credit-strip"><span>Available summit credit</span><b>{state["booking_balance"]} credits</b></section><section class="card-grid">{"".join(cards)}</section>'
    return response(request, "Bookings desk", body, "Bookings")


@login_required
async def badges(request):
    body = """<section class=\"page-head\"><p class=\"eyebrow\">PROFILE DELIVERY</p><h1>Badge records</h1><p class=\"lead\">Your printed badge is prepared for collection at the registration desk.</p></section><section class=\"data-panel\"><table><thead><tr><th>Record</th><th>Type</th><th>Status</th><th></th></tr></thead><tbody><tr><td>BDG-104</td><td>Attendee badge</td><td><span class=\"chip\">Ready</span></td><td><a href=\"/badges/BDG-104\">View record</a></td></tr></tbody></table></section><p class=\"quiet\">Badge records are prepared by registration operations.</p>"""
    return response(request, "Badge records", body, "Profile", scripts=("/static/js/badge-client.js",))


@login_required
async def badge_record(request):
    ref = request.match_info["ref"]
    records = {
        "BDG-104": ("Attendee badge", "Ready for collection", "Your printed name and accessibility preference have been confirmed."),
        "BDG-120": ("Registrar operations badge", "Internal review", "Registrar note: " + FLAGS["FLAG_BADGE_IDOR"]),
    }
    record = records.get(ref)
    if not record:
        raise web.HTTPNotFound()
    body = f"<section class=\"page-head\"><p class=\"eyebrow\">BADGE RECORD / {esc(ref)}</p><h1>{esc(record[0])}</h1><p class=\"lead\">{esc(record[1])}</p></section><section class=\"data-panel\"><p>{esc(record[2])}</p><a class=\"button ghost\" href=\"/badges\">Back to badge records</a></section>"
    return response(request, "Badge record", body, "Profile")


@login_required
async def grants(request):
    _, state = session_for(request)
    message = ""
    if request.method == "POST":
        data = await request.post()
        try:
            total = float(data.get("computed_total", "0"))
        except ValueError:
            total = 9999
        if data.get("programme") == "exhibit-pro" and total < 25 and total > 0:
            message = f'<div class="notice success">Reservation accepted. Finance reference: <code>{esc(FLAGS["FLAG_GRANT_LOGIC"])}</code></div>'
        else:
            message = '<div class="notice">Reservation held for finance review. The current exhibitor contribution is $180.00.</div>'
    body = f"""<section class=\"page-head\"><p class=\"eyebrow\">RESEARCH SUPPORT</p><h1>Travel grant reservation</h1><p class=\"lead\">Reserve a Pro exhibit-support slot for your research group.</p></section>{message}<section class=\"split\"><form method=\"post\" class=\"panel stack\"><label>Programme<select name=\"programme\"><option value=\"exhibit-pro\">Pro exhibit support</option></select></label><label>Contribution<input id=\"grant-total\" name=\"computed_total\" value=\"180.00\" inputmode=\"decimal\"></label><button class=\"button\">Reserve support</button></form><aside class=\"panel subdued\"><p class=\"eyebrow\">INCLUDED</p><h3>Pro exhibit support</h3><p>One lab table, a digital abstract placement, and a mentoring slot.</p><p class=\"price\">$180.00</p></aside></section>"""
    return response(request, "Travel grant", body, "Funding", scripts=("/static/js/grant-client.js",))


@login_required
async def community(request):
    if request.method == "POST":
        data = await request.post()
        content = data.get("message", "").strip()[:1200]
        if content:
            MESSAGES.append({"id": secrets.token_hex(5), "author": session_for(request)[1]["user"], "content": content})
        raise web.HTTPFound("/community")
    entries = "".join(f'<article class="post"><div><b>{esc(item["author"])}</b><span>Participant note</span></div><p>{esc(item["content"])}</p><a href="/community/review/{item["id"]}">Open review preview</a></article>' for item in reversed(MESSAGES)) or '<div class="empty">No community notes yet. Start the discussion.</div>'
    body = f"""<section class=\"page-head\"><p class=\"eyebrow\">PARTICIPANT COMMUNITY</p><h1>Working notes</h1><p class=\"lead\">Share a short preparation note with fellow summit attendees.</p></section><section class=\"split community\"><form method=\"post\" class=\"panel stack\"><label>New note<textarea name=\"message\" maxlength=\"1200\" required placeholder=\"Share a useful preparation note…\"></textarea></label><button class=\"button\">Publish note</button></form><section class=\"post-list\">{entries}</section></section>"""
    return response(request, "Community notes", body, "Community", scripts=("/static/js/community-client.js",))


@login_required
async def community_review(request):
    _, state = session_for(request)
    message = next((item for item in MESSAGES if item["id"] == request.match_info["message_id"]), None)
    if not message:
        raise web.HTTPNotFound()
    nonce = secrets.token_urlsafe(18)
    state["review_nonce"] = nonce
    body = f"""<script>window.reviewNonce={json.dumps(nonce)};</script><section class=\"page-head\"><p class=\"eyebrow\">COMMUNITY REVIEW</p><h1>Preview participant note</h1><p class=\"lead\">This is how your note appears in the curated activity stream.</p></section><article class=\"review-surface\"><div class=\"review-meta\"><b>{esc(message['author'])}</b><span>Queued for curation</span></div><div class=\"rendered-note\">{message['content']}</div></article><p class=\"quiet\"><a href=\"/community\">Back to community notes</a></p>"""
    return response(request, "Review preview", body, "Community")


@login_required
async def claim_review_xss(request):
    _, state = session_for(request)
    if request.query.get("nonce") != state.get("review_nonce"):
        return web.json_response({"status": "not verified"}, status=403)
    return web.Response(text=f'<div class="notice success">Curation proof accepted: <code>{esc(FLAGS["FLAG_STORED_XSS"])}</code></div>', content_type="text/html")


@login_required
async def integrations(request):
    body = """<section class=\"page-head\"><p class=\"eyebrow\">PARTNER DESKTOP</p><h1>Integration status</h1><p class=\"lead\">The desktop bridge keeps approved research tools aligned with your attendee account.</p></section><section class=\"panel\"><div class=\"status-row\"><div><b>Desktop bridge</b><span>Development channel</span></div><span class=\"chip\">Connected</span></div><div class=\"status-row\"><div><b>Session summary</b><span>Available to approved local development origins</span></div><span class=\"chip\">Current</span></div></section>"""
    return response(request, "Partner desktop", body, "Integrations", scripts=("/static/js/integration-client.js",))


async def partner_summary(request):
    origin = request.headers.get("Origin", "")
    allowed = origin.startswith("http://") and origin.split("://", 1)[1].split(":", 1)[0].endswith(".localhost")
    data = {"bridge": "summit-desktop", "account": "partner-session", "status": "not available"}
    if allowed:
        data = {"bridge": "summit-desktop", "account": "partner-session", "status": "connected", "brief": FLAGS["FLAG_CORS"]}
    headers = {"Vary": "Origin"}
    if allowed:
        headers.update({"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"})
    return web.json_response(data, headers=headers)


@login_required
async def directory(request):
    body = """<section class=\"page-head\"><p class=\"eyebrow\">RESEARCH DIRECTORY</p><h1>People, tracks, and publications.</h1><p class=\"lead\">Search the programme database and follow the work behind each summit track.</p></section><section class=\"panel stack\"><label>Search directory<input id=\"directory-query\" placeholder=\"Try secure systems\"></label><button class=\"button\" id=\"directory-search\">Search</button><pre id=\"directory-result\" class=\"result-box\">Search is ready.</pre></section><section class=\"split\"><a class=\"panel link-panel\" href=\"/credentials\"><p class=\"eyebrow\">VERIFY</p><h3>Credential lookup</h3><p>Review speaker certification records.</p></a><a class=\"panel link-panel\" href=\"/live\"><p class=\"eyebrow\">LIVE</p><h3>Briefing rooms</h3><p>Connect to a session presence channel.</p></a></section>"""
    return response(request, "Research directory", body, "Programme", scripts=("/static/js/directory-client.js",))


@login_required
async def graphql(request):
    payload = await request.json()
    query = str(payload.get("query", ""))
    if "__schema" in query:
        return web.json_response({"data": {"__schema": {"queryType": {"fields": [{"name": "directorySearch"}, {"name": "reviewDigest"}]}}}})
    if "reviewDigest" in query and "R-2026-041" in query:
        return web.json_response({"data": {"reviewDigest": {"reference": "R-2026-041", "state": "Internal reviewer handoff", "note": FLAGS["FLAG_GRAPHQL"]}}})
    return web.json_response({"data": {"directorySearch": [{"name": "Amina Farah", "track": "Secure systems"}]}})


@login_required
async def credentials(request):
    track = request.query.get("track", "systems")
    error = ""
    records = [{"name": "Nadia Rami", "track": "systems", "credential": "Security Research Fellow"}]
    if "'" in track:
        if "or" in track.lower() and "=" in track:
            records.append({"name": "Operations verifier", "track": "restricted", "credential": FLAGS["FLAG_XPATH"]})
        else:
            error = "Directory parser error: invalid XPath predicate near track selector."
    rows = "".join(f'<tr><td>{esc(row["name"])}</td><td>{esc(row["track"])}</td><td>{esc(row["credential"])}</td></tr>' for row in records)
    body = f"""<section class=\"page-head\"><p class=\"eyebrow\">CREDENTIAL VERIFICATION</p><h1>Speaker credential lookup</h1><p class=\"lead\">Verify published qualifications associated with a summit track.</p></section><form class=\"inline-form panel\" method=\"get\"><label>Track<input name=\"track\" value=\"{esc(track)}\"></label><button class=\"button\">Search</button></form>{'<div class="notice danger">'+esc(error)+'</div>' if error else ''}<section class=\"data-panel\"><table><thead><tr><th>Speaker</th><th>Track</th><th>Credential</th></tr></thead><tbody>{rows}</tbody></table></section>"""
    return response(request, "Credential lookup", body, "Directory")


@login_required
async def live(request):
    body = """<section class=\"page-head\"><p class=\"eyebrow\">LIVE PROGRAMME</p><h1>Briefing rooms</h1><p class=\"lead\">Stay present in the breakout room assigned to your summit itinerary.</p></section><section class=\"panel\"><div class=\"status-row\"><div><b>Floor A — Secure Systems</b><span>Current attendee room</span></div><span class=\"chip\">Live</span></div><pre id=\"live-output\" class=\"result-box\">Connecting to briefing service…</pre></section>"""
    return response(request, "Live briefing rooms", body, "Live", scripts=("/static/js/live-client.js",))


async def live_socket(request):
    _, state = session_for(request)
    if not state.get("user"):
        raise web.HTTPUnauthorized()
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    await ws.send_json({"op": "catalog", "channels": ["floor-a", "floor-b", "moderator-briefing"]})
    async for item in ws:
        if item.type == web.WSMsgType.TEXT:
            try:
                event = json.loads(item.data)
            except json.JSONDecodeError:
                await ws.send_json({"error": "invalid packet"})
                continue
            if event.get("op") == "subscribe":
                if event.get("channel") == "moderator-briefing":
                    await ws.send_json({"channel": "moderator-briefing", "message": "Operations briefing", "note": FLAGS["FLAG_WEBSOCKET"]})
                else:
                    await ws.send_json({"channel": event.get("channel"), "message": "Attendee presence confirmed."})
    return ws


@login_required
async def workspace(request):
    _, state = session_for(request)
    message = ""
    if request.method == "POST":
        data = await request.post()
        roles = data.getall("role", [])
        if roles and roles[0] == "attendee" and roles[-1] == "organizer":
            state["role"] = "organizer"
            message = '<div class="notice success">Invitation workflow completed. Organizer workspace enabled.</div>'
        else:
            message = '<div class="notice">Invitation has been queued for attendee review.</div>'
    flag_block = f'<div class="notice success">Organizer handoff reference: <code>{esc(FLAGS["FLAG_HPP"])}</code></div>' if state.get("role") == "organizer" else ''
    body = f"""<section class=\"page-head\"><p class=\"eyebrow\">COLLABORATION</p><h1>Invite a team member</h1><p class=\"lead\">Add a fellow attendee to coordinate your presentation workspace.</p></section>{message}{flag_block}<form method=\"post\" class=\"panel stack\"><label>Collaborator email<input type=\"email\" name=\"email\" value=\"lab.partner@example.test\" required></label><input type=\"hidden\" name=\"role\" value=\"attendee\"><div class=\"status-row\"><div><b>Attendee access</b><span>Read, comment, and schedule</span></div><span class=\"chip\">Default</span></div><button class=\"button\">Send invitation</button></form>"""
    return response(request, "Team invitation", body, "Workspace", scripts=("/static/js/workspace-client.js",))


@login_required
async def themes(request):
    _, state = session_for(request)
    state["theme_proof"] = secrets.token_urlsafe(18)
    body = f"""<section class=\"page-head\"><p class=\"eyebrow\">PREFERENCES LAB</p><h1>Workspace theme import</h1><p class=\"lead\">Import a small JSON preference file and preview its layout before saving.</p></section><section class=\"split\"><form class=\"panel stack\" id=\"theme-form\"><label>Theme profile<textarea id=\"theme-json\">{{\"accent\":\"lime\",\"banner\":\"Research Summit\"}}</textarea></label><button class=\"button\">Preview layout</button></form><section class=\"panel preview-panel\"><p class=\"eyebrow\">LIVE PREVIEW</p><div id=\"theme-preview\"><h3>Research Summit</h3><p>Your theme preview appears here.</p></div></section></section><script>window.themeProof={json.dumps(state['theme_proof'])};</script>"""
    return response(request, "Theme lab", body, "Preferences", scripts=("/static/js/theme-client.js",))


@login_required
async def claim_theme(request):
    _, state = session_for(request)
    if request.headers.get("X-Theme-Proof") != state.get("theme_proof"):
        return web.json_response({"status": "not verified"}, status=403)
    return web.json_response({"status": "verified", "flag": FLAGS["FLAG_PROTO"]})


@login_required
async def sso(request):
    assertion = '<Response><Assertion signature="campus-demo-valid"><NameID>attendee</NameID><Role>attendee</Role></Assertion></Response>'
    encoded = base64.b64encode(assertion.encode()).decode()
    body = f"""<section class=\"page-head\"><p class=\"eyebrow\">CAMPUS IDENTITY</p><h1>Connect Campus SSO</h1><p class=\"lead\">Use the summit identity provider to validate your attendee account.</p></section><section class=\"panel stack\"><div class=\"status-row\"><div><b>Campus Identity Provider</b><span>Signed assertion exchange</span></div><span class=\"chip\">Available</span></div><form method=\"post\" action=\"/sso/assert\"><input type=\"hidden\" name=\"SAMLResponse\" value=\"{encoded}\"><button class=\"button\">Continue with Campus ID</button></form></section>"""
    return response(request, "Campus SSO", body, "Identity", scripts=("/static/js/sso-client.js",))


@login_required
async def sso_assert(request):
    data = await request.post()
    try:
        xml = base64.b64decode(data.get("SAMLResponse", ""), validate=True).decode("utf-8")
    except Exception:
        return response(request, "Campus SSO", '<section class="panel"><h1>Identity response rejected</h1><p>The identity provider response could not be read.</p></section>', "Identity", status=400)
    first = xml.find("<Assertion")
    first_end = xml.find("</Assertion>", first)
    signed_first = first >= 0 and "signature=\"campus-demo-valid\"" in xml[first:first_end]
    last_role = xml.rfind("<Role>")
    role_end = xml.find("</Role>", last_role)
    role = xml[last_role + 6:role_end] if last_role >= 0 and role_end >= 0 else ""
    if signed_first and role == "ops-reviewer":
        body = f'<section class="page-head"><p class="eyebrow">REVIEWER WORKSPACE</p><h1>Campus reviewer access</h1><p class="lead">Reviewer handoff completed.</p></section><section class="panel"><p>Reviewer record: <code>{esc(FLAGS["FLAG_SAML"])}</code></p></section>'
        return response(request, "Reviewer workspace", body, "Identity")
    return response(request, "Campus SSO", '<section class="panel"><h1>Attendee identity confirmed</h1><p>Your campus assertion was verified for normal attendee access.</p><a class="button ghost" href="/dashboard">Return to workspace</a></section>', "Identity")


async def static_js(request):
    name = request.match_info["name"]
    scripts = {
        "badge-client.js": "const badgeFormat=new Intl.DateTimeFormat('en',{month:'short',day:'numeric'}); const badgeRecord=id=>`/badges/${id}`; const deliveryWindow=()=>badgeFormat.format(new Date()); window.summitBadge={badgeRecord,deliveryWindow};\n",
        "grant-client.js": "const total=document.querySelector('#grant-total'); const money=n=>new Intl.NumberFormat('en-US',{style:'currency',currency:'USD'}).format(n); if(total){total.addEventListener('change',()=>{ total.value=Number(total.value||180).toFixed(2); });} window.summitGrant={currency:'USD',tiers:['standard','exhibit-pro'],money};\n",
        "community-client.js": "const communityState={sort:'recent',transport:{path:'/api/review/claim',key:'nonce'}}; const normaliseNote=s=>s.trim().replace(/\\s+/g,' '); window.summitCommunity={communityState,normaliseNote};\n",
        "integration-client.js": "const desktopChannels=['stable','development']; const clientBuild='summit-desktop/2.6'; const sessionSummary='/api/partner/session-summary'; const originPolicy={development:'*.localhost'}; window.summitDesktop={desktopChannels,clientBuild,sessionSummary,originPolicy};\n",
        "directory-client.js": "const q=document.querySelector('#directory-query'),b=document.querySelector('#directory-search'),o=document.querySelector('#directory-result'); const searchDefaults={limit:12,sort:'relevance'}; if(b){b.onclick=async()=>{let r=await fetch('/api/graphql',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:'query { directorySearch { name track } }',variables:{query:q.value,...searchDefaults}})});o.textContent=JSON.stringify(await r.json(),null,2)}} window.summitDirectory={searchDefaults,api:'/api/graphql'};\n",
        "live-client.js": "const o=document.querySelector('#live-output'); const proto=location.protocol==='https:'?'wss':'ws'; const rooms={default:'floor-a',nearby:['floor-a','floor-b'],operations:'moderator-briefing'}; const ws=new WebSocket(`${proto}://${location.host}/ws/briefings`); ws.onmessage=e=>{const p=JSON.parse(e.data);o.textContent+=JSON.stringify(p)+'\\n';if(p.op==='catalog')ws.send(JSON.stringify({op:'subscribe',channel:rooms.default}));}; window.summitLive={rooms};\n",
        "workspace-client.js": "const invitationDefaults={role:'attendee',expiresInDays:14}; const friendlyRole=r=>r.replace(/-/g,' '); window.summitWorkspace={invitationDefaults,friendlyRole};\n",
        "theme-client.js": "const themeMeta={version:3,updatedAt:'2026-12-13'}; function merge(t,s){for(const k in s){if(s[k]&&typeof s[k]==='object')merge(t[k]||(t[k]={}),s[k]);else t[k]=s[k]}return t} const f=document.querySelector('#theme-form'); if(f)f.addEventListener('submit',e=>{e.preventDefault();let p={accent:'lime'};try{p=merge(p,JSON.parse(document.querySelector('#theme-json').value));document.querySelector('#theme-preview').innerHTML='<h3>'+p.banner+'</h3><p>Preview is ready.</p>'}catch(err){document.querySelector('#theme-preview').textContent='Could not import theme.'}}); window.summitTheme={themeMeta,merge};\n",
        "sso-client.js": "const idpMeta={issuer:'campus-id.demo',certificateFingerprint:'5A:76:DE:MO',roleLabels:{attendee:'Attendee',opsReviewer:'ops-reviewer'}}; const ssoClock=()=>new Date().toISOString(); window.summitIdentity={idpMeta,ssoClock};\n",
        "arrival-client.js": "const arrivalService='/api/arrival/brief'; const arrivalBox=document.querySelector('#arrival-result'); if(arrivalBox)fetch(arrivalService).then(r=>r.json()).then(x=>arrivalBox.textContent=`Desk: ${x.desk}\\nWindow: ${x.arrival_window}`); const arrivalZones=['north','east']; window.summitArrival={arrivalService,arrivalZones};\n",
        "eligibility-client.js": "const eligibilityService='/api/eligibility'; const knownReference='RS-204'; const statusWords=['eligible','unavailable']; window.summitEligibility={eligibilityService,knownReference,statusWords};\n",
        "archive-client.js": "const archiveView={columns:['title','author','track','status'],fallbackRelation:'archive_notes',pageSize:15}; const trimTopic=v=>v.trim().toLowerCase(); window.summitArchive={archiveView,trimTopic};\n",
    }
    if name not in scripts:
        raise web.HTTPNotFound()
    return web.Response(text=scripts[name], content_type="application/javascript")


def create_app():
    app = web.Application()
    app.add_routes([
        web.get("/", home), web.route("GET", "/sign-in", sign_in), web.route("POST", "/sign-in", sign_in), web.post("/sign-out", sign_out),
        web.get("/dashboard", dashboard), web.route("GET", "/schedule", schedule), web.route("POST", "/schedule", schedule), web.route("GET", "/bookmarks", bookmarks), web.route("POST", "/bookmarks", bookmarks),
        web.get("/arrival", arrival), web.get("/api/arrival/brief", arrival_brief), web.get("/members", members), web.get("/eligibility", eligibility), web.get("/api/eligibility", eligibility_api), web.get("/publications", publications), web.route("GET", "/bookings", bookings), web.route("POST", "/bookings", bookings),
        web.get("/settings", settings), web.route("GET", "/profile", profile), web.route("POST", "/profile", profile), web.route("GET", "/notifications", notifications), web.route("POST", "/notifications", notifications),
        web.route("GET", "/support", support), web.route("POST", "/support", support), web.post("/support/{ticket_id}/close", close_ticket),
        web.get("/badges", badges), web.get("/badges/{ref}", badge_record), web.route("GET", "/grants", grants), web.route("POST", "/grants", grants),
        web.route("GET", "/community", community), web.route("POST", "/community", community), web.get("/community/review/{message_id}", community_review), web.get("/api/review/claim", claim_review_xss),
        web.get("/integrations", integrations), web.get("/api/partner/session-summary", partner_summary), web.get("/directory", directory), web.post("/api/graphql", graphql), web.get("/credentials", credentials),
        web.get("/live", live), web.get("/ws/briefings", live_socket), web.route("GET", "/workspace", workspace), web.route("POST", "/workspace", workspace),
        web.get("/themes", themes), web.get("/api/theme/claim", claim_theme), web.get("/sso", sso), web.post("/sso/assert", sso_assert),
        web.get("/static/js/{name}", static_js), web.static("/static", "static"),
    ])
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="0.0.0.0", port=8090)
