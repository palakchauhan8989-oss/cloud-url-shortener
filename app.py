import os
import re
import hmac
import hashlib
import string
import random
from datetime import datetime, timezone, timedelta
from urllib.parse import quote
from flask import Flask, request, redirect, render_template, jsonify, make_response
from user_agents import parse
import requests

app = Flask(__name__)

CLOUDANT_URL = os.environ.get("CLOUDANT_URL", "").rstrip("/")
CLOUDANT_APIKEY = os.environ.get("CLOUDANT_APIKEY", "")
APP_SECRET = os.environ.get("APP_SECRET", "") or (CLOUDANT_APIKEY[:24] if CLOUDANT_APIKEY else "dev-secret-key")
URLS_DB = "urls"
CLICKS_DB = "clicks"
IST = timezone(timedelta(hours=5, minutes=30))

_token_cache = {"token": None, "expires_at": 0}


def get_iam_token():
    if not CLOUDANT_APIKEY:
        raise RuntimeError("CLOUDANT_APIKEY environment variable is not set.")
    now = datetime.now(timezone.utc).timestamp()
    if _token_cache["token"] and now < _token_cache["expires_at"] - 60:
        return _token_cache["token"]

    resp = requests.post(
        "https://iam.cloud.ibm.com/identity/token",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data={
            "grant_type": "urn:ibm:params:oauth:grant-type:apikey",
            "apikey": CLOUDANT_APIKEY,
        },
        timeout=10,
    )
    resp.raise_for_status()
    payload = resp.json()
    _token_cache["token"] = payload["access_token"]
    _token_cache["expires_at"] = now + int(payload.get("expires_in", 3600))
    return _token_cache["token"]


def cloudant_headers():
    return {
        "Authorization": f"Bearer {get_iam_token()}",
        "Content-Type": "application/json",
    }


def init_cloudant():
    if not CLOUDANT_URL or not CLOUDANT_APIKEY:
        return
    for db_name in (URLS_DB, CLICKS_DB):
        url = f"{CLOUDANT_URL}/{db_name}"
        r = requests.put(url, headers=cloudant_headers(), timeout=10)
        if r.status_code not in (201, 412):
            raise RuntimeError(f"Failed to init DB {db_name}: {r.status_code} {r.text}")


def get_url_doc(code):
    r = requests.get(f"{CLOUDANT_URL}/{URLS_DB}/{code}", headers=cloudant_headers(), timeout=10)
    if r.status_code == 200:
        return r.json()
    return None


def generate_code(length=6):
    chars = string.ascii_letters + string.digits
    while True:
        code = "".join(random.choices(chars, k=length))
        if not get_url_doc(code):
            return code


def sanitize_alias(alias):
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "-", (alias or "").strip())
    return cleaned[:24].strip("-")


def normalize_url(raw_url):
    u = (raw_url or "").strip()
    if not u:
        return ""
    match = re.search(r"https?://[^\s\]\)]+", u)
    if match:
        u = match.group(0)
    elif not u.startswith(("http://", "https://")):
        u = "https://" + u
    return u


def get_client_ip():
    for header in ("CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For", "X-Real-IP"):
        val = request.headers.get(header, "")
        if val:
            first_ip = val.split(",")[0].strip()
            if first_ip:
                return first_ip
    return request.remote_addr or "Unknown"


def is_bot_or_preview(ua, raw_ua):
    low_ua = (raw_ua or "").lower()
    bot_markers = (
        "whatsapp", "facebookexternalhit", "facebot", "telegrambot",
        "twitterbot", "linkedinbot", "slackbot", "discordbot",
        "googlebot", "bingbot", "yandex", "curl", "python-requests", "bot", "crawler", "spider"
    )
    if ua.is_bot:
        return True
    return any(marker in low_ua for marker in bot_markers)


def sign_value(val):
    return hmac.new(APP_SECRET.encode("utf-8"), val.encode("utf-8"), hashlib.sha256).hexdigest()[:24]


def get_device_key(code):
    cookie_val = (request.cookies.get(f"dev_{code}") or "").strip()
    if ":" in cookie_val:
        raw_id, sig = cookie_val.split(":", 1)
        if raw_id and hmac.compare_digest(sign_value(f"{code}:{raw_id}"), sig):
            return raw_id

    raw_ua = request.headers.get("User-Agent", "")
    ua = parse(raw_ua)
    ip = get_client_ip()
    fp_source = f"{code}|{ip}|{ua.os.family}|{ua.os.version_string}|{ua.device.family}"
    return hashlib.sha256(fp_source.encode("utf-8")).hexdigest()[:16]


def count_clicks_for_code(code):
    query = {"selector": {"code": code}, "limit": 500}
    r = requests.post(
        f"{CLOUDANT_URL}/{CLICKS_DB}/_find",
        headers=cloudant_headers(),
        json=query,
        timeout=10,
    )
    if r.status_code == 200:
        return len(r.json().get("docs", []))
    return 0


def count_device_clicks(code, device_key):
    query = {
        "selector": {"code": code, "device_key": device_key},
        "limit": 500,
    }
    r = requests.post(
        f"{CLOUDANT_URL}/{CLICKS_DB}/_find",
        headers=cloudant_headers(),
        json=query,
        timeout=10,
    )
    if r.status_code == 200:
        return len(r.json().get("docs", []))
    return 0


def check_link_access(doc, device_key):
    expires_at = doc.get("expires_at_ts")
    if expires_at and datetime.now(timezone.utc).timestamp() > float(expires_at):
        return False, "This link has expired."

    max_clicks = doc.get("max_clicks")
    if max_clicks:
        current_clicks = count_clicks_for_code(doc.get("code") or doc.get("_id"))
        if current_clicks >= int(max_clicks):
            return False, "This link has reached its total maximum click/view limit."

    max_per_device = doc.get("max_per_device")
    if max_per_device:
        per_dev = int(max_per_device)
        used_on_device = count_device_clicks(doc.get("code") or doc.get("_id"), device_key)
        if used_on_device >= per_dev:
            label = "1 time" if per_dev == 1 else f"{per_dev} times"
            return False, f"This link can only be opened {label} per device. Your device limit has been reached."

    return True, ""


def record_visit(code, media_type="link", device_key=""):
    raw_ua = request.headers.get("User-Agent", "")
    ua = parse(raw_ua)
    if is_bot_or_preview(ua, raw_ua):
        return None

    ip = get_client_ip()
    device = "Mobile" if ua.is_mobile else ("Tablet" if ua.is_tablet else ("PC" if ua.is_pc else "Other"))
    browser = ua.browser.family or "Unknown"
    os_name = ua.os.family or "Unknown"

    visitor_name = (request.args.get("by") or request.args.get("name") or "").strip()
    is_owner = request.cookies.get(f"owner_{code}") == "1"

    if visitor_name:
        click_type = visitor_name[:40]
    elif is_owner:
        click_type = "You"
    else:
        click_type = "Friend / Visitor"

    now_ist = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")
    click_id = f"{code}_{int(datetime.now(timezone.utc).timestamp() * 1000)}_{random.randint(100,999)}"

    click_doc = {
        "_id": click_id,
        "code": code,
        "media_type": media_type,
        "device_key": device_key,
        "clicked_at": now_ist,
        "click_type": click_type,
        "device": device,
        "browser": browser,
        "os_name": os_name,
        "watch_seconds": 0,
        "ip_address": ip,
    }
    try:
        res = requests.post(
            f"{CLOUDANT_URL}/{CLICKS_DB}",
            headers=cloudant_headers(),
            json=click_doc,
            timeout=10,
        )
        if res.status_code in (200, 201, 202):
            return click_id
    except Exception:
        pass
    return None


def build_media_fallback_html(doc, click_id):
    media_type = doc.get("media_type", "media")
    long_url = doc.get("long_url") or ""
    note_msg = doc.get("note_msg") or ""
    note_block = (
        f'<div style="margin-top:12px;padding:12px;background:#f1f5f9;border-radius:8px;">{note_msg}</div>'
        if note_msg else ""
    )

    if media_type == "photo" and long_url:
        body_media = f'<img src="{long_url}" alt="Shared Photo" style="width:100%;max-height:450px;border-radius:8px;margin-top:12px;object-fit:contain;" />'
    elif media_type == "video" and long_url:
        yt_match = re.search(r"(?:youtube\.com/(?:watch\?v=|embed/|shorts/)|youtu\.be/)([A-Za-z0-9_-]{6,})", long_url)
        if yt_match:
            yt_id = yt_match.group(1)
            player_html = f'<iframe src="https://www.youtube.com/embed/{yt_id}" style="width:100%;height:420px;border:0;border-radius:8px;margin-top:12px;" allow="autoplay; encrypted-media" allowfullscreen></iframe>'
        else:
            player_html = f'<video id="player" controls playsinline preload="metadata" src="{long_url}" style="width:100%;max-height:450px;border-radius:8px;margin-top:12px;background:#000;object-fit:contain;"></video>'

        body_media = f"""
        {player_html}
        <div style="margin-top:12px;font-size:14px;font-weight:bold;color:#1f2937;">
          Watch Time: <span id="watchSec">0</span>s <span id="syncStatus" style="font-weight:normal;font-size:12px;color:#4b5563;"></span>
        </div>
        <script>
          const clickId = {click_id!r};
          let watched = 0;
          let lastSent = 0;
          const watchEl = document.getElementById("watchSec");
          const statusEl = document.getElementById("syncStatus");

          async function sendSec(force = false) {{
            if (!clickId || watched <= 0) return;
            if (!force && watched - lastSent < 2) return;
            try {{
              const r = await fetch(`/api/watch/${{encodeURIComponent(clickId)}}`, {{
                method: "POST",
                headers: {{ "Content-Type": "application/json" }},
                body: JSON.stringify({{ seconds: watched }}),
                keepalive: true
              }});
              const d = await r.json().catch(() => ({{}}));
              if (r.ok && d.ok) {{
                lastSent = Math.max(lastSent, Number(d.watch_seconds || watched));
                watched = Math.max(watched, lastSent);
                watchEl.textContent = watched;
                statusEl.textContent = `(saved ${{lastSent}}s)`;
              }}
            }} catch (e) {{}}
          }}

          setInterval(() => {{
            if (!document.hidden) {{
              watched += 1;
              watchEl.textContent = watched;
              if (watched % 3 === 0) {{
                sendSec(false);
              }}
            }}
          }}, 1000);

          document.addEventListener("visibilitychange", () => {{
            if (document.hidden) {{
              sendSec(true);
            }}
          }});

          window.addEventListener("beforeunload", () => {{
            sendSec(true);
          }});
        </script>
        """
    elif long_url:
        body_media = f'<p style="margin-top:14px;"><a href="{long_url}" target="_blank" rel="noopener">Open Attached Link</a></p>'
    else:
        body_media = ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Shared Content</title>
</head>
<body style="font-family:Arial,sans-serif;max-width:780px;margin:40px auto;padding:0 16px;background:#f7f9fc;color:#1f2937;">
  <div style="background:#ffffff;padding:24px;border-radius:10px;box-shadow:0 4px 14px rgba(0,0,0,0.08);">
    <h2 style="margin-top:0;">Shared {media_type.capitalize()}</h2>
    {note_block}
    {body_media}
  </div>
</body>
</html>"""


@app.route("/", methods=["GET", "POST"])
def index():
    short_url = None
    code = None
    qr_url = None
    error = None

    if request.method == "POST":
        media_type = (request.form.get("media_type") or "link").strip().lower()
        if media_type not in ("link", "photo", "video", "message"):
            media_type = "link"

        target_url = normalize_url(request.form.get("long_url"))
        note_msg = (request.form.get("note_msg") or "").strip()[:300]
        custom_alias = sanitize_alias(request.form.get("custom_alias"))

        expiry_hours_raw = (request.form.get("expiry_hours") or "").strip()
        max_clicks_raw = (request.form.get("max_clicks") or "").strip()
        max_per_device_raw = (request.form.get("max_per_device") or "").strip()

        expires_at_ts = None
        if expiry_hours_raw:
            try:
                hrs = float(expiry_hours_raw)
                if hrs > 0:
                    expires_at_ts = datetime.now(timezone.utc).timestamp() + (hrs * 3600)
            except ValueError:
                error = "Invalid expiry hours."

        max_clicks = None
        if max_clicks_raw and not error:
            try:
                mc = int(max_clicks_raw)
                if mc > 0:
                    max_clicks = mc
            except ValueError:
                error = "Invalid max clicks value."

        max_per_device = None
        if max_per_device_raw and not error:
            try:
                mpd = int(max_per_device_raw)
                if mpd > 0:
                    max_per_device = mpd
            except ValueError:
                error = "Invalid max opens per device value."

        if not error and media_type != "message" and (len(target_url) < 8 or "." not in target_url):
            error = "Please enter a valid URL for Link, Photo, or Video."
        elif not error and media_type == "message" and not note_msg and not target_url:
            error = "Please enter a message or URL."

        if not error:
            try:
                init_cloudant()
                if custom_alias:
                    if get_url_doc(custom_alias):
                        error = f"Alias '{custom_alias}' is already taken. Try another."
                    else:
                        code = custom_alias
                else:
                    code = generate_code()

                if not error:
                    doc = {
                        "_id": code,
                        "code": code,
                        "media_type": media_type,
                        "long_url": target_url,
                        "note_msg": note_msg,
                        "expires_at_ts": expires_at_ts,
                        "max_clicks": max_clicks,
                        "max_per_device": max_per_device,
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    }
                    res = requests.post(
                        f"{CLOUDANT_URL}/{URLS_DB}",
                        headers=cloudant_headers(),
                        json=doc,
                        timeout=10,
                    )
                    res.raise_for_status()
                    base = request.host_url.rstrip("/")
                    short_url = f"{base}/{code}"
                    qr_url = f"https://api.qrserver.com/v1/create-qr-code/?size=180x180&data={quote(short_url)}"
            except Exception as exc:
                error = f"Database error: {exc}"

    resp = make_response(
        render_template(
            "index.html",
            short_url=short_url,
            code=code,
            qr_url=qr_url,
            error=error,
        )
    )
    if short_url and code:
        resp.set_cookie(f"owner_{code}", "1", max_age=60 * 60 * 24 * 30, samesite="Lax")
    return resp


@app.route("/<code>")
def redirect_url(code):
    try:
        doc = get_url_doc(code)
    except Exception as exc:
        return f"Database error: {exc}", 500

    if not doc:
        return "Short URL not found", 404

    raw_ua = request.headers.get("User-Agent", "")
    ua = parse(raw_ua)
    device_key = get_device_key(code)

    try:
        if not is_bot_or_preview(ua, raw_ua):
            allowed, reason = check_link_access(doc, device_key)
            if not allowed:
                return render_template("expired.html", reason=reason, code=code), 410

        media_type = doc.get("media_type", "link")
        if media_type in ("photo", "video", "message"):
            click_id = record_visit(code, media_type=media_type, device_key=device_key)
            try:
                html = render_template("media_view.html", item=doc, click_id=click_id or "")
            except Exception:
                html = build_media_fallback_html(doc, click_id or "")
            resp = make_response(html)
        else:
            record_visit(code, media_type="link", device_key=device_key)
            resp = make_response(redirect(doc["long_url"], code=302))

        signed_dev = f"{device_key}:{sign_value(f'{code}:{device_key}')}"
        resp.set_cookie(f"dev_{code}", signed_dev, max_age=60 * 60 * 24 * 30, samesite="Lax")
        return resp
    except Exception as exc:
        return f"Redirect error: {exc}", 500


@app.route("/api/watch/<click_id>", methods=["POST"])
def update_watch_time(click_id):
    payload = request.get_json(silent=True) or {}
    try:
        seconds = max(0, int(float(payload.get("seconds", 0))))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "invalid seconds"}), 400

    try:
        r = requests.get(f"{CLOUDANT_URL}/{CLICKS_DB}/{click_id}", headers=cloudant_headers(), timeout=10)
        if r.status_code != 200:
            return jsonify({"ok": False, "error": f"not found ({r.status_code})"}), 404

        doc = r.json()
        current_best = int(doc.get("watch_seconds") or 0)
        new_best = max(seconds, current_best)

        if new_best > current_best:
            doc["watch_seconds"] = new_best
            put_r = requests.put(
                f"{CLOUDANT_URL}/{CLICKS_DB}/{click_id}",
                headers=cloudant_headers(),
                json=doc,
                timeout=10,
            )
            if put_r.status_code not in (200, 201, 202):
                return jsonify({"ok": False, "error": f"cloudant put failed ({put_r.status_code})"}), 500

        return jsonify({"ok": True, "watch_seconds": new_best})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/analytics/<code>")
def analytics_page(code):
    doc = get_url_doc(code)
    if not doc:
        return "Link not found", 404
    base = request.host_url.rstrip("/")
    short_url = f"{base}/{code}"
    qr_url = f"https://api.qrserver.com/v1/create-qr-code/?size=180x180&data={quote(short_url)}"
    return render_template("analytics.html", url_data=doc, short_url=short_url, qr_url=qr_url)


@app.route("/api/analytics/<code>")
def analytics_api(code):
    query = {
        "selector": {"code": code},
        "limit": 200,
    }
    r = requests.post(
        f"{CLOUDANT_URL}/{CLICKS_DB}/_find",
        headers=cloudant_headers(),
        json=query,
        timeout=10,
    )
    docs = r.json().get("docs", []) if r.status_code == 200 else []
    docs.sort(key=lambda d: d.get("clicked_at", ""), reverse=True)

    browsers = {}
    devices = {}
    people = {}
    total_watch_seconds = 0

    for d in docs:
        b = d.get("browser", "Unknown")
        dv = d.get("device", "Unknown")
        who = d.get("click_type") or "Friend / Visitor"
        ws = int(d.get("watch_seconds") or 0)

        browsers[b] = browsers.get(b, 0) + 1
        devices[dv] = devices.get(dv, 0) + 1
        people[who] = people.get(who, 0) + 1
        total_watch_seconds += ws

    your_clicks = sum(1 for d in docs if d.get("click_type") == "You")
    friend_clicks = len(docs) - your_clicks

    return jsonify({
        "total_clicks": len(docs),
        "your_clicks": your_clicks,
        "friend_clicks": friend_clicks,
        "total_watch_seconds": total_watch_seconds,
        "browsers": browsers,
        "devices": devices,
        "people": people,
        "recent_clicks": docs[:30],
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
