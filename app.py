import os
import re
import string
import random
from datetime import datetime, timezone
from flask import Flask, request, redirect, render_template, jsonify, make_response
from user_agents import parse
import requests

app = Flask(__name__)

CLOUDANT_URL = os.environ.get("CLOUDANT_URL", "").rstrip("/")
CLOUDANT_APIKEY = os.environ.get("CLOUDANT_APIKEY", "")
URLS_DB = "urls"
CLICKS_DB = "clicks"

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


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "Unknown"


def lookup_country(ip):
    if not ip or ip in ("127.0.0.1", "::1", "Unknown"):
        return "Local"
    try:
        resp = requests.get(f"https://ipapi.co/{ip}/country_name/", timeout=1.5)
        if resp.status_code == 200 and resp.text.strip():
            return resp.text.strip()
    except Exception:
        pass
    return "Unknown"


@app.route("/", methods=["GET", "POST"])
def index():
    short_url = None
    code = None
    error = None

    if request.method == "POST":
        long_url = (request.form.get("long_url") or "").strip()
        match = re.search(r"https?://[^\s\]\)]+", long_url)
        if match:
            long_url = match.group(0)
        elif not long_url.startswith(("http://", "https://")):
            long_url = "https://" + long_url

        if len(long_url) < 10 or "." not in long_url:
            error = "Please enter a valid URL."
        else:
            try:
                init_cloudant()
                code = generate_code()
                doc = {
                    "_id": code,
                    "code": code,
                    "long_url": long_url,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
                res = requests.post(
                    f"{CLOUDANT_URL}/{URLS_DB}",
                    headers=cloudant_headers(),
                    json=doc,
                    timeout=10,
                )
                res.raise_for_status()
                short_url = request.host_url.rstrip("/") + "/" + code
            except Exception as exc:
                error = f"Database error: {exc}"

    resp = make_response(render_template("index.html", short_url=short_url, code=code, error=error))
    if short_url:
        resp.set_cookie(f"owner_{code}", "1", max_age=60 * 60 * 24 * 30, samesite="Lax")
    return resp


@app.route("/<code>")
def redirect_url(code):
    try:
        doc = get_url_doc(code)
    except Exception:
        return "Database error", 500

    if not doc:
        return "Short URL not found", 404

    long_url = doc["long_url"]
    ua = parse(request.headers.get("User-Agent", ""))
    ip = get_client_ip()
    country = lookup_country(ip)

    device = "Mobile" if ua.is_mobile else ("Tablet" if ua.is_tablet else ("PC" if ua.is_pc else "Bot/Other"))
    browser = ua.browser.family or "Unknown"
    os_name = ua.os.family or "Unknown"

    is_owner = request.cookies.get(f"owner_{code}") == "1"
    click_type = "You" if is_owner else "Friend / Visitor"

    click_doc = {
        "code": code,
        "clicked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "click_type": click_type,
        "device": device,
        "browser": browser,
        "os_name": os_name,
        "country": country,
        "ip_address": ip,
    }
    try:
        requests.post(
            f"{CLOUDANT_URL}/{CLICKS_DB}",
            headers=cloudant_headers(),
            json=click_doc,
            timeout=5,
        )
    except Exception:
        pass

    return redirect(long_url, code=302)


@app.route("/analytics/<code>")
def analytics_page(code):
    doc = get_url_doc(code)
    if not doc:
        return "Link not found", 404
    return render_template("analytics.html", url_data=doc)


@app.route("/api/analytics/<code>")
def analytics_api(code):
    query = {
        "selector": {"code": code},
        "limit": 100,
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
    countries = {}

    for d in docs:
        b = d.get("browser", "Unknown")
        dv = d.get("device", "Unknown")
        c = d.get("country", "Unknown")
        browsers[b] = browsers.get(b, 0) + 1
        devices[dv] = devices.get(dv, 0) + 1
        countries[c] = countries.get(c, 0) + 1

    your_clicks = sum(1 for d in docs if d.get("click_type") == "You")
    friend_clicks = len(docs) - your_clicks

    return jsonify({
        "total_clicks": len(docs),
        "your_clicks": your_clicks,
        "friend_clicks": friend_clicks,
        "browsers": browsers,
        "devices": devices,
        "countries": countries,
        "recent_clicks": docs[:20],
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)