# server.py
# ---------------------------------------------------------
# Auth + Login Tracking (city-only) + STRICT Registration
#
# Highlights:
# - Primary key = username (string)
# - Tracks device logins: device_id, device_name, IP, UA, city, timestamps
# - City only (no region/country); never NULL (default "Unknown")
# - /api/auth/register is STRICT: requires either:
#       a) Header X-Admin-Token == ADMIN_API_KEY  OR
#       b) Body invite_code == REGISTRATION_CODE
#   (No local/private IP fallback)
# - All sensitive config from .env (loaded via python-dotenv)
#
# Endpoints:
#   GET  /api/auth/health
#   POST /api/auth/login     {username, password, device_id, device_name, app_version}
#   POST /api/auth/register  {username, password, invite_code?}
#   GET  /api/auth/devices?username=...
#   GET  /api/auth/logins?username=...&limit=50
# ---------------------------------------------------------

import os
import re
import ipaddress
from datetime import datetime

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
import requests

# --- load .env early ---
from dotenv import load_dotenv
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)

# ----------------- DB CONFIG (from .env) -----------------
# Prefer DATABASE_URL; fallback to local SQLite file for dev.
db_uri = os.getenv("DATABASE_URL") or f"sqlite:///{os.path.join(BASE_DIR, 'auth.db')}"
print(">>> USING DB:", db_uri)

app.config["SQLALCHEMY_DATABASE_URI"] = db_uri
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
CORS(app)  # desktop client ko allow

# ----------------- MODELS -----------------
class User(db.Model):
    """Server credentials. Primary key = username (string)."""
    __tablename__ = "user"
    username = db.Column(db.String(120), primary_key=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)

class Device(db.Model):
    """Unique device per user (username as FK). City-only; never NULL."""
    __tablename__ = "device"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(120), db.ForeignKey("user.username"), index=True, nullable=False)
    device_id = db.Column(db.String(128), nullable=False)          # e.g., sha256(MAC)
    device_name = db.Column(db.String(255))
    user_agent = db.Column(db.String(512))
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_ip = db.Column(db.String(64))
    last_city = db.Column(db.String(128), default="Unknown", nullable=False)
    login_count = db.Column(db.Integer, default=0)

    __table_args__ = (db.UniqueConstraint("user_id", "device_id", name="uq_user_device"),)

class LoginEvent(db.Model):
    """Audit trail per successful login. City-only; never NULL."""
    __tablename__ = "login_event"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(120), db.ForeignKey("user.username"), index=True, nullable=False)
    device_id = db.Column(db.String(128), nullable=False)
    login_time = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    ip = db.Column(db.String(64))
    user_agent = db.Column(db.String(512))
    city = db.Column(db.String(128), default="Unknown", nullable=False)
    app_version = db.Column(db.String(32))

with app.app_context():
    db.create_all()  # no default seeding

# ----------------- ENV SETTINGS -----------------
GEO_PROVIDER      = (os.getenv("GEO_PROVIDER") or "").strip().lower()  # "ipapi" or "ipinfo"
IPINFO_TOKEN      = (os.getenv("IPINFO_TOKEN") or "").strip()
ADMIN_API_KEY     = (os.getenv("ADMIN_API_KEY") or "").strip()
REGISTRATION_CODE = (os.getenv("REGISTRATION_CODE") or "").strip()      # invite code

# ----------------- HELPERS -----------------
def _client_ip() -> str:
    """Use X-Forwarded-For first, else remote_addr."""
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or ""

def _is_private_or_local(ip: str) -> bool:
    """Private (10/172.16-31/192.168) or loopback."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback
    except Exception:
        return True  # unknown → treat private

def _geo_lookup_city(ip: str) -> str:
    """Resolve city for public IP; fallback 'Unknown' (never empty)."""
    if not ip or _is_private_or_local(ip):
        return "Unknown"
    try:
        if GEO_PROVIDER == "ipinfo" and IPINFO_TOKEN:
            r = requests.get(f"https://ipinfo.io/{ip}?token={IPINFO_TOKEN}", timeout=4)
            if r.ok:
                return (r.json() or {}).get("city") or "Unknown"
        elif GEO_PROVIDER == "ipapi":
            r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=4)
            if r.ok:
                return (r.json() or {}).get("city") or "Unknown"
    except Exception:
        pass
    return "Unknown"

def _register_authorized(invite_code_from_body: str) -> bool:
    """
    STRICT registration gate:
      - Allow if header X-Admin-Token == ADMIN_API_KEY
      - OR if body invite_code == REGISTRATION_CODE
      - Else deny. (No local/private IP fallback)
    """
    token = (request.headers.get("X-Admin-Token") or "").strip()
    if ADMIN_API_KEY and token == ADMIN_API_KEY:
        return True
    if REGISTRATION_CODE and (invite_code_from_body or "") == REGISTRATION_CODE:
        return True
    return False

# ----------------- ROUTES -----------------
@app.route("/api/auth/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})

@app.route("/api/auth/login", methods=["POST"])
def login():
    """
    Validate credentials + record tracking.
    Body: {username, password, device_id, device_name, app_version}
    On success: upsert Device + insert LoginEvent + update last_login
    """
    data = request.get_json() or {}
    username    = (data.get("username")    or "").strip()
    password    =  data.get("password")    or ""
    device_id   = (data.get("device_id")   or "").strip() or "unknown"
    device_name = (data.get("device_name") or "").strip() or "unknown"
    app_version = (data.get("app_version") or "").strip()

    if not username or not password:
        return jsonify({"success": False, "message": "Username/password required"}), 400

    user = User.query.filter_by(username=username).first()
    if not (user and check_password_hash(user.password_hash, password)):
        return jsonify({"success": False, "message": "Invalid credentials"}), 401

    ip   = _client_ip()
    ua   = request.headers.get("User-Agent", "")
    city = _geo_lookup_city(ip)

    now = datetime.utcnow()
    # upsert device
    device = Device.query.filter_by(user_id=user.username, device_id=device_id).first()
    if device:
        device.last_seen   = now
        device.last_ip     = ip
        device.user_agent  = ua
        device.device_name = device_name or device.device_name
        device.last_city   = city or "Unknown"
        device.login_count = (device.login_count or 0) + 1
    else:
        device = Device(
            user_id=user.username,
            device_id=device_id,
            device_name=device_name,
            user_agent=ua,
            first_seen=now,
            last_seen=now,
            last_ip=ip,
            last_city=city or "Unknown",
            login_count=1
        )
        db.session.add(device)

    # login event + last_login
    event = LoginEvent(
        user_id=user.username,
        device_id=device_id,
        login_time=now,
        ip=ip,
        user_agent=ua,
        city=city or "Unknown",
        app_version=app_version,
    )
    user.last_login = now
    db.session.add(event)
    db.session.commit()

    return jsonify({"success": True})

@app.route("/api/auth/register", methods=["POST"])
def register():
    """
    STRICT: Admin-Token OR Invite Code required.
    Body:
      {
        "username": "3-120 chars, [A-Za-z0-9_.-]",
        "password": ">=6 chars",
        "invite_code": "required if REGISTRATION_CODE is set (or use Admin-Token header)"
      }
    """
    data = request.get_json() or {}
    username    = (data.get("username")    or "").strip()
    password    =  data.get("password")    or ""
    invite_code = (data.get("invite_code") or "").strip()

    # Authorization
    if not _register_authorized(invite_code):
        return jsonify({"success": False, "message": "Unauthorized (admin token or valid invite code required)"}), 401

    # Validation
    if not username or not password:
        return jsonify({"success": False, "message": "Username and password are required"}), 400
    if not (3 <= len(username) <= 120):
        return jsonify({"success": False, "message": "Username length must be 3-120"}), 400
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", username):
        return jsonify({"success": False, "message": "Username may contain letters, numbers, '_', '-', '.' only"}), 400
    if len(password) < 6:
        return jsonify({"success": False, "message": "Password must be at least 6 characters"}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"success": False, "message": "User already exists"}), 409

    # Create
    user = User(username=username, password_hash=generate_password_hash(password))
    db.session.add(user)
    db.session.commit()
    return jsonify({"success": True, "username": username}), 201

@app.route("/api/auth/devices", methods=["GET"])
def list_devices():
    """List unique devices for a user (city-only)."""
    username = (request.args.get("username") or "").strip()
    if not username:
        return jsonify({"error": "username required"}), 400
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify([])

    rows = Device.query.filter_by(user_id=user.username).order_by(Device.last_seen.desc()).all()
    out = [{
        "device_id": d.device_id,
        "device_name": d.device_name,
        "user_agent": d.user_agent,
        "first_seen": d.first_seen.isoformat(),
        "last_seen": d.last_seen.isoformat(),
        "last_ip": d.last_ip,
        "last_city": d.last_city or "Unknown",
        "login_count": d.login_count,
    } for d in rows]
    return jsonify(out)

@app.route("/api/auth/logins", methods=["GET"])
def list_logins():
    """Recent login events (city-only)."""
    username = (request.args.get("username") or "").strip()
    if not username:
        return jsonify({"error": "username required"}), 400
    limit = int(request.args.get("limit") or 50)
    limit = max(1, min(limit, 500))

    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify([])

    rows = (LoginEvent.query
            .filter_by(user_id=user.username)
            .order_by(LoginEvent.login_time.desc())
            .limit(limit)
            .all())
    out = [{
        "device_id": e.device_id,
        "login_time": e.login_time.isoformat(),
        "ip": e.ip,
        "city": e.city or "Unknown",
        "user_agent": e.user_agent,
        "app_version": e.app_version,
    } for e in rows]
    return jsonify(out)

# ----------------- MAIN -----------------
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
