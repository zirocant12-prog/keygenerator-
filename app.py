import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from flask import Flask, jsonify, render_template, request, send_file

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    from delta_cryptor import obfuscate_for_delta
except ImportError:
    obfuscate_for_delta = None

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))

MAX_CHARS = 2_500_000
MAX_UPLOAD_BYTES = 4_000_000

FIREBASE_DB_URL = "https://publicpanel123-f16d3-default-rtdb.firebaseio.com"
KEY_TTL_SECONDS = 24 * 60 * 60  # 24 hours

BG_VIDEO_STATIC_PATH = os.path.join(BASE_DIR, "static", "bg.mp4")
BG_VIDEO_LOCAL_PATH = "/storage/emulated/0/bg.mp4"


def _sanitize_key(raw_key: str) -> str:
    return re.sub(r"[^A-Za-z0-9\-_]", "", str(raw_key or "").strip())


def _firebase_get_json(path: str):
    req = urllib.request.Request(f"{FIREBASE_DB_URL}/{path.lstrip('/')}", method="GET")
    with urllib.request.urlopen(req, timeout=8) as resp:
        raw_text = resp.read().decode("utf-8") or "null"
        return json.loads(raw_text)


@app.route("/bg.mp4")
def serve_bg_video():
    if os.path.isfile(BG_VIDEO_STATIC_PATH):
        return send_file(BG_VIDEO_STATIC_PATH, mimetype="video/mp4", conditional=True)
    if os.path.isfile(BG_VIDEO_LOCAL_PATH):
        return send_file(BG_VIDEO_LOCAL_PATH, mimetype="video/mp4", conditional=True)
    return jsonify({"error": "bg.mp4 not found"}), 404


@app.route("/")
def index():
    return render_template("key_generator.html")


@app.route("/key-generator")
def key_generator():
    return render_template("key_generator.html")


@app.route("/api/status", methods=["GET"])
def api_status():
    try:
        codex_data = _firebase_get_json("codex.json")
        if not isinstance(codex_data, dict):
            codex_data = {}

        blocked = bool(codex_data.get("blockKey") is True and codex_data.get("unblockKey") is not True)
        announcement_enabled = bool(codex_data.get("announcementEnabled") is True)
        announcement_text = str(codex_data.get("announcement") or "")

        used_raw = codex_data.get("used")
        max_raw = codex_data.get("max")
        used_num = int(used_raw) if isinstance(used_raw, (int, float)) else None
        max_num = int(max_raw) if isinstance(max_raw, (int, float)) else None

        return jsonify({
            "ok": True,
            "blocked": blocked,
            "announcementEnabled": announcement_enabled,
            "announcement": announcement_text,
            "used": used_num,
            "max": max_num,
        })
    except Exception:
        return jsonify({
            "ok": False,
            "blocked": False,
            "announcementEnabled": False,
            "announcement": "",
            "used": None,
            "max": None,
        }), 200


@app.route("/api/upload", methods=["POST"])
def api_upload():
    if "file" not in request.files:
        return jsonify({"error": "Walang na-attach na file."}), 400

    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Walang napiling file."}), 400

    low = uploaded.filename.lower()
    if not (low.endswith(".lua") or low.endswith(".txt")):
        return jsonify({"error": "Tanging .lua o .txt files lang ang pwede."}), 400

    raw = uploaded.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        return jsonify({"error": f"Masyadong malaki ang file (max {MAX_UPLOAD_BYTES // 1_000_000}MB)."}), 400

    text = raw.decode("utf-8", errors="replace")
    if len(text) > MAX_CHARS:
        return jsonify({"error": f"Masyadong mahaba ang script (max {MAX_CHARS:,} chars)."}), 400

    return jsonify({
        "filename": uploaded.filename,
        "code": text,
        "chars": len(text),
    })


@app.route("/api/obfuscate", methods=["POST"])
def api_obfuscate():
    if obfuscate_for_delta is None:
        return jsonify({"error": "Hindi naka-configure ang delta_cryptor module."}), 501

    data = request.get_json(silent=True) or {}
    code = data.get("code", "")

    try:
        rounds = int(data.get("rounds", 1))
    except (TypeError, ValueError):
        rounds = 1
    rounds = max(1, min(3, rounds))

    if not isinstance(code, str) or not code.strip():
        return jsonify({"error": "Maglagay o mag-upload muna ng Lua script."}), 400

    if len(code) > MAX_CHARS:
        return jsonify({"error": f"Masyadong mahaba ang script (max {MAX_CHARS:,} characters)."}), 400

    try:
        result = obfuscate_for_delta(code, rounds=rounds)
        if not result:
            return jsonify({"error": "Walang output na na-generate."}), 500
        return jsonify({"output": result, "length": len(result)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/check-key", methods=["POST"])
def api_check_key():
    data = request.get_json(silent=True) or {}
    clean_key = _sanitize_key(data.get("key", ""))
    if not clean_key:
        return jsonify({"exists": False, "active": False, "expired": True, "disabled": False})

    try:
        key_rec = _firebase_get_json(f"codexKeys/{clean_key}.json")
        if not isinstance(key_rec, dict):
            return jsonify({"exists": False, "active": False, "expired": True, "disabled": False})

        now_ts = int(time.time())
        expires_at = int(key_rec.get("expiresAt") or 0)
        disabled = key_rec.get("active") is False
        is_expired = expires_at <= now_ts
        is_active = (not disabled) and (not is_expired)

        return jsonify({
            "exists": True,
            "active": is_active,
            "expired": is_expired,
            "disabled": disabled,
            "key": clean_key,
            "expiresAt": expires_at,
            "remainingSeconds": max(0, expires_at - now_ts),
        })
    except Exception:
        return jsonify({"exists": False, "active": False, "expired": True, "disabled": False}), 200


@app.route("/api/generate-key", methods=["POST"])
def api_generate_key():
    data = request.get_json(silent=True) or {}
    if not data.get("verified"):
        return jsonify({"error": "Kailangan munang matapos ang lahat ng steps."}), 400

    existing_key = _sanitize_key(data.get("existingKey", ""))
    now_ts = int(time.time())

    if existing_key:
        try:
            existing_rec = _firebase_get_json(f"codexKeys/{existing_key}.json")
            if isinstance(existing_rec, dict):
                existing_exp = int(existing_rec.get("expiresAt") or 0)
                if existing_rec.get("active") is not False and existing_exp > now_ts:
                    return jsonify({
                        "error": "May aktibo ka pang 24-hour key. Hintayin munang mag-expire bago mag-generate ulit.",
                        "activeKey": existing_key,
                        "expiresAt": existing_exp,
                    }), 429
        except Exception:
            pass

    try:
        codex_data = _firebase_get_json("codex.json")
        if isinstance(codex_data, dict) and codex_data.get("blockKey") is True and codex_data.get("unblockKey") is not True:
            return jsonify({"error": "Naka-block pansamantala ang paggawa ng key."}), 403
    except Exception:
        pass

    expires_at = now_ts + KEY_TTL_SECONDS
    new_key = f"CODEX-24H-{secrets.token_hex(4).upper()}-{secrets.token_hex(2).upper()}"

    payload = {
        "key": new_key,
        "createdAt": now_ts,
        "expiresAt": expires_at,
        "durationHours": 24,
        "active": True,
    }

    try:
        put_body = json.dumps(payload).encode("utf-8")
        put_req = urllib.request.Request(
            f"{FIREBASE_DB_URL}/codexKeys/{new_key}.json",
            data=put_body,
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        with urllib.request.urlopen(put_req, timeout=10) as resp:
            if resp.status not in (200, 204):
                return jsonify({"error": "Hindi na-save ang key sa Firebase."}), 502
    except urllib.error.URLError as e:
        return jsonify({"error": f"Firebase connection error: {e}"}), 502

    return jsonify({
        "key": new_key,
        "createdAt": now_ts,
        "expiresAt": expires_at,
        "expiresInSeconds": KEY_TTL_SECONDS,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
