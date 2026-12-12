import os
import base64
import logging
import socket
import smtplib
from email import policy
from email.parser import BytesParser
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formatdate, make_msgid
from datetime import datetime, timedelta, timezone

import certifi
from dotenv import load_dotenv
from flask import Flask, request, jsonify
from pymongo import MongoClient

# Indian Standard Time (IST = UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

def get_now_ist():
    return datetime.now(IST)

load_dotenv()
_parent_env = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.env')
if os.path.isfile(_parent_env):
    load_dotenv(_parent_env, override=False)
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10 MB

MONGO_URI = os.environ.get("MONGO_URI")
DB_NAME = os.environ.get("DB_NAME", "jsmchambers_db")
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", 587))
SMTP_USER = os.environ.get("SMTP_USER")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")

EMAIL_RELAY_SECRET = (os.environ.get("EMAIL_RELAY_SECRET") or "JSM_EMAIL_RELAY_2026").strip()
SOC_RELAY_SECRET = (os.environ.get("SOC_RELAY_SECRET") or "JSM_SOC_INTERNAL_RELAY_2026").strip()

email_logs_col = None
try:
    if MONGO_URI:
        client = MongoClient(MONGO_URI, tlsCAFile=certifi.where(), serverSelectionTimeoutMS=5000)
        db = client[DB_NAME]
        email_logs_col = db['email_logs']
        logging.info("Vercel Email Backend connected to MongoDB for email audit logs.")
except Exception as e:
    logging.warning(f"MongoDB log connection skipped/unavailable: {e}")


class IPv4SMTP(smtplib.SMTP):
    """Force IPv4 socket connection for reliable SMTP delivery."""
    def _get_socket(self, host, port, timeout):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if timeout is not None and timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
            sock.settimeout(timeout)
        sock.connect((host, port))
        return sock


def log_email(recipient, subject, status, smtp_response):
    if email_logs_col is None:
        return
    try:
        email_logs_col.insert_one({
            "recipient": recipient,
            "subject": subject,
            "status": status,
            "smtp_response": smtp_response,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        })
    except Exception as e:
        logging.error(f"Failed to log email: {e}")


def send_raw_mime(recipient_email, raw_bytes, subject_for_log="Notification", skip_log=False):
    if not recipient_email or "@" not in recipient_email:
        if not skip_log:
            log_email(recipient_email, subject_for_log, "Rejected", "Invalid email address format.")
        return {"success": False, "smtp_response": "Invalid email address format."}

    if not SMTP_USER or not SMTP_PASSWORD:
        if not skip_log:
            log_email(recipient_email, subject_for_log, "Failed", "SMTP Credentials missing on Vercel.")
        return {"success": False, "smtp_response": "SMTP Credentials missing on Vercel."}

    try:
        # Ensure From header never contains <None> if relayed from an environment without SMTP_USER
        if b"<None>" in raw_bytes or b"From: None" in raw_bytes:
            parsed = BytesParser(policy=policy.default).parsebytes(raw_bytes)
            if parsed["From"]:
                del parsed["From"]
            parsed["From"] = f"JSM Chambers <{SMTP_USER}>"
            raw_bytes = parsed.as_bytes()

        with IPv4SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASSWORD)
            result = server.sendmail(SMTP_USER, recipient_email, raw_bytes)

            if not result:
                if not skip_log:
                    log_email(recipient_email, subject_for_log, "SMTP Accepted", "250 OK - Message accepted for delivery (Vercel)")
                return {"success": True, "smtp_response": "250 OK - Message accepted for delivery (Vercel)"}
            else:
                resp = str(result)
                if not skip_log:
                    log_email(recipient_email, subject_for_log, "Rejected", resp)
                return {"success": False, "smtp_response": resp}

    except smtplib.SMTPResponseException as e:
        resp = f"SMTP Error {e.smtp_code}: {e.smtp_error.decode('utf-8') if isinstance(e.smtp_error, bytes) else e.smtp_error}"
        if not skip_log:
            log_email(recipient_email, subject_for_log, "Rejected", resp)
        return {"success": False, "smtp_response": resp}
    except smtplib.SMTPException as e:
        resp = f"SMTP Exception: {str(e)}"
        if not skip_log:
            log_email(recipient_email, subject_for_log, "Failed", resp)
        return {"success": False, "smtp_response": resp}
    except Exception as e:
        resp = f"Connection/System Error: {str(e)}"
        if not skip_log:
            log_email(recipient_email, subject_for_log, "Failed", resp)
        return {"success": False, "smtp_response": resp}


@app.after_request
def add_cors_and_cache_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Admin-Request, X-Email-Relay-Secret"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@app.route('/', methods=['GET'])
@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({
        "service": "JSM Chambers Email & OTP Backend (Vercel)",
        "status": "active",
        "smtp_configured": bool(SMTP_USER and SMTP_PASSWORD),
        "timestamp_ist": get_now_ist().strftime("%Y-%m-%d %H:%M:%S IST")
    }), 200


@app.route('/api/internal/send-email-raw', methods=['POST', 'OPTIONS'])
def internal_send_email_raw():
    """Primary relay endpoint called by Render app.py to dispatch any MIME email or OTP."""
    if request.method == 'OPTIONS':
        return ('', 204)

    data = request.get_json(force=True, silent=True) or {}
    secret = str(data.get("secret") or request.headers.get("X-Email-Relay-Secret") or "").strip()
    if secret != EMAIL_RELAY_SECRET:
        return jsonify({"success": False, "error": "Unauthorized email relay request."}), 403

    recipient = str(data.get("to") or "").strip()
    subject = str(data.get("subject") or "JSM Chambers Notification").strip()
    raw_mime_b64 = data.get("raw_mime_b64")
    skip_log = bool(data.get("skip_log", False))

    if not recipient or not raw_mime_b64:
        return jsonify({"success": False, "error": "Missing 'to' or 'raw_mime_b64'."}), 400

    try:
        raw_bytes = base64.b64decode(raw_mime_b64)
    except Exception as e:
        return jsonify({"success": False, "error": f"Invalid base64 payload: {e}"}), 400

    res = send_raw_mime(recipient, raw_bytes, subject_for_log=subject, skip_log=skip_log)
    status_code = 200 if res.get("success") else 500
    return jsonify(res), status_code


@app.route('/api/internal/send-email', methods=['POST', 'OPTIONS'])
def internal_send_email():
    """Structured JSON email relay endpoint."""
    if request.method == 'OPTIONS':
        return ('', 204)

    data = request.get_json(force=True, silent=True) or {}
    secret = str(data.get("secret") or request.headers.get("X-Email-Relay-Secret") or "").strip()
    if secret != EMAIL_RELAY_SECRET:
        return jsonify({"success": False, "error": "Unauthorized email relay request."}), 403

    recipient = str(data.get("to") or "").strip()
    subject = str(data.get("subject") or "JSM Chambers Notification").strip()
    text_body = data.get("text", "")
    html_body = data.get("html", "")
    from_name = str(data.get("from_name") or "JSM Chambers").strip()
    skip_log = bool(data.get("skip_log", False))

    if not recipient or "@" not in recipient:
        return jsonify({"success": False, "error": "Valid recipient email required."}), 400

    msg = MIMEMultipart('alternative')
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid()
    msg['From'] = f"{from_name} <{SMTP_USER or 'noreply@jsmchambers.local'}>"
    msg['To'] = recipient
    msg['Subject'] = subject
    if text_body:
        msg.attach(MIMEText(text_body, 'plain', 'utf-8'))
    if html_body:
        msg.attach(MIMEText(html_body, 'html', 'utf-8'))

    res = send_raw_mime(recipient, msg.as_bytes(), subject_for_log=subject, skip_log=skip_log)
    status_code = 200 if res.get("success") else 500
    return jsonify(res), status_code


@app.route('/api/internal/send-soc-otp', methods=['POST', 'OPTIONS'])
def internal_send_soc_otp():
    """Relay endpoint for Cyber Sentinel SOC 2FA OTP emails."""
    if request.method == 'OPTIONS':
        return ('', 204)

    data = request.get_json(force=True, silent=True) or {}
    secret = str(data.get("secret") or "").strip()
    if secret not in (SOC_RELAY_SECRET, EMAIL_RELAY_SECRET):
        return jsonify({"error": "Unauthorized internal request."}), 403

    target_email = str(data.get("target_email") or "").strip()
    otp = str(data.get("otp") or "").strip()
    expiry_str = str(data.get("expiry_str") or "5 minutes").strip()

    if not target_email or not otp:
        return jsonify({"error": "Missing target_email or otp."}), 400

    subject = f"🛡️ JSM Chambers - Security Officer 2FA Login OTP: {otp} (Valid 5 Mins)"
    text = (
        f"JSM CHAMBERS - SECURITY OFFICER 2FA VERIFICATION PORTAL\n"
        f"Login Verification Code: {otp}\n"
        f"Expires at {expiry_str} IST (valid for 5 minutes).\n"
    )
    html = f"""<!DOCTYPE html>
    <html><body style="font-family: Arial, sans-serif; background:#071522; padding:24px;">
      <div style="max-width:520px;margin:0 auto;background:#fff;border-radius:12px;border:2px solid #D4AF37;padding:28px;">
        <h2 style="color:#0A1628;margin-top:0;">🛡️ JSM CHAMBERS - Security Officer 2FA</h2>
        <p>Your 2FA Security OTP is:</p>
        <div style="background:#0A1628;color:#fff;font-size:34px;font-weight:800;letter-spacing:8px;text-align:center;padding:18px;border-radius:10px;font-family:monospace;">{otp}</div>
        <p style="color:#64748b;font-size:13px;">Valid for 5 minutes (expires at {expiry_str} IST).</p>
      </div>
    </body></html>"""

    msg = MIMEMultipart('alternative')
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid()
    msg['From'] = f"JSM Chambers Cyber Sentinel <{SMTP_USER or 'noreply@jsmchambers.local'}>"
    msg['To'] = target_email
    msg['Subject'] = subject
    msg.attach(MIMEText(text, 'plain', 'utf-8'))
    msg.attach(MIMEText(html, 'html', 'utf-8'))

    res = send_raw_mime(target_email, msg.as_bytes(), subject_for_log=subject)
    if res.get("success"):
        return jsonify({"success": True, "sent": True, "message": f"2FA OTP delivered to {target_email}."}), 200
    return jsonify({"success": False, "error": res.get("smtp_response", "Failed to send OTP")}), 500


@app.route('/api/internal/send-soc-alert', methods=['POST', 'OPTIONS'])
def internal_send_soc_alert():
    """Relay endpoint for SOC alert emails."""
    if request.method == 'OPTIONS':
        return ('', 204)

    data = request.get_json(force=True, silent=True) or {}
    secret = str(data.get("secret") or "").strip()
    if secret not in (SOC_RELAY_SECRET, EMAIL_RELAY_SECRET):
        return jsonify({"error": "Unauthorized internal request."}), 403

    target_email = str(data.get("target_email") or "").strip()
    subject = data.get("subject", "🛡️ Chamber Security Notification")
    plain_text = data.get("plain_text", "")
    html_body = data.get("html_body", "")

    msg = MIMEMultipart('alternative')
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid()
    msg['From'] = f"JSM Cyber Sentinel SOC <{SMTP_USER or 'noreply@jsmchambers.local'}>"
    msg['To'] = target_email
    msg['Subject'] = subject
    msg.attach(MIMEText(plain_text, 'plain', 'utf-8'))
    msg.attach(MIMEText(html_body, 'html', 'utf-8'))

    res = send_raw_mime(target_email, msg.as_bytes(), subject_for_log=subject)
    return jsonify({"success": res.get("success", False), "result": res}), (200 if res.get("success") else 500)


@app.route('/api/internal/admin-panel-lockdown', methods=['POST', 'OPTIONS'])
def internal_admin_panel_lockdown():
    """Compatibility ack endpoint for Court-SOC."""
    if request.method == 'OPTIONS':
        return ('', 204)
    data = request.get_json(force=True, silent=True) or {}
    secret = str(data.get("secret") or "").strip()
    if secret not in (SOC_RELAY_SECRET, EMAIL_RELAY_SECRET):
        return jsonify({"error": "Unauthorized internal request."}), 403
    status = str(data.get("admin_panel_status") or "on").strip().lower()
    return jsonify({"success": True, "admin_panel_status": status, "enabled": (status == "on")}), 200


if __name__ == '__main__':
    port = int(os.environ.get("PORT", 8082))
    app.run(debug=False, port=port, host='0.0.0.0', threaded=True)
