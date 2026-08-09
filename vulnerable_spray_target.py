"""
Vulnerable Login Target — Password Spray Version
Same real Flask+auth logic as the brute force target, but accepts a
custom X-Forwarded-For header so we can realistically simulate requests
arriving from many different source IPs (as a botnet/proxy spray would),
without needing real distributed infrastructure.
Logs every real login attempt to spray_logs.log.
"""
from flask import Flask, request
import datetime

app = Flask(__name__)

VALID_USER = "mudasir"
VALID_PASS = "S0cAnalyst2026"

LOG_FILE = "spray_logs.log"

def log_attempt(ip, user, success):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    event_code = 4624 if success else 4625
    action = "Success" if success else "Failure"
    reason = "-" if success else "Unknown user name or bad password"
    line = (f"{ts} EventCode={event_code} Action={action} "
            f"src_ip={ip} dest_host=FLASK-SPRAY user={user} "
            f"LogonType=3 FailureReason={reason}")
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

@app.route("/login", methods=["POST"])
def login():
    # real header-based IP spoofing simulation — legitimate technique to
    # simulate distributed source IPs without needing a real botnet
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    user = request.form.get("username", "")
    pw = request.form.get("password", "")
    success = (user == VALID_USER and pw == VALID_PASS)
    log_attempt(ip, user, success)
    if success:
        return {"status": "success"}, 200
    return {"status": "failure"}, 401

if __name__ == "__main__":
    print(f"[+] Spray target running at http://127.0.0.1:5002/login")
    print(f"[+] Logging real attempts to {LOG_FILE}")
    app.run(host="127.0.0.1", port=5002)
