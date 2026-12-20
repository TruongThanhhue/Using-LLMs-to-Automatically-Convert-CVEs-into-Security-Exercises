import hashlib
import hmac
import json
import os

from flask import Flask, abort, redirect, render_template, request, session

app = Flask(__name__)

SESSION_TOKEN = os.getenv("SESSION_TOKEN", "")
LAB_ID = os.getenv("LAB_ID", "lab_01")
DEV_MODE = os.getenv("DEV_MODE") == "1"

# Chặn mặc định: thiếu token thì không cho chạy, trừ khi chủ động bật DEV_MODE
if not SESSION_TOKEN and not DEV_MODE:
    raise RuntimeError("SESSION_TOKEN is required (set DEV_MODE=1 for local testing)")

# Khóa ký cookie ngẫu nhiên cho mỗi container; tên cookie riêng theo từng instance
app.secret_key = os.urandom(32)
app.config["SESSION_COOKIE_NAME"] = "s_" + hashlib.sha256(SESSION_TOKEN.encode()).hexdigest()[:8]
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def load_lab_data():
    path = os.path.join(os.path.dirname(__file__), "data", f"{LAB_ID}.json")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def token_ok(candidate: str) -> bool:
    return bool(SESSION_TOKEN) and hmac.compare_digest(
        candidate.encode("utf-8"), SESSION_TOKEN.encode("utf-8")
    )


@app.before_request
def enforce_session_owner():
    # Chỉ bỏ qua kiểm tra khi chạy test cục bộ có DEV_MODE=1 và không có token
    if DEV_MODE and not SESSION_TOKEN:
        return

    if session.get("verified"):
        return

    if token_ok(request.args.get("token", "")):
        session["verified"] = True
        if request.method == "GET":
            return redirect(request.path)  # bỏ token khỏi URL
        return

    abort(403, description="Truy cập bị từ chối: Phiên làm việc này thuộc tài khoản khác.")


@app.route("/", methods=["GET"])
def index():
    lab = load_lab_data()
    # Chỉ truyền khối public sang giao diện, tuyệt đối không truyền khối answer
    return render_template("index.html", lab_id=lab["lab_id"], data=lab["public"], result=None)


@app.route("/submit", methods=["POST"])
def submit():
    lab = load_lab_data()
    public_data = lab["public"]
    answer_data = lab["answer"]

    selected_service_id = request.form.get("service_id", "").strip()
    selected_reason_id = request.form.get("reason_id", "").strip()

    # Trường hợp 1: Bỏ trống một hoặc cả hai lựa chọn
    if not selected_service_id or not selected_reason_id:
        result = {
            "ok": False,
            "message": "Chưa đạt: Vui lòng chọn đầy đủ cả Dịch vụ cần rà soát và Căn cứ kỹ thuật.",
            "flag": None,
        }
        return render_template("index.html", lab_id=lab["lab_id"], data=public_data, result=result), 400

    chosen_service = next(
        (svc for svc in public_data["services"] if svc["id"] == selected_service_id),
        None,
    )

    # Trường hợp 2: Dịch vụ thiếu thông tin phiên bản
    version_str = (chosen_service or {}).get("version", "")
    if not chosen_service or not version_str or version_str.lower() in {"unknown", "n/a", "none"}:
        result = {
            "ok": False,
            "message": "Chưa đạt: Dịch vụ được chọn thiếu thông tin phiên bản cụ thể nên không đủ căn cứ đối chiếu CVE.",
            "flag": None,
        }
        return render_template("index.html", lab_id=lab["lab_id"], data=public_data, result=result), 400

    # Trường hợp 3 & 4: Đối chiếu cả 2 câu ở backend
    is_service_correct = selected_service_id == answer_data["correct_service_id"]
    is_reason_correct = selected_reason_id == answer_data["correct_reason_id"]

    if is_service_correct and is_reason_correct:
        result = {
            "ok": True,
            "message": "Chính xác cả hai nhiệm vụ! Đây là mã xác nhận (Flag) của bạn:",
            "flag": answer_data["flag"],
        }
    else:
        result = {
            "ok": False,
            "message": "Chưa đạt: Ít nhất một lựa chọn (Dịch vụ hoặc Căn cứ kỹ thuật) chưa chính xác.",
            "flag": None,
        }

    return render_template("index.html", lab_id=lab["lab_id"], data=public_data, result=result)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
