import json
import os
import sys

os.environ["DEV_MODE"] = "1"
os.environ["SESSION_TOKEN"] = ""
os.environ["LAB_ID"] = "lab_01"

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import app  # noqa: E402
import app as app_module

DATA = os.path.join(os.path.dirname(__file__), "..", "data", "lab_01.json")
with open(DATA, encoding="utf-8") as f:
    LAB = json.load(f)

ANS = LAB["answer"]
SERVICES = LAB["public"]["services"]
WRONG_SERVICE = next(s["id"] for s in SERVICES if s["id"] != ANS["correct_service_id"])

client = app.test_client()


def post(service_id, reason_id):
    return client.post("/submit", data={"service_id": service_id, "reason_id": reason_id})


def test_correct_returns_flag():
    r = post(ANS["correct_service_id"], ANS["correct_reason_id"])
    assert r.status_code == 200
    assert ANS["flag"] in r.get_data(as_text=True)


def test_wrong_no_flag():
    r = post(WRONG_SERVICE, ANS["correct_reason_id"])
    assert r.status_code == 200
    assert ANS["flag"] not in r.get_data(as_text=True)


def test_empty_rejected():
    r = post("", "")
    assert r.status_code == 400
    assert ANS["flag"] not in r.get_data(as_text=True)


def _lab_with_service(version):
    fake = json.loads(json.dumps(LAB))  # bản sao sâu
    fake["public"]["services"].append(
        {"id": "svc_no_version", "name": "Dịch vụ thử nghiệm", "version": version}
    )
    return fake


def test_missing_version_rejected(monkeypatch):
    for bad in ["", "unknown", "N/A", "none"]:
        fake = _lab_with_service(bad)
        monkeypatch.setattr(app_module, "load_lab_data", lambda fake=fake: fake)
        r = post("svc_no_version", ANS["correct_reason_id"])
        assert r.status_code == 400, f"version={bad!r}"
        assert ANS["flag"] not in r.get_data(as_text=True)


def test_unknown_service_id_rejected():
    r = post("svc_khong_ton_tai", ANS["correct_reason_id"])
    assert r.status_code == 400
    assert ANS["flag"] not in r.get_data(as_text=True)
