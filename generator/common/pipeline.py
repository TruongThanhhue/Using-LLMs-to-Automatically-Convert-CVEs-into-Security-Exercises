import importlib
import json
import os
import time

from common import logger
from common.llm_client import generate

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRACKS_DIR = os.path.join(HERE, "tracks")
OUT_DIR = os.path.join(HERE, "out")

MAX_ATTEMPTS = {
    "web": 3, "crypto": 3, "osint": 3,
    "pcap": 3, "audio": 3,
    "reverse": 4, "pwn": 5,
}


def _load_track(track):
    with open(os.path.join(TRACKS_DIR, track, "prompt.txt"), encoding="utf-8") as f:
        prompt = f.read()
    with open(os.path.join(TRACKS_DIR, track, "schema.json"), encoding="utf-8") as f:
        schema = json.load(f)
    verify_mod = importlib.import_module(f"tracks.{track}.verify")
    return prompt, schema, verify_mod


def run_pipeline(track, context_path):
    prompt, schema, verify_mod = _load_track(track)
    with open(context_path, encoding="utf-8") as f:
        context = json.load(f)
    name = os.path.splitext(os.path.basename(context_path))[0]
    max_attempts = MAX_ATTEMPTS.get(track, 3)

    feedback = ""
    for attempt in range(1, max_attempts + 1):
        t0 = time.time()
        entry = {"track": track, "name": name, "attempt": attempt}
        gen = None
        try:
            gen = generate(prompt, schema, context, feedback)
            entry["usage"] = gen["usage"]
            res = verify_mod.verify(gen["lab"])
        except Exception as e:
            res = {"pass": False, "reason": "generate_or_verify_error", "feedback": f"Lỗi: {e}"}

        entry["pass"] = res["pass"]
        entry["reason"] = res["reason"]
        entry["seconds"] = round(time.time() - t0, 1)
        logger.log(entry)
        print(f"[{track}/{name}] lần {attempt}: {res['reason']}")

        if res["pass"]:
            lab_out = gen["lab"]
            if "flag" in res:
                lab_out = {**lab_out, "flag": res["flag"]}
            out_dir = os.path.join(OUT_DIR, track)
            os.makedirs(out_dir, exist_ok=True)
            out_path = os.path.join(out_dir, f"{name}.verified.json")
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(lab_out, f, ensure_ascii=False, indent=2)
            print(f"  -> đã lưu {out_path}")
            return True
        feedback = res["feedback"]

    logger.log({"track": track, "name": name, "attempt": "manual_needed", "pass": False})
    print(f"[{track}/{name}] hết {max_attempts} lần: chuyển sang sửa tay (ghi thời gian vào log).")
    return False
