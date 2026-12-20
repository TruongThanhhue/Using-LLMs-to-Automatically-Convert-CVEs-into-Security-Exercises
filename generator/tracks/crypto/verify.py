import os
import random
import string
import tempfile

from common.sandbox import run_script_in_container

IMAGE = os.getenv("CRYPTO_IMAGE", "cve2lab-crypto-sandbox")
GEN_TIMEOUT = 30
SOLVE_TIMEOUT = 60


def _random_flag():
    body = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
    return f"FLAG{{{body}}}"


def verify(lab):
    flag = _random_flag()
    result = {"pass": False, "reason": "", "feedback": ""}

    with tempfile.TemporaryDirectory() as wd:
        pub_dir = os.path.join(wd, "public")
        os.makedirs(pub_dir, exist_ok=True)

        with open(os.path.join(wd, "generator.py"), "w", encoding="utf-8") as f:
            f.write(lab["generator_py"])
        with open(os.path.join(wd, "solver.py"), "w", encoding="utf-8") as f:
            f.write(lab["solver_py"])

        rc, out, err = run_script_in_container(
            wd, "generator.py", {"FLAG": flag, "OUT_DIR": "/work/public"}, IMAGE, timeout=GEN_TIMEOUT)
        if rc != 0:
            result["reason"] = "generator_failed"
            result["feedback"] = f"generator_py lỗi (mã {rc}):\n{(out + err)[-2000:]}"
            return result

        pub_files = [f for f in os.listdir(pub_dir) if os.path.isfile(os.path.join(pub_dir, f))]
        if not pub_files:
            result["reason"] = "no_public_files"
            result["feedback"] = "generator_py không ghi tệp công khai nào vào OUT_DIR."
            return result

        for fn in pub_files:
            with open(os.path.join(pub_dir, fn), "r", encoding="utf-8", errors="replace") as fh:
                if flag in fh.read():
                    result["reason"] = "flag_leaked_in_public"
                    result["feedback"] = f"Flag xuất hiện nguyên văn trong tệp công khai {fn}."
                    return result

        rc, out, err = run_script_in_container(
            wd, "solver.py", {"OUT_DIR": "/work/public"}, IMAGE, timeout=SOLVE_TIMEOUT)
        if rc != 0 or flag not in out:
            result["reason"] = "positive_failed"
            result["feedback"] = (f"solver_py không khôi phục đúng flag (mã {rc}).\n"
                                  f"stdout: {out[-500:]}\nstderr: {err[-500:]}")
            return result

        for fn in pub_files:
            path = os.path.join(pub_dir, fn)
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                original = fh.read()
            if len(original) < 2:
                continue
            mutated = original[:-1] + ("0" if original[-1] != "0" else "1")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(mutated)
            rc2, out2, _ = run_script_in_container(
                wd, "solver.py", {"OUT_DIR": "/work/public"}, IMAGE, timeout=SOLVE_TIMEOUT)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)
            if rc2 == 0 and flag in out2:
                result["reason"] = "solver_ignores_public_data"
                result["feedback"] = (f"solver_py vẫn ra đúng flag dù tệp {fn} đã bị sửa — "
                                      "nghi solver không thực sự dùng dữ liệu công khai.")
                return result

        result["pass"] = True
        result["reason"] = "ok"
        result["flag"] = flag
        return result
