import os
import tempfile
import uuid

from common.sandbox import sh, LIMITS

PORT = 8080
EXPLOIT_IMAGE = os.getenv("EXPLOIT_IMAGE", "python:3.12-slim")

PROBE = (
    "import sys,time,urllib.request,urllib.error\n"
    f"u='http://target:{PORT}/'\n"
    "for _ in range(20):\n"
    "    try:\n"
    "        urllib.request.urlopen(u,timeout=2); sys.exit(0)\n"
    "    except urllib.error.HTTPError:\n"
    "        sys.exit(0)\n"
    "    except Exception:\n"
    "        time.sleep(1)\n"
    "sys.exit(1)\n"
)


def write_files(root, files):
    for rel, content in files.items():
        dest = os.path.normpath(os.path.join(root, rel))
        if not dest.startswith(os.path.abspath(root) + os.sep):
            raise ValueError(f"đường dẫn không hợp lệ: {rel}")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(content)


def build(lab, kind, workdir, tag):
    ctx = os.path.join(workdir, kind)
    os.makedirs(ctx, exist_ok=True)
    write_files(ctx, lab["vuln_files"] if kind == "vuln" else lab["patched_files"])
    write_files(ctx, {"Dockerfile": lab["dockerfile"]})
    return sh(["docker", "build", "--network", "none", "-t", tag, ctx], timeout=300)


def run_exploit(tag, exploit_py, net):
    name = f"lab-{uuid.uuid4().hex[:8]}"
    rc, _, err = sh(["docker", "run", "-d", "--name", name, "--network", net,
                     "--network-alias", "target", *LIMITS, tag])
    if rc != 0:
        return {"stage": "run", "rc": rc, "out": "", "err": err}
    try:
        rc, _, err = sh(["docker", "run", "--rm", "-i", "--network", net, *LIMITS,
                         EXPLOIT_IMAGE, "python", "-c", PROBE], timeout=60)
        if rc != 0:
            logs = sh(["docker", "logs", name])[1:]
            return {"stage": "not_ready", "rc": rc, "out": "", "err": "".join(logs)[-1500:]}
        rc, out, err = sh(["docker", "run", "--rm", "-i", "--network", net, *LIMITS,
                           EXPLOIT_IMAGE, "python", "-", f"http://target:{PORT}"],
                          timeout=90, stdin=exploit_py)
        return {"stage": "exploit", "rc": rc, "out": out, "err": err}
    finally:
        sh(["docker", "rm", "-f", name])


def verify(lab):
    uid = uuid.uuid4().hex[:8]
    net = f"labnet-{uid}"
    tags = {"vuln": f"lab-vuln:{uid}", "patched": f"lab-patched:{uid}"}
    result = {"pass": False, "reason": "", "feedback": ""}
    with tempfile.TemporaryDirectory() as wd:
        try:
            for kind in ("vuln", "patched"):
                rc, out, err = build(lab, kind, wd, tags[kind])
                if rc != 0:
                    result["reason"] = f"build_{kind}_failed"
                    result["feedback"] = f"Build {kind} lỗi (offline):\n{(out + err)[-2000:]}"
                    return result

            sh(["docker", "network", "create", "--internal", net])
            flag = lab["flag"]

            v = run_exploit(tags["vuln"], lab["exploit_py"], net)
            if v["stage"] != "exploit" or v["rc"] != 0 or flag not in v["out"]:
                result["reason"] = "positive_failed"
                result["feedback"] = (f"Bản lỗi không bị khai thác thành công (giai đoạn {v['stage']}, "
                                      f"mã {v['rc']}).\nstdout: {v['out'][-800:]}\nstderr: {v['err'][-800:]}")
                return result

            p = run_exploit(tags["patched"], lab["exploit_py"], net)
            if flag in p["out"] or flag in p["err"]:
                result["reason"] = "negative_failed"
                result["feedback"] = "Bản vá vẫn lộ flag; cần vá triệt để đúng chỗ bị lỗi."
                return result
            if p["stage"] != "exploit":
                result["reason"] = "patched_not_running"
                result["feedback"] = f"Bản vá không khởi động được: {p['err'][-800:]}"
                return result

            result["pass"] = True
            result["reason"] = "ok"
            return result
        finally:
            for t in tags.values():
                sh(["docker", "rmi", "-f", t])
            sh(["docker", "network", "rm", net])
