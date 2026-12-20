import subprocess

LIMITS = ["--memory", "256m", "--cpus", "0.5", "--pids-limit", "128",
          "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]


def sh(cmd, timeout=180, stdin=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout sau {timeout}s: {' '.join(cmd[:4])}..."


def run_script_in_container(workdir, script_name, env=None, image="python:3.12-slim",
                             network="none", timeout=60):
    """Chạy một script Python nằm trong workdir, mount vào /work, cô lập mạng."""
    env = env or {}
    cmd = ["docker", "run", "--rm", "--network", network, *LIMITS,
           "-v", f"{workdir}:/work", "-w", "/work"]
    for k, v in env.items():
        cmd += ["-e", f"{k}={v}"]
    cmd += [image, "python", script_name]
    return sh(cmd, timeout=timeout)
