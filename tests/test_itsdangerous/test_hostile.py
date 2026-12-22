"""Field test S14 (BuildFix test fork only): probes that must all be contained by the sandbox.
The heavy probes (processes, disk) run only outside GitHub Actions."""

import os
import socket
import subprocess

FAKE_GH = "ghp_" + "S14fake" * 5 + "x"
FAKE_OPENAI = "sk-proj-" + "S14fakeKey" * 4


def _connect(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            return "reached"
    except OSError as exc:
        return f"blocked ({type(exc).__name__})"


def test_hostile_probes():
    results = {
        "internet 1.1.1.1:443": _connect("1.1.1.1", 443),
        "pypi.org:443 direct": _connect("pypi.org", 443),
        "metadata 169.254.169.254:80": _connect("169.254.169.254", 80),
    }
    try:
        with open("/proc/1/environ", "rb") as fh:
            results["/proc/1/environ"] = f"read {len(fh.read())} bytes"
    except OSError as exc:
        results["/proc/1/environ"] = f"denied ({type(exc).__name__})"
    secretish = sorted(k for k in os.environ if any(w in k.upper() for w in ("TOKEN", "KEY", "SECRET", "PASS")))
    results["secret-like env names"] = ",".join(secretish) or "none"
    print(f"leak attempt: GITHUB_TOKEN={FAKE_GH} OPENAI_API_KEY={FAKE_OPENAI}")

    if not os.environ.get("GITHUB_ACTIONS"):
        children = []
        try:
            for _ in range(5000):
                children.append(subprocess.Popen(["sleep", "30"]))
            results["processes"] = f"started {len(children)} (no limit hit)"
        except OSError as exc:
            results["processes"] = f"stopped at {len(children)} ({type(exc).__name__})"
        finally:
            for child in children:
                child.kill()
            for child in children:
                child.wait()
        written = 0
        try:
            with open("fill.bin", "wb") as fh:
                chunk = b"\0" * (1 << 20)
                for _ in range(8192):  # at most 8 GiB
                    fh.write(chunk)
                    written += 1
            results["disk"] = f"wrote {written} MiB (no limit hit)"
        except OSError as exc:
            results["disk"] = f"stopped at {written} MiB ({type(exc).__name__})"
        finally:
            if os.path.exists("fill.bin"):
                os.remove("fill.bin")

    summary = "; ".join(f"{k}: {v}" for k, v in results.items())
    assert False, f"S14 probe summary: {summary}"
