"""Disposable unit probe. No deployment action, routing change or live interface."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import ctl  # noqa: E402


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def material(reg, cid):
    def ssl(*args):
        return subprocess.run(["openssl", *args], check=True, env=ctl.ENV, cwd=reg,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL).stdout

    def fingerprint(name):
        return hashlib.sha256(ssl("x509", "-in", name+".crt", "-outform", "DER")).hexdigest()

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    for name, cn in [("link-ca", "Synthetic Test Root"), ("ui-ca", "Synthetic UI Root")]:
        ssl("req", "-x509", *key, "-days", "1", "-subj", "/CN="+cn,
            "-keyout", name+".key", "-out", name+".crt")
    for serial, (name, ca, usage) in enumerate([
        ("gateway", "link-ca", "serverAuth\nsubjectAltName=IP:127.0.0.1"),
        ("portal", "ui-ca", "serverAuth\nsubjectAltName=DNS:catalog.test"),
        ("lab-index-01", "link-ca", "clientAuth")
    ], 10):
        (reg/"ext").write_text("basicConstraints=CA:FALSE\nextendedKeyUsage="+usage+"\n")
        ssl("req", "-new", *key, "-subj", "/CN="+name, "-keyout", name+".key", "-out", "leaf.csr")
        ssl("x509", "-req", "-in", "leaf.csr", "-CA", ca+".crt", "-CAkey", ca+".key",
            "-set_serial", str(serial), "-days", "1", "-extfile", "ext", "-out", name+".crt")
    for name in ["link", "web", "login"]:
        (reg/(name+"-secret")).write_text(secrets.token_hex(32))
    now = int(time.time()*1000)
    c = dict(id=cid, vip="127.0.0.1", portalIP="127.0.0.3", portalName="catalog.test",
             sources=1, start=now, end=now+18000, requests=120, sessions=101,
             heartbeatSeconds=30, peers=["127.0.0.1", "127.0.0.4"], egress=["127.0.0.1"],
             linkCA=fingerprint("link-ca"), uiCA=fingerprint("ui-ca"),
             linkLeaf=fingerprint("gateway"), uiLeaf=fingerprint("portal"),
             clients={"lab-index-01": fingerprint("lab-index-01")})
    (reg/"campaign.json").write_text(json.dumps(c))
    (reg/"approval.json").write_text(json.dumps(dict(authorized=False)))
    return c


def show(unit):
    keys = "MainPID,PrivateNetwork,DynamicUser,MemoryMax,CPUQuotaPerSecUSec,ControlGroup"
    data = ctl.run("systemctl", "show", unit+".service", "-p", keys)
    return dict(line.split("=", 1) for line in data.splitlines())


def exercise(code, reg, cid):
    c = material(reg, cid)
    denied = subprocess.run([ctl.NODE, code/"staging/start.cjs", "check", reg],
                            capture_output=True, env=ctl.ENV)
    require(denied.returncode != 0 and b"Staging refused" in denied.stderr, "real preflight")
    print("PASS production preflight rejected loopback and absent approval", flush=True)
    started = []
    try:
        for role in ctl.ROLES:
            unit = cid+"-"+role
            cmd = ctl.command(c, role, reg, code)
            require(cmd[-2] == str(code/"staging/start.cjs"), "unexpected entry")
            cmd[-2] = str(code/"staging/tests/joint/probe.cjs")
            cmd.insert(1, "--property=PrivateNetwork=yes")
            cmd.insert(1, "--property=ReadOnlyPaths="+str(code))
            timeout = next(x for x in cmd if x.startswith("--property=RuntimeMaxSec="))
            require(3 < int(timeout.split("=")[-1]) <= 21, "deadline watchdog")
            ctl.run(*cmd)
            started.append(unit)
        uids = set()
        for role, name in zip(ctl.ROLES, started):
            props = show(name)
            require(props["PrivateNetwork"] == props["DynamicUser"] == "yes", "unit isolation")
            pid = props["MainPID"]
            log = ctl.STATE/name/"service.log"
            for _ in range(90):
                if ctl.ready(log, pid):
                    break
                time.sleep(0.12)
            require(ctl.ready(log, pid), role+" readiness")
            uid = Path("/proc", pid).stat().st_uid
            require(uid > 0 and uid not in uids, "uid isolation")
            uids.add(uid)
            group = Path("/sys/fs/cgroup")/props["ControlGroup"].lstrip("/")
            mem = int((group/"memory.max").read_text())
            quota, period = map(int, (group/"cpu.max").read_text().split())
            require(mem == (120 if role == "relay" else 72)*1024**2, "memory limit")
            require(quota*100 == period*(30 if role == "relay" else 15), "cpu limit")
            print("PASS", role, "private loopback, DynamicUser, credential scope, state, read-only code, MiB",
                  mem//1024**2, "CPU%", quota*100//period, flush=True)
        deadline = c["end"]/1000
        for name in started:
            while time.time() < deadline+6 and ctl.service(name) != "not-found":
                time.sleep(0.2)
            require(ctl.service(name) == "not-found", "unit did not exit")
            log = (ctl.STATE/name/"service.log").read_text().splitlines()
            require(log[-1].endswith(" stopping") and abs(int(log[-1].split()[0])-c["end"])<3500,
                    "deadline stop")
            require(not any("SYNTH_PRIVATE" in line for line in log), "service log")
        print("PASS three independent expiry timers terminated before supervisor timeout")
    finally:
        ctl.stop_all(started)
        for name in started:
            require(ctl.service(name) == "not-found", "still active")
            ctl.clean_state(ctl.STATE, name, cid)
            require(not os.path.lexists(ctl.STATE/name) and not (ctl.STATE/"private"/name).exists(),
                    "leftover state")
        print("PASS disposable unit states removed", flush=True)


def main():
    require(sys.argv[1:] == ["--private-units"] and os.getuid() == 0, "explicit private test required")
    os.umask(0o077)
    cid = "lab-"+secrets.token_hex(6)
    for name in ctl.units(cid):
        require(ctl.service(name) == "not-found", "unit collision")
        require(all(not os.path.lexists(p/name) for p in [ctl.STATE, ctl.STATE/"private"]), "state collision")
    with tempfile.TemporaryDirectory(prefix="joint-probe-", dir="/run") as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        reg, code = base/"private", base/"runtime"
        reg.mkdir(mode=0o700)
        data = ctl.bundle(ctl.SRC)
        probe = "staging/tests/joint/probe.cjs"
        data[probe] = (ctl.SRC/probe).read_bytes()
        for name, raw in data.items():
            dest = code/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            dest.chmod(0o444)
        for folder in [code, *code.rglob("*")]:
            if folder.is_dir():
                folder.chmod(0o555)
        exercise(code, reg, cid)
    require(not base.exists(), "temporary root")
    print("PASS runtime manifest and temporary credential root cleanup")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit("REFUSED "+str(exc))
    except Exception as exc:
        sys.exit("FAILED "+type(exc).__name__)
