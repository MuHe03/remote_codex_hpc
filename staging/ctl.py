"""Campaign-local controls. No cloud, packet filter, IAM or production mutations."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import pwd
import shutil
import stat
import subprocess
import sys
import time

ROLES = ("relay", "portal", "gateway")
NAMES = ["lab-index-01", "lab-node-02", "lab-node-03"]
SRC = Path(__file__).resolve().parent.parent
REGISTRY = Path("/etc/relay-lab")
INSTALL = Path("/opt/relay-lab")
STATE = Path("/var/lib")
NODE = Path("/opt/node/bin/node")
FILES = """staging/network.cjs staging/start.cjs staging/policy.cjs staging/servers.cjs
staging/web/index.html staging/web/lab.css staging/web/lab.js
apps/mobile-web/public/library.js apps/mobile-web/public/library.css
apps/relay/portal-library.js apps/relay/metadata-http.js
apps/relay/metadata-store.js apps/relay/catalog-pages.js
cloud/metadata-transport.cjs cloud/metadata-v1.cjs""".split()
ACTIONS = ("deploy", "start", "stop", "revoke", "cleanup")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}


def require(ok):
    if not ok:
        raise ValueError("blocked")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bundle(root):
    result = {}
    for name in FILES:
        f = root / name
        require(f.is_file() and f.resolve() == root / name)
        result[name] = f.read_bytes()
    return result


def fingerprint(data):
    return sha(json.dumps({k: sha(v) for k, v in data.items()}, sort_keys=True).encode())


def private(path):
    st = path.lstat()
    require(path.resolve() == path and st.st_uid == 0 and not st.st_mode & 0o077)
    require(stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1))


def credentials(role, sources):
    common = ["approval.json", "campaign.json"]
    if role == "portal":
        return common + ["portal.crt", "portal.key", "ui-ca.crt", "web-secret", "login-secret"]
    common += ["link-ca.crt", "link-secret"] + [n + ".crt" for n in NAMES[:sources]]
    return common + (["gateway.crt", "gateway.key"] if role == "gateway" else ["web-secret"])


def units(cid):
    return [cid + "-" + role for role in ROLES]


def plan(cid, action):
    require(re.fullmatch(r"lab-[0-9a-f]{12}", cid))
    return dict(action=action, id=cid, units=units(cid), code=str(INSTALL/cid),
                registry=str(REGISTRY/cid), state=[str(STATE/u) for u in units(cid)],
                networkChanges=False, cloudChanges=False)


def run(*cmd):
    return subprocess.run(cmd, check=True, env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25,
                          text=True).stdout.strip()


def service(name):
    return run("systemctl", "show", name + ".service", "-p", "LoadState", "--value")


def stop_all(names):
    for name in reversed(names):
        if service(name) != "not-found":
            require(run("systemctl", "show", name+".service", "-p", "Description", "--value")
                    == "Synthetic " + name)
            run("systemctl", "stop", name+".service")


def command(c, role, root, code):
    # Recompute on every role start, including restarts. The application
    # enforces the signed end. A separate watchdog bounds a stalled event loop.
    left = c["end"] - time.time_ns() // 1_000_000
    require(0 < left <= 1_800_000)
    watchdog = min(1800, (left + 999) // 1000 + 3)
    unit = c["id"] + "-" + role
    cpu, memory, heap = {"gateway": (15, 72, 32), "relay": (30, 120, 56), "portal": (15, 72, 32)}[role]
    props = ["DynamicUser=yes", "StateDirectory="+unit, "StateDirectoryMode=0700",
             "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
             "NoNewPrivileges=yes", "RestrictSUIDSGID=yes", "ProtectKernelTunables=yes",
             "ProtectControlGroups=yes", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET",
             "UMask=0077", "Restart=no", "TimeoutStopSec=5", f"RuntimeMaxSec={watchdog}",
             "LimitCORE=0", "LimitNOFILE=128", "TasksMax=32", "Nice=10",
             f"CPUQuota={cpu}%", f"MemoryMax={memory}M", "MemorySwapMax=0",
             "StandardOutput=null", "StandardError=journal"]
    if role == "gateway":
        props.extend(["AmbientCapabilities=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE"])
    else:
        props.append("CapabilityBoundingSet=")
    props.extend("LoadCredential="+k+":"+str(root/k) for k in credentials(role, c["sources"]))
    return ["systemd-run", "--quiet", "--collect", "--unit="+unit, "--description=Synthetic "+unit,
            "--service-type=exec", *["--property="+p for p in props], str(NODE),
            "--disable-warning=ExperimentalWarning", "--max-old-space-size="+str(heap),
            str(code/"staging/start.cjs"), role]


def inventory(root, cid):
    private(REGISTRY)
    private(root)
    for name in ["approval.json", "campaign.json"]:
        private(root/name)
    raw = (root/"campaign.json").read_bytes()
    c = json.loads(raw)
    a = json.loads((root/"approval.json").read_bytes())
    require(c["id"] == cid == a["id"] and a["vip"] == c["vip"] and a["expires"] == c["end"])
    require(a["configSha256"] == sha(raw) and a["units"] == units(cid) and c["sources"] in (1, 3))
    return c, a


def filters_hash():
    reviewed = re.sub(r"packets \d+ bytes \d+", "counters", run("nft", "list", "ruleset"))
    return sha(reviewed.encode())


def prepare(c, a, root, code):
    require(a["authorized"] is True and a["firewallReviewed"] is True and a["siteApproved"] is True)
    require(not (root/"revoked").exists() and c["end"] > time.time()*1000)
    require(a["filtersSha256"] == filters_hash())
    require(NODE.is_file() and NODE.stat().st_uid == 0 and not NODE.stat().st_mode & 0o022)
    for role in ROLES:
        for name in credentials(role, c["sources"]):
            private(root/name)
    for name in units(c["id"]):
        require(service(name) == "not-found")
        try:
            pwd.getpwnam(name)
        except KeyError:
            continue
        raise ValueError("static account collision")
    if code.exists():
        require(code.resolve() == code and fingerprint(bundle(code)) == a["codeSha256"])
        for p in [INSTALL, code, *code.rglob("*")]:
            require(not p.is_symlink() and p.stat().st_uid == 0 and not p.stat().st_mode & 0o022)
    else:
        require(fingerprint(bundle(SRC)) == a["codeSha256"])
    scripts = (code if code.exists() else SRC)/"staging"
    run(str(NODE), scripts/"network.cjs", "after", root/"campaign.json")
    run(str(NODE), scripts/"start.cjs", "check", root)


def clean_state(base, name, campaign):
    # Only the systemd DynamicUser private target and its exact public symlink.
    link, target = base/name, base/"private"/name
    require(name in units(campaign) and target.resolve() == target)
    if link.is_symlink():
        require(link.resolve() == target)
    else:
        require(not link.exists())
    if target.exists():
        require(target.is_dir() and not target.is_mount())
        for item in target.iterdir():
            require(item.is_file() and not item.is_symlink() and item.stat().st_nlink == 1)
            require(re.fullmatch(r"(budget|portal-library)\.sqlite(-wal|-shm|-journal)?|policies\.json|service\.log|state\.seal", item.name))
        for item in target.iterdir():
            item.unlink()
        target.rmdir()
    if link.is_symlink():
        link.unlink()


def ready(log, pid):
    if not log.is_file() or not pid.isdigit() or int(pid) <= 1:
        return False
    with os.fdopen(os.open(log, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size < 65536)
        return f.read(65536).endswith((" "+pid+" ready\n").encode())


def control(root, cid, action):
    c, a = inventory(root, cid)
    names, code = units(cid), INSTALL/cid
    record = root/"installed.json"
    if action == "preflight":
        prepare(c, a, root, code)
        return
    if action == "deploy":
        require(not record.exists() and not code.exists())
        prepare(c, a, root, code)
        require(all(not os.path.lexists(p/n) for p in [STATE, STATE/"private"] for n in names))
        data = bundle(SRC)
        require(fingerprint(data) == a["codeSha256"])
        INSTALL.mkdir(mode=0o755, exist_ok=True)
        require(INSTALL.resolve() == INSTALL and INSTALL.stat().st_uid == 0 and not INSTALL.stat().st_mode & 0o022)
        code.mkdir(mode=0o755)
        for name, raw in data.items():
            dest = code/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        with record.open("x") as f:
            json.dump({"id": cid, "code": a["codeSha256"], "config": a["configSha256"]}, f)
        record.chmod(0o600)
        return
    private(record)
    require(json.loads(record.read_bytes()) == {"id": cid, "code": a["codeSha256"], "config": a["configSha256"]})
    if action == "start":
        if (root/"started").exists():
            for i, db in [(0, "portal-library.sqlite"), (2, "budget.sqlite")]:
                state = STATE/names[i]
                require(state.resolve() == STATE/"private"/names[i])
                require((state/db).is_file() and not (state/db).is_symlink() and (state/db).stat().st_size > 0)
        require(code.exists() and c["start"] <= time.time()*1000 < c["end"])
        prepare(c, a, root, code)
        try:
            (root/"started").touch(mode=0o600, exist_ok=True)
            for role, name in zip(ROLES, names):
                run(*command(c, role, root, code))
                for _ in range(40):
                    if run("systemctl", "is-active", name) == "active":
                        log = STATE/name/"service.log"
                        pid = run("systemctl", "show", name, "-p", "MainPID", "--value")
                        if ready(log, pid):
                            break
                    time.sleep(0.15)
                else:
                    raise RuntimeError("startup")
            run(str(NODE), code/"staging/network.cjs", "live", root/"campaign.json")
            require(a["filtersSha256"] == filters_hash())
        except Exception:
            stop_all(names)
            raise
        return
    if action == "stop":
        stop_all(names)
        return
    if action == "revoke":
        (root/"revoked").touch(mode=0o600, exist_ok=True)
        stop_all(names[-1:])
        return
    require(action == "cleanup" and (root/"revoked").is_file() and a.get("releaseLocalState") is True)
    require(all(service(n) == "not-found" for n in names))
    allowed = {"installed.json", "revoked", "started"}
    for role in ROLES:
        allowed.update(credentials(role, c["sources"]))
    require({p.name for p in root.iterdir()} <= allowed)
    for item in root.iterdir():
        private(item)
    if code.exists():
        require(code.resolve() == code and fingerprint(bundle(code)) == a["codeSha256"])
        require(all(not p.is_symlink() and not p.is_mount() and
                    (p.is_dir() or str(p.relative_to(code)) in FILES) for p in code.rglob("*")))
    for name in names:
        clean_state(STATE, name, cid)
    if code.exists():
        shutil.rmtree(code)
    for item in root.iterdir():
        item.unlink()
    root.rmdir()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=(*ACTIONS, "preflight", "manifest"), nargs="?", default="manifest")
    p.add_argument("--id")
    p.add_argument("--apply", action="store_true")
    args = p.parse_args()
    if args.action == "manifest":
        print(json.dumps({"files": FILES, "codeSha256": fingerprint(bundle(SRC))}))
        return
    spec = plan(args.id or "", args.action)
    if not args.apply and args.action != "preflight":
        print("DRY RUN", json.dumps(spec))
        return
    require(os.geteuid() == 0)
    os.umask(0o022)
    root = REGISTRY/args.id
    private(REGISTRY)
    private(root)
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    control(root, args.id, args.action)
    print("PASS", args.action)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("REFUSED check approval, inventory, service state and routing", file=sys.stderr)
        sys.exit(1)
