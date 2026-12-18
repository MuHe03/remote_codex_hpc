"""One bounded r1 upgrade. No provisioning, network edits, cloud calls or boot enable."""
import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from catalog import DB, digest, prepare, require

ROOT = Path(__file__).resolve().parents[1]
NODE = "/opt/node/bin/node"
RELAY, GATE = "codex-relay", "agent-gateway"
ROLES = (RELAY, GATE)
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
ID = re.compile(r"rc-[0-9a-f]{12}")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, timeout=100):
    return subprocess.check_output(args, timeout=timeout, env=ENV, text=True,
                                   stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL).strip()


def ensure(path, private=True):
    require(path.resolve() == path and path.stat().st_uid == 0)
    require(path.is_dir() or (path.is_file() and path.stat().st_nlink == 1))
    require(not path.stat().st_mode & (0o077 if private else 0o022))


def sync(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create(file, data=b'', mode=0o600):
    fd = os.open(file, os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_CREAT, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    sync(file.parent)


def verify(root):
    manifest = (root/"manifest.json").read_bytes()
    files = json.loads(manifest)["files"]
    actual = set()
    for p in root.rglob("*"):
        require(not p.is_symlink() and not p.is_mount())
        if p.is_dir():
            continue
        name = str(p.relative_to(root))
        if name != "manifest.json":
            require(p.is_file() and p.stat().st_nlink == 1 and sha(p.read_bytes()) == files[name])
            actual.add(name)
    require(actual == files.keys())
    return sha(manifest)


def directory(text):
    require(re.fullmatch(r"/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+", text))
    p = Path(text)
    require(p.is_dir() and p.resolve() == p)
    return p


class Release:
    def __init__(self, tag, root=ROOT):
        require(ID.fullmatch(tag))
        self.tag, self.root = tag, root
        self.conf = Path("/etc/relay-releases")/tag
        self.gates = Path("/etc/relay-activation")/tag
        self.vault = Path("/var/backups/relay-releases")/tag
        self.units = Path("/etc/systemd/system")
        self.stage = self.conf/"window.json"

    def drop(self, role):
        return self.units/(role+".service.d")/"zz-phase2e.conf"

    def configure(self):
        ensure(self.conf.parent)
        ensure(self.conf)
        for name in ["window.json", "metadata.json", "production.json"]:
            ensure(self.conf/name)
        self.window = w = json.loads(self.stage.read_bytes())
        require(w["id"] == self.tag and w["releaseSha256"] == verify(self.root))
        require(w["profileSha256"] == sha((self.conf/"production.json").read_bytes()))
        self.legacy = directory(w["credentials"])
        self.state = directory(w["state"])
        self.candidate = self.state/self.tag
        self.original = self.state/DB
        self.relay_user = run("systemctl", "show", RELAY, "-p", "User", "--value")
        user = pwd.getpwnam(self.relay_user)
        self.owner = user.pw_uid, user.pw_gid
        require(user.pw_uid and self.state.stat().st_uid == user.pw_uid and
                not self.state.stat().st_mode & 0o077)
        require(self.root == Path("/opt/relay-releases")/self.tag)
        for p in [self.root.parent, self.root, *self.root.rglob("*")]:
            ensure(p, False)
            # The two unprivileged roles must be able to traverse the release
            # and read its files even under a root-only install umask.
            require(p.stat().st_mode & (0o001 if p.is_dir() else 0o004))
        ensure(self.legacy)
        for name in ("hosts.json", "link-root.crt", "gateway.crt", "gateway.env"):
            ensure(self.legacy/name)

    def settings(self):
        # Never source a shell file. Verify the same pair as the original unit.
        pairs = {}
        for line in (self.legacy/"gateway.env").read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                require(k in ("GATEWAY_BIND", "PUBLIC_IPV4") and k not in pairs)
                pairs[k] = v
        self.bind = pairs["GATEWAY_BIND"]
        self.public = pairs["PUBLIC_IPV4"]
        report = json.loads(run(NODE, self.root/"production/check.cjs", "inspect",
                                self.conf, self.legacy, pairs["PUBLIC_IPV4"]))
        self.ip = report["portal"]
        require(not report["profiles"] or self.window["metadataApproved"] is True)
        require(self.window["metadataApproved"] is bool(report["profiles"]))

    def dropin(self, role):
        relay = role == RELAY
        role_name = "relay" if relay else "gateway"
        paths = {k: self.conf/k for k in ["production.json", "metadata.json", "metadata.key"]}
        if relay:
            paths.update({k: self.legacy/k for k in ["link-root.crt", "hosts.json"]})
        lines = ["[Service]", "WorkingDirectory="+str(self.root), "ExecStart=",
                 f"ExecStart={NODE} --disable-warning=ExperimentalWarning --max-old-space-size={384 if relay else 96} "
                 f"{self.root}/production/entry.cjs {role_name}",
                 "StandardOutput=null", "StandardError=journal", "Environment=RELAY_GATE_DIR="+str(self.gates)]
        if relay:
            lines += ["Environment=RELAY_CATALOG_ROOT="+str(self.candidate),
                      "Environment=RELAY_LOCAL_AGENT_START_ENABLED=false",
                      "Environment=RELAY_LOCAL_AGENT_WATCHDOG_ENABLED=false"]
        lines.extend(f"LoadCredential={name}:{src}" for name, src in paths.items())
        return ("\n".join(lines)+"\n").encode()

    def current(self, role):
        return run("systemctl", "show", role, "-p", "WorkingDirectory", "--value")

    def sockets(self):
        def check_port(port, expected):
            lines = run("ss", "-H", "-lntp", "sport = :"+str(port)).splitlines()
            require(len(lines) == len(expected))
            for role, addr in expected.items():
                pid = run("systemctl", "show", role, "-p", "MainPID", "--value")
                require(int(pid)>1 and any(line.split()[3]==f"{addr}:{port}" and
                                           "pid="+pid+"," in line for line in lines))
        check_port(443, {GATE:self.bind, "nginx":self.ip})
        check_port(8787, {RELAY:"127.0.0.1"})

    def preflight(self):
        self.settings()
        self.sockets()
        for role in ROLES:
            unit = run("systemctl", "cat", role)
            require(sha(unit.encode()) == self.window["units"][role])
            require(self.current(role) == self.window["previous"][role])
            require(not os.path.lexists(self.drop(role)))
            if role == GATE:
                for name in ("gateway.key", "gateway.crt", "hosts.json", "link-root.crt"):
                    require(f"LoadCredential={name}:{self.legacy}/{name}" in unit)
                require(f"EnvironmentFile={self.legacy}/gateway.env" in unit)
                require(f"LoadCredential=relay.token:{self.state}/relay-auth-token.txt" in unit)
            else:
                require(f"Environment=RELAY_STATE_ROOT={self.state}" in unit)
                require("Environment=PORT=8787" in unit and "Environment=RELAY_AUTH_COOKIE_SECURE=true" in unit)
        for path in (self.candidate, self.gates, self.vault, self.conf/"metadata.key"):
            require(not os.path.lexists(path))
        for parent in (self.vault.parent, self.gates.parent):
            ensure(parent, parent == self.vault.parent)
        require(self.gates.parent.stat().st_mode & 0o001)
        require(run("timedatectl","show","-p","NTPSynchronized","--value")=="yes")
        require(self.window["backupApproved"] is True and self.window["switchApproved"] is True)
        require(0 < self.window["expires"] - time.time() <= 1800)

    def call(self, verb, *roles):
        run("systemctl", verb, *roles)

    def health(self, candidate):
        for _ in range(60):
            try:
                request = http.client.HTTPConnection("127.0.0.1", 8787, timeout=2)
                request.request("GET", "/health")
                response = request.getresponse()
                body = json.loads(response.read(8192))
                request.close()
                require(response.status == 200 and body["ok"] and body["authRequired"] and body["ready"])
                if candidate:
                    require(body["catalogReady"] and body["open"] is False)
                else:
                    require("catalogReady" not in body)
                self.sockets()
                if candidate:
                    run(NODE, self.root/"production/check.cjs", "probe", self.legacy, self.bind, self.public, timeout=10)
                for role in ROLES:
                    require(self.current(role)==(str(self.root) if candidate else self.window["previous"][role]))
                return
            except (OSError, ValueError, KeyError, subprocess.SubprocessError, http.client.HTTPException):
                time.sleep(0.5)
        raise RuntimeError("health failure")

    def migrate(self, db):
        for p in (self.candidate, db):
            os.chown(p,*self.owner,follow_symlinks=False)
        run("runuser","-u",self.relay_user,"--",NODE,"--disable-warning=ExperimentalWarning",
            self.root/"production/check.cjs","migrate",self.candidate,timeout=180)

    def mark(self, name):
        create(self.vault/name)

    def switch(self):
        self.preflight()
        self.vault.mkdir(mode=0o700)
        self.gates.mkdir(mode=0o711)
        self.gates.chmod(0o711)
        create(self.conf/"metadata.key", secrets.token_bytes(32))
        create(self.vault/"plan", sha(self.stage.read_bytes()).encode())
        self.mark("started")
        try:
            self.call("stop", GATE, RELAY)
            self.candidate.mkdir(mode=0o700)
            fingerprint = prepare(self.original, self.vault/DB, self.candidate/DB, self.migrate)
            create(self.vault/"verified",fingerprint.encode())
            for role in ROLES:
                f = self.drop(role)
                f.parent.mkdir(exist_ok=True,mode=0o755)
                ensure(f.parent,False)
                create(f,self.dropin(role),0o644)
                f.chmod(0o644)
            self.call("daemon-reload")
            require(time.time()<self.window["expires"])
            self.call("start", RELAY, GATE)
            self.health(True)
            require(digest(self.candidate/DB,True)==fingerprint)
            require(time.time()<self.window["expires"])
            self.mark("checked")
            create(self.gates/"open")
        except BaseException:
            self.rollback()
            raise

    def rollback(self):
        ensure(self.vault)
        require((self.vault/"plan").read_text()==sha(self.stage.read_bytes()))
        require((self.vault/"started").is_file() and not (self.vault/"reverted").exists())
        (self.gates/"open").unlink(missing_ok=True)
        self.call("stop", GATE, RELAY)
        # The r1 Gateway predates the revocation directory. Never reopen a
        # legacy pin that is still present in the original binding file.
        if any(self.gates.glob("deny-*")):
            legacy = json.loads((self.legacy/"hosts.json").read_bytes())
            require(not any((self.gates/("deny-"+host)).exists() for host in legacy))
        for role in ROLES:
            f = self.drop(role)
            if os.path.lexists(f):
                ensure(f,False)
                require(f.read_bytes()==self.dropin(role))
                f.unlink()
                sync(f.parent)
        self.call("daemon-reload")
        if (self.vault/"verified").exists():
            require(digest(self.original)==digest(self.vault/DB)==(self.vault/"verified").read_text())
        for role in ROLES:
            require(self.current(role)==self.window["previous"][role])
        for role in ROLES:
            require(sha(run("systemctl","cat",role).encode())==self.window["units"][role])
        self.call("reset-failed", RELAY, GATE)
        self.call("start", RELAY, GATE)
        self.health(False)
        self.mark("reverted")

    def revoke(self, host):
        require(re.fullmatch("[a-z][a-z0-9-]{0,61}",host))
        require(host in json.loads((self.conf/"metadata.json").read_bytes()) or
                host in json.loads((self.legacy/"hosts.json").read_bytes()))
        ensure(self.gates,False)
        marker = self.gates/("deny-"+host)
        if not marker.exists():
            create(marker)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("plan","inspect","preflight","switch","rollback","revoke"), default="plan", nargs="?")
    p.add_argument("--id", required=True)
    p.add_argument("--host")
    p.add_argument("--apply", action="store_true")
    args = p.parse_args()
    release = Release(args.id)
    if args.action == "plan" or (not args.apply and args.action not in ("preflight","inspect")):
        print("DRY RUN", args.action, args.id, "no database or service access")
        return
    require(os.geteuid()==0)
    os.umask(0o077)
    if args.action == "inspect":
        print(json.dumps(dict(releaseSha256=verify(ROOT),
                              units={r:sha(run("systemctl","cat",r).encode()) for r in ROLES})))
        return
    ensure(release.conf.parent)
    fd = os.open(release.conf.parent,os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
    release.configure()
    if args.action == "preflight":
        release.preflight()
    elif args.action == "revoke":
        release.revoke(args.host)
    elif args.action == "rollback":
        # A failed certificate or an expired window must not prevent local rollback.
        release.bind = dict(line.split("=",1) for line in
                            (release.legacy/"gateway.env").read_text().splitlines() if "=" in line)["GATEWAY_BIND"]
        release.ip = json.loads((release.conf/"production.json").read_bytes())["portalOrigin"][8:]
        release.rollback()
    else:
        def interrupted(*_):
            raise InterruptedError()
        signal.signal(signal.SIGTERM, interrupted)
        release.switch()
    print("PASS",args.action)


if __name__=="__main__":
    try:
        main()
    except Exception:
        sys.exit("REFUSED or interrupted. Check the private release record and actual service state.")
