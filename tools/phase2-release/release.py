"""Local source inventory and offline RC checks. Never deploy, fetch or publish."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LOCK = json.loads((HERE / "sources.lock.json").read_bytes())
AGENT = "apps/host-agent/metadata-only/v1"
COMPONENTS = {
    "production": ("production/",),
    "agent": ("apps/host-agent/", "hpc/"),
    "gateway": ("cloud/",),
    "relay": ("apps/relay/",),
    "portal": ("apps/mobile-web/",),
    "common": ("shared/", "package-lock.json", "package.json", "LICENSE", "config/"),
    "test-only": ("staging/", "tests/", "tools/staging-"),
    "management": ("tools/phase2-release/",),
}
PRIVATE = re.compile(r"(?i)(?:^|/)(?:node_modules|\.ssh|\.env|\.cache|__pycache__|sessions|logs|\.codex)(?:/|$)"
                     r"|\.(?:zip|bundle|sqlite\w*|db|log|key|pfx|pem|csr|cer|crt|der|env|jsonl|pyc|png|jpe?g|webp|tar|gz)$")
FORBIDDEN = re.compile(rb"(?i)-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----|-----BEGIN CERTIFICATE(?: REQUEST)?-----\r?\n"
                       rb"|(?:github_pat_|gh[pousr]_|ya29\.|AIza|sk-proj-)[A-Za-z0-9_-]{18,}"
                       rb"|(?i:[a-z]:\\Users\\[^\\\s]+\\|/work/[a-z]+\d+/[a-z]+\d+/)")
def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def git(*args):
    return subprocess.check_output(["git", *args], cwd=REPO, stderr=subprocess.DEVNULL)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()

def check_lock():
    require(not git("status", "--porcelain", "--untracked-files=all"), "working tree not clean")
    require(set(LOCK["sources"]) == {"miyabi/phase2d-production-agent", "vm/phase2e-production-server"},
            "missing source role")
    require(LOCK["installationApproved"] is False and LOCK["nodeMajor"] == 24 and
            LOCK["wireVersion"] == "metadata-v1", "release policy")
    for commit in (LOCK["baseline"], LOCK["previousCatalog"], LOCK["h3"], *LOCK["sources"].values()):
        if commit is not None:
            require(re.fullmatch("[0-9a-f]{40}", commit), "unpinned commit")
            git("merge-base", "--is-ancestor", commit, "HEAD")
    for branch, commit in LOCK["sources"].items():
        if commit:
            require(git("rev-parse", "refs/remotes/origin/"+branch).decode().strip() == commit,
                    "fetch and review branch drift")
            require(git("rev-list", commit, "^"+LOCK["baseline"]), "empty production source")
    staged = LOCK["b1"]
    require(set(staged) == {"revision", "codeSha256"} and re.fullmatch("[a-f0-9]{40}", staged["revision"]),
            "missing B1 revision")
    git("merge-base", "--is-ancestor", staged["revision"], "HEAD")
    reference = json.loads(git("show", staged["revision"]+":tools/phase2-release/sources.lock.json"))
    require(staged["codeSha256"] == reference["stagingManifest"], "separate staging reference")
    git("diff", "--check", LOCK["baseline"], "HEAD")
    template = json.loads((HERE / "production.example.json").read_bytes())
    require(template["templateOnly"] and template["startEnabled"] is False and
            template["gateway"]["port"] == 443 and template["gateway"]["clientAuth"] == "required" and
            template["gateway"]["fallbackToPortal"] is False and template["portal"]["public"] is False and
            template["portal"]["network"] == "wireguard-only" and not any(template["capabilities"].values()) and
            not any(template["staging"].values()) and not any(template["tls"].values()) and
            not any(template["storage"].values()), "unsafe production template")


def history_check():
    # Review first-parent file changes for every reachable commit, including branches and removed files.
    ids = git("rev-list", LOCK["baseline"]+"..HEAD").decode().splitlines()
    seen = set()
    for commit in ids:
        message = git("show", "-s", "--format=%an%n%ae%n%cn%n%ce%n%B", commit)
        require(not FORBIDDEN.search(message), "review commit message")
        emails = message.splitlines()
        require(all(mail.endswith((b"@localhost", b"@users.noreply.github.com"))
                    for mail in [emails[1], emails[3]]), "review attribution")
        raw = git("diff", "--raw", "--no-abbrev", "--no-renames", "-z", commit+"^",commit).split(b"\0")
        for i in range(0,len(raw)-1,2):
            meta, name = raw[i], raw[i+1].decode()
            _, mode, _, oid, change = meta.split()
            if change == b"D" or (name,oid) in seen:
                continue
            seen.add((name,oid))
            require(mode in (b"100644",b"100755") and not PRIVATE.search(name), "review path")
            data = git("cat-file","blob",oid.decode())
            require(not FORBIDDEN.search(data) and b"\0" not in data, "review historical blob")
    print("PASS history", len(ids), "commits", len(seen), "versions. Manual review still required.")

def inventory():
    check_lock()
    history_check()
    head = git("rev-parse", "HEAD").decode().strip()
    entries = {}
    for item in git("ls-tree", "-rz", head).split(b"\0"):
        if not item:
            continue
        info, path = item.decode().split("\t", 1)
        group = next((k for k, roots in COMPONENTS.items() if path.startswith(roots)), None)
        if not group:
            continue
        mode, kind, oid = info.split()
        require(mode in ("100644","100755") and kind == "blob" and not PRIVATE.search(path),
                "forbidden path or non-regular file")
        entries[path] = (group, mode, oid)
    files = {}
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=REPO, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        for path, (group, mode, oid) in entries.items():
            proc.stdin.write((oid+"\n").encode())
            proc.stdin.flush()
            identity, kind, size = proc.stdout.readline().split()
            require(identity.decode() == oid and kind == b"blob" and int(size) < 32000000, "blob")
            data = proc.stdout.read(int(size))
            require(len(data) == int(size) and proc.stdout.read(1) == b"\n", "blob length")
            require(not FORBIDDEN.search(data) and b"\0" not in data, "confidentiality check")
            require((REPO / path).read_bytes() == data, "checkout bytes differ from Git, require LF")
            files[path] = dict(component=group, mode=mode, sha256=sha(data), size=len(data))
        proc.stdin.close()
        require(proc.wait() == 0, "git batch")
    require({x["component"] for x in files.values()} == set(COMPONENTS), "incomplete components")
    require(files["cloud/metadata-v1.cjs"] and files[AGENT+"/protocol.cjs"], "v1")
    # Independently reconstruct the production builder's path set from committed blobs.
    import ast
    builder = ast.parse(git("show", head+":production/build.py"))
    roots = next(ast.literal_eval(n.value) for n in builder.body if isinstance(n, ast.Assign)
                 and getattr(n.targets[0], "id", None) == "INPUTS")
    runtime = {p: f["sha256"] for p, f in files.items()
               if any(p == root or p.startswith(root + "/") for root in roots)}
    require(all(any(p == root or p.startswith(root + "/") for p in runtime) for root in roots), "runtime input")
    code = sha(json.dumps(runtime, sort_keys=True).encode())
    require(code == LOCK["productionRuntime"], "production runtime drift")
    for branch, paths in [("vm/phase2e-production-server", ["production", "cloud", "apps/relay", "apps/mobile-web"]),
                          ("miyabi/phase2d-production-agent", [AGENT+"/production"])]:
        require(not git("diff", "--name-only", LOCK["sources"][branch], head, "--", *paths),
                "review production source drift")
    require(git("rev-parse", "HEAD").decode().strip() == head, "HEAD changed")
    return dict(format=1, sourceCommit=head, tree=git("rev-parse","HEAD^{tree}").decode().strip(),
                productionReady=False, pending=[k for k,v in LOCK["sources"].items() if not v],
                lock=LOCK, productionRuntimeSha256=code, files=files)

def offline():
    # Synthetic tests in a fresh home. Never start a transport, service or live database.
    with tempfile.TemporaryDirectory(prefix="phase2-check-") as home:
        env = {k: os.environ[k] for k in ("PATH","SystemRoot","WINDIR","COMSPEC") if k in os.environ}
        env.update({k:home for k in ("HOME","TMP","TEMP","TMPDIR","USERPROFILE","LOCALAPPDATA","APPDATA")})
        env["RELAY_SYNC_APPROVED"] = "false"
        def run(*cmd):
            result = subprocess.run(cmd, cwd=home, env=env, capture_output=True, timeout=120)
            require(result.returncode == 0, "test failed: "+Path(cmd[-1]).name)
            print("PASS", "Node 24" if "-e" in cmd else Path(cmd[-1]).name)
        run("node","-e","process.exit(Number(process.versions.node.split('.')[0])===24?0:1)")
        previous = git("show", LOCK["previousCatalog"]+":apps/relay/portal-library.js")
        require(sha(previous) == LOCK["previousCatalogSha256"], "catalog baseline")
        old = Path(home) / "old.cjs"
        old.write_bytes(previous)
        env["R1_LIBRARY"] = str(old)
        for name in ("tests/phase2c/fixture-parity.cjs","tests/phase2b/contract/test-contract.cjs",
                     AGENT+"/contract/test-contract.cjs","tests/phase2b/tests/migration.cjs",
                     "tests/metadata-response.test.cjs","staging/tests/network.cjs"):
            run("node", str(REPO / name))
        if os.name == "nt":
            run("pwsh","-NoProfile","-File",str(REPO/"tools/staging-b1/offline.tests.ps1"))
        for k in ("AUTHORITY_OPENSSL","OPENSSL_CONF"):
            if k in os.environ:
                require(Path(os.environ[k]).is_absolute(), "absolute OpenSSL paths required")
                env[k] = os.environ[k]
        run("node", str(HERE/"grant.test.cjs"))
        run("node", str(HERE/"handoff.test.cjs"))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["check","manifest","verify","gate"])
    parser.add_argument("output", type=Path, nargs="?")
    opts = parser.parse_args()
    doc = inventory()
    raw = encode(doc)
    print("commit", doc["sourceCommit"], "files", len(doc["files"]), "manifest SHA256", sha(raw))
    if opts.action in ("manifest","verify"):
        require(opts.output and not opts.output.resolve().is_relative_to(REPO), "use external output")
        if opts.action == "manifest":
            with opts.output.open("xb") as out:
                out.write(raw)
        else:
            require(opts.output.read_bytes() == raw, "manifest mismatch")
            print("PASS manifest")
    else:
        offline()
    print("Production HOLD. Pending locked source roles:", len(doc["pending"]))
    if opts.action == "gate":
        require(not doc["pending"], "missing reviewed production commits")
        print("Source prerequisites met. Independent production acceptance still required.")

if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print("REFUSED", str(exc) if type(exc) is ValueError else type(exc).__name__)
        raise SystemExit(1)
