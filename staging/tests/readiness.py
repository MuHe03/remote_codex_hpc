"""Exercise the private VM inbox without touching any deployed paths."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ctl
import readiness as r


def denied(fn, *args):
    try:
        fn(*args)
    except (ValueError, subprocess.CalledProcessError, FileNotFoundError, FileExistsError):
        return
    raise AssertionError("refusal expected")


def test(tmp):
    cid = "lab-0123456789ab"
    root, prep = r.paths(cid)
    for action in r.ACTIONS:
        cmd = [sys.executable, "-B", "-I", r.__file__, action, "--id", cid]
        assert subprocess.check_output(cmd).startswith(b"DRY RUN")
    assert not prep.exists() and not root.exists()
    denied(r.paths, "../"+cid)
    with patch("builtins.print"):
        r.operate("keys", cid)
    denied(r.operate, "keys", cid)
    leaf = r.exact(prep/"keys", r.LEAVES)
    assert leaf["portal.key"] != leaf["gateway.key"]
    inbox = prep/"inbox"
    # The positive path for public material uses the actual Laptop signer.
    # Its loopback output must never be promotable to the VM registry.
    home = tmp/"issuer"
    home.mkdir()
    env = dict(ctl.ENV, HOME=str(home), TMPDIR=str(tmp), RELAY_SYNC_APPROVED="false")
    agent = ctl.SRC/"apps/host-agent/metadata-only/v1/synthetic"

    def invoke(script, *args):
        return subprocess.check_output([ctl.NODE, "--disable-warning=ExperimentalWarning", script, *args],
                                       env=env, text=True, timeout=20, stderr=subprocess.DEVNULL).strip()

    host = "lab-index-01"
    request = Path(invoke(agent/"run.cjs", "prepare", host))
    assert request.parent == Path("/tmp") and request.name.startswith("synthetic-v1-")
    try:
        work = Path(json.loads(invoke(agent/"preflight/cli.cjs", "csr", request))["work"])
        assert work.parent == Path("/tmp") and work.name.startswith("synthetic-issue-")
        try:
            data = tmp/"public"
            (data/host).mkdir(parents=True)
            r.write(data/host/"request.json", r.read(work/"public/request.json"))
            r.write(data/(host+".csr"), r.read(work/"public/client.csr"))
            for name in ("gateway.csr", "portal.csr"):
                r.write(data/name, leaf[name])
            target = dict(id=cid, vip="127.0.0.1", portalIP="127.0.0.3", peers=[], egress=[],
                          nic="eth0", wg="wgtest", portalName="catalog.test")
            r.write(data/"target.json", r.encoded(target))
            result = json.loads(invoke(ctl.SRC/"tools/staging-authority/authority.cjs", "issue-local", data))
        finally:
            shutil.rmtree(work)
    finally:
        shutil.rmtree(request)
    for name in r.PUBLIC:
        r.write(inbox/name, r.read(Path(result["output"])/"vm"/name))
    digest = ctl.sha(r.read(inbox/"campaign.json"))
    denied(r.operate, "import", cid, "0"*64)
    bad = inbox/"foreign"
    bad.symlink_to(prep/"keys/gateway.key")
    denied(r.operate, "import", cid, digest)
    bad.unlink()
    denied(r.operate, "import", cid, digest)
    assert not root.exists()
    c = json.loads(r.read(inbox/"campaign.json"))
    a = json.loads(r.read(inbox/"approval.json"))
    assert a["codeSha256"] == ctl.fingerprint(ctl.bundle(ctl.SRC))
    assert time.time()*1000 < c["end"]
    # Pure review matching tests. This is never written as an approval.
    denied(r.review, c, a, "filters")
    c = dict(c, sourcePolicy="dynamic-mtls")
    draft = r.review(c, a, "filters")
    denied(r.decide, c, a, "filters", draft)
    explicit = dict(draft, **{name: True for name in r.FLAGS})
    denied(r.decide, c, a, "drift", explicit)
    denied(r.decide, c, a, "filters", dict(explicit, egress=["127.0.0.2"]))
    denied(r.decide, c, a, "filters", dict(explicit, sourcePolicy="allowlist"))
    denied(r.review, dict(c, sourcePolicy="unknown"), a, "filters")
    denied(r.review, dict(c, egress=["127.0.0.2"]), a, "filters")
    assert r.decide(c, a, "filters", explicit)["authorized"]
    fixed = dict(c, sourcePolicy="allowlist", egress=["127.0.0.2"])
    locked = dict(r.review(fixed, a, "filters"), **{name: True for name in r.FLAGS})
    assert r.decide(fixed, a, "filters", locked)["authorized"]
    denied(r.decide, fixed, a, "filters", explicit)
    denied(r.operate, "approve", cid)
    with patch.object(ctl, "service", return_value="not-found"):
        r.operate("discard", cid)
    assert not prep.exists() and not root.exists()
    print("PASS private CSR staging, exact transfer, wrong digest, extra path, selftest import refusal, review drift, discard")


if __name__ == "__main__":
    if os.getuid() != 0 or [r["ifname"] for r in json.loads(ctl.run("ip", "-j", "link"))] != ["lo"]:
        sys.exit("A disposable root test namespace with only loopback is required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        with patch.multiple(ctl, REGISTRY=base, INSTALL=base/"install", STATE=base/"state"):
            test(base)
