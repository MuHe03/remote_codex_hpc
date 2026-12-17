"""Exercise approvals, unit plans and exact deletion against temporary folders only."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ctl  # noqa: E402


def refused(fn, *args):
    try:
        fn(*args)
    except (ValueError, FileNotFoundError):
        return
    raise AssertionError("missing guard")


assert os.getuid() != 0
cid = "lab-0123456789ab"
units = ctl.units(cid)
refused(ctl.plan, "../"+cid, "start")
for act in ctl.ACTIONS:
    cmd = [sys.executable, "-B", ctl.__file__, act, "--id", cid]
    assert subprocess.check_output(cmd).startswith(b"DRY RUN")
    assert subprocess.run(cmd + ["--apply"], capture_output=True).returncode == 1
for role, name in zip(ctl.ROLES, units):
    with patch.object(ctl.time, "time_ns", return_value=1000000000):
        def build(left):
            return ctl.command(dict(id=cid, sources=1, end=1000+left), role, Path("/fixture"), Path("/code"))
        refused(build, 0)
        refused(build, 1800001)
        assert "--property=RuntimeMaxSec=663" in build(660000)
        assert "--property=RuntimeMaxSec=13" in build(9499)
        args = build(1800000)
    assert "--unit="+name in args
    assert "--property=Restart=no" in args
    assert "--property=RuntimeMaxSec=1800" in args
    assert ("CAP_NET_BIND_SERVICE" in str(args)) == (role == "gateway")
    assert ("gateway.key" in str(args)) == (role == "gateway")
    assert ("login-secret" in str(args)) == (role == "portal")
    assert ("link-secret" in str(args)) == (role != "portal")
    assert "lab-node" not in str(args)
with patch.object(ctl, "run", return_value="reviewed rules changed"):
    refused(ctl.prepare, {"end": 2**48}, {"authorized": True, "siteApproved": True,
            "firewallReviewed": True, "filtersSha256": "stale"}, Path("/fixture"), Path("/code"))
print("PASS filter drift refused")
print("PASS dry runs, non-root refusal, scoped credentials, one-shot service plans")

with TemporaryDirectory() as d:
    base = Path(d)
    reg, opt, data = (base/x for x in ("registry", "code", "data"))
    for folder in (reg, opt, data, data/"private"):
        folder.mkdir()
    root = reg/cid
    root.mkdir()
    c = dict(id=cid, sources=1, start=1, end=2, vip="fixture")
    manifest = ctl.bundle(ctl.SRC)
    a = dict(c, authorized=False, units=units, expires=2, codeSha256=ctl.fingerprint(manifest),
             configSha256=ctl.sha(json.dumps(c).encode()))
    (root/"campaign.json").write_text(json.dumps(c))
    (root/"approval.json").write_text(json.dumps(a))
    (root/"installed.json").write_text(json.dumps(dict(id=cid, config=a["configSha256"], code=a["codeSha256"])))
    for name, raw in manifest.items():
        dest = opt/cid/name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
    survivor = data/"unrelated"
    survivor.write_text("sentinel")
    for unit in units:
        target = data/"private"/unit
        target.mkdir()
        (target/"service.log").write_text("123 100 ready\n")
        (data/unit).symlink_to(target)
    assert ctl.ready(data/units[0]/"service.log", "100")
    assert not ctl.ready(data/units[0]/"service.log", "10")
    # No contact with systemd, installed paths or credentials.
    with patch.multiple(ctl, REGISTRY=reg, INSTALL=opt, STATE=data), \
            patch.object(ctl, "private", lambda x: None), \
            patch.object(ctl, "run", side_effect=AssertionError("host access")), \
            patch.object(ctl, "service", return_value="not-found"):
        refused(ctl.control, root, cid, "start")
        refused(ctl.control, root, cid, "preflight")
        refused(ctl.control, root, cid, "cleanup")
        ctl.control(root, cid, "revoke")
        assert (root/"revoked").is_file()
        refused(ctl.control, root, cid, "cleanup")
        (root/"approval.json").write_text(json.dumps(dict(a, releaseLocalState=True)))
        link = data/units[0]/"budget.sqlite"
        link.symlink_to(survivor)
        refused(ctl.control, root, cid, "cleanup")
        link.unlink()
        link.write_text("synthetic")
        ctl.control(root, cid, "cleanup")
        assert not root.exists() and not (opt/cid).exists()
        assert all(not os.path.lexists(data/u) for u in units)
        assert survivor.read_text() == "sentinel"
print("PASS simulated revocation, cleanup approval, symlink refusal and unrelated file retention")
