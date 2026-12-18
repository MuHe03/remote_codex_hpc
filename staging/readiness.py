"""Owner-operated, one-Index material preparation. Never manages cloud or packet filters."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ctl  # noqa: E402

PUBLIC = {"campaign.json", "approval.json", "gateway.crt", "portal.crt",
          "lab-index-01.crt", "link-ca.crt", "ui-ca.crt"}
LEAVES = {"gateway.key", "portal.key", "gateway.csr", "portal.csr"}
SECRETS = {"login-secret", "link-secret", "web-secret"}
INSTALLED = PUBLIC | SECRETS | {"gateway.key", "portal.key"}
FIELDS = ("id", "vip", "nic", "egress", "wg", "portalIP", "peers", "portalName",
          "start", "end", "sources", "sessions", "requests", "heartbeatSeconds")
FLAGS = ("siteApproved", "firewallReviewed", "authorized")
ACTIONS = ("keys", "import", "review", "approve", "discard")


def write(file, data):
    fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def read(file):
    ctl.private(file)
    ctl.require(file.is_file() and 0 < file.stat().st_size <= 32768)
    return file.read_bytes()


def exact(folder, names):
    ctl.private(folder)
    ctl.require(folder.is_dir() and not folder.is_mount())
    ctl.require({p.name for p in folder.iterdir()} == names)
    return {n: read(folder/n) for n in names}


def encoded(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def review(c, a, filters):
    fields = {k: c[k] for k in FIELDS}
    mode = c.get("sourcePolicy", "allowlist")
    ctl.require(isinstance(c["egress"], list) and
                ((mode == "allowlist" and (1 <= len(c["egress"]) <= (8 if "sourcePolicy" in c else 1)) and len(set(c["egress"])) == len(c["egress"])) or
                 (mode == "dynamic-mtls" and not c["egress"])))
    return dict(fields, sourcePolicy=mode, configSha256=a["configSha256"], codeSha256=a["codeSha256"],
                filtersSha256=filters, siteApproved=False, firewallReviewed=False, authorized=False)


def decide(c, a, filters, signed):
    expected = review(c, a, filters)
    for flag in FLAGS:
        ctl.require(a[flag] is False)
        expected[flag] = True
    ctl.require(encoded(signed) == encoded(expected))
    ctl.require(c["end"] - time.time()*1000 > 60000 and a["releaseLocalState"] is False)
    return dict(a, filtersSha256=filters, **{k: True for k in FLAGS})


def paths(cid):
    ctl.plan(cid, "manifest")
    return ctl.REGISTRY/cid, ctl.REGISTRY/(cid+".prep")


def import_material(cid, root, prep, expected):
    # A trusted out-of-band digest pins the exact campaign including both
    # roots, all leaf fingerprints, network scope, window and budgets.
    ctl.require(re.fullmatch("[0-9a-f]{64}", expected or "") and not os.path.lexists(root))
    leaf = exact(prep/"keys", LEAVES)
    inbox = exact(prep/"inbox", PUBLIC)
    ctl.require(ctl.sha(inbox["campaign.json"]) == expected)
    code = ctl.fingerprint(ctl.bundle(ctl.SRC))
    with tempfile.TemporaryDirectory(dir=prep) as tmp:
        dst = Path(tmp)/"candidate"
        dst.mkdir(mode=0o700)
        for name, data in inbox.items():
            write(dst/name, data)
        for n in LEAVES:
            write(dst/n, leaf[n])
        ctl.run(str(ctl.NODE), ctl.SRC/"staging/materials.cjs", "verify", dst, dst, cid, expected, code)
        for n in ("gateway.csr", "portal.csr"):
            (dst/n).unlink()
        for name in SECRETS:
            write(dst/name, (secrets.token_hex(32)+"\n").encode())
        exact(dst, INSTALLED)
        ctl.require(not os.path.lexists(root))
        dst.rename(root)


def approve(cid, root, prep):
    current = exact(root, INSTALLED)
    c, a = ctl.inventory(root, cid)
    signed = json.loads(read(prep/"review.json"))
    approved = decide(c, a, ctl.filters_hash(), signed)
    # The inactive import stays untouched unless all live read-only checks pass.
    with tempfile.TemporaryDirectory(dir=prep) as tmp:
        shadow = Path(tmp)
        for name, data in current.items():
            write(shadow/name, encoded(approved) if name == "approval.json" else data)
        ctl.prepare(c, approved, shadow, ctl.INSTALL/cid)
        ctl.require(current == exact(root, INSTALLED))
        (shadow/"approval.json").replace(root/"approval.json")


def discard(cid, root, prep):
    # Only an unused import or leftovers after the separately approved
    # controller cleanup can be removed. No recursive name matching.
    ctl.require(not os.path.lexists(ctl.INSTALL/cid))
    for unit in ctl.units(cid):
        ctl.require(ctl.service(unit) == "not-found")
        for base in [ctl.STATE, ctl.STATE/"private"]:
            ctl.require(not os.path.lexists(base/unit))
    folders = []
    if os.path.lexists(root):
        ctl.inventory(root, cid)
        folders.append((root, set(exact(root, INSTALLED))))
    if os.path.lexists(prep):
        ctl.private(prep)
        ctl.require(not prep.is_mount())
        ctl.require({f.name for f in prep.iterdir()} <= {"keys", "inbox", "review.json"})
        for part, allowed in (("keys", LEAVES), ("inbox", PUBLIC)):
            folder = prep/part
            if os.path.lexists(folder):
                ctl.private(folder)
                names = {p.name for p in folder.iterdir()}
                ctl.require(names <= allowed)
                exact(folder, names)
                folders.append((folder, names))
        if os.path.lexists(prep/"review.json"):
            read(prep/"review.json")
    for folder, names in folders:
        for name in names:
            (folder/name).unlink()
        folder.rmdir()
    if prep.exists():
        (prep/"review.json").unlink(missing_ok=True)
        prep.rmdir()


def operate(action, cid, expected=None):
    root, prep = paths(cid)
    if action == "keys":
        ctl.require(not os.path.lexists(root) and not os.path.lexists(ctl.INSTALL/cid))
        prep.mkdir(mode=0o700)
        for name in ("keys", "inbox"):
            (prep/name).mkdir(mode=0o700)
        summary = ctl.run(str(ctl.NODE), ctl.SRC/"staging/materials.cjs", "keys", prep/"keys")
        exact(prep/"keys", LEAVES)
        print(summary)  # Only CSR hashes and SPKI hashes.
        return
    if action == "discard":
        discard(cid, root, prep)
        return
    ctl.private(prep)
    if action == "import":
        import_material(cid, root, prep, expected)
    elif action == "review":
        exact(root, INSTALLED)
        c, a = ctl.inventory(root, cid)
        ctl.require(all(a[k] is False for k in FLAGS))
        write(prep/"review.json", encoded(review(c, a, ctl.filters_hash())))
    elif action == "approve":
        approve(cid, root, prep)
    else:
        raise ValueError()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--id", required=True)
    parser.add_argument("--expected-config")
    parser.add_argument("--apply", action="store_true")
    options = parser.parse_args()
    root, prep = paths(options.id)
    if not options.apply:
        print("DRY RUN", options.action, "private preparation", prep, "registry", root)
        return
    ctl.require(os.geteuid() == 0)
    os.umask(0o077)
    ctl.private(ctl.REGISTRY)
    fd = os.open(ctl.REGISTRY, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if os.path.lexists(root):
        ctl.private(root)
        owner = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
    operate(options.action, options.id, options.expected_config)
    print("PASS", options.action)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("REFUSED review owner, paths, hashes, local approval and network evidence")
