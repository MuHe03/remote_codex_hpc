"""Assemble an immutable runtime from one Git tree with no state or local overrides."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ("apps/relay", "apps/mobile-web/public", "apps/host-agent/runtime-utils.js",
          "shared", "config/remote-codex.defaults.json", "package.json", "LICENSE",
          "cloud/agent-gateway.cjs", "cloud/metadata-transport.cjs", "cloud/metadata-v1.cjs",
          "production/policy.cjs", "production/entry.cjs", "production/check.cjs",
          "production/catalog.py", "production/rollout.py",
          "production/README.md", "production/window.example.json",
          "production/production.example.json", "production/metadata.example.json")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def build(dst, rev):
    oid = git("rev-parse", "--verify", rev+"^{commit}").decode().strip()
    dst = dst.resolve()
    if dst.is_relative_to(ROOT):
        raise ValueError("Use an external, fresh release directory")
    dst.mkdir(mode=0o755)
    files = {}
    for record in git("ls-tree", "-r", "-z", oid, "--", *INPUTS).split(b"\0"):
        if not record:
            continue
        info, name = record.decode().split("\t", 1)
        mode, kind, blob = info.split()
        if kind != 'blob' or mode not in ('100644', '100755'):
            raise ValueError("Unexpected runtime entry")
        path = dst / name
        if (not path.resolve().is_relative_to(dst) or
                path.suffix in {'.pem', '.key', '.crt', '.sqlite', '.db', '.log', '.zip'}):
            raise ValueError("Unexpected runtime path")
        path.parent.mkdir(exist_ok=True, parents=True)
        data = git("cat-file", "blob", blob)
        path.write_bytes(data)
        files[name] = hashlib.sha256(data).hexdigest()
    if not all((dst / f).exists() for f in INPUTS):
        raise ValueError("Incomplete runtime")
    manifest = json.dumps(dict(commit=oid, files=files), sort_keys=True, indent=2).encode()+b"\n"
    (dst / "manifest.json").write_bytes(manifest)
    for item in [dst, *dst.rglob("*")]:
        item.chmod(0o755 if item.is_dir() else 0o644)
    print(oid, len(files), hashlib.sha256(manifest).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    build(args.output, args.revision)
