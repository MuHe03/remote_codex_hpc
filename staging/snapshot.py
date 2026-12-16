"""Print only digest comparisons. Requires read access to local nft and systemd."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


def capture(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
                          text=True, timeout=10).stdout


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--units", nargs="+", required=True)
    p.add_argument("--compare", type=Path)
    args = p.parse_args()
    if any(not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,80}", x) for x in args.units):
        raise ValueError()
    state = capture("systemctl", "show", *args.units,
                    "-p", "Id,ActiveState,SubState,MainPID,ExecMainStartTimestampMonotonic,NeedDaemonReload")
    nft = re.sub(r"packets \d+ bytes \d+", "counters", capture("nft", "list", "ruleset"))
    sockets = capture("ss", "-H", "-lntu")
    listeners = sorted((x.split()[0], x.split()[4]) for x in sockets.splitlines())
    report = dict(units=digest(state), listeners=digest(str(listeners)), filters=digest(nft.strip()),
                  links=digest(re.sub(r"\d+sec", "lifetime", capture("ip", "-o", "-4", "addr"))),
                  localRoutes=digest(capture("ip", "-4", "route", "show", "table", "local")))
    if args.compare:
        old = json.loads(args.compare.read_text())
        changed = [k for k in report if report[k] != old.get(k)]
        print("REVIEW " + " ".join(changed) if changed else "PASS unchanged")
        return int(bool(changed))
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Read-only snapshot unavailable")
