#!/bin/bash
set -euo pipefail
test -x "${BROWSER:?absolute path to Chromium headless shell}"
timeout 330 node acceptance/dual.cjs
