#!/usr/bin/env sh
# One-command setup for macOS and Linux.
#   ./scripts/setup.sh            # every module
#   ./scripts/setup.sh --code-scan  # only the modules you name
set -eu
cd "$(dirname "$0")/.."

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 20 or newer is required: https://nodejs.org" >&2
  exit 1
fi
major=$(node -p 'process.versions.node.split(".")[0]')
if [ "$major" -lt 20 ]; then
  echo "Node.js 20 or newer is required (found $(node -v))." >&2
  exit 1
fi

npm ci --ignore-scripts --no-audit --no-fund
npm run build
node packages/core/dist/src/bin.js init --dir sentinel "$@"
echo
echo "Start Sentinel with:  npm start"
