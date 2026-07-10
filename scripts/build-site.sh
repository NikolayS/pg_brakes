#!/usr/bin/env bash
# scripts/build-site.sh
# Assemble the GitHub Pages site into site/.
# Output: site/index.html is the current-status homepage. Frozen design records
# are published only under site/historical/.
# Run locally: bash scripts/build-site.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Building site from ${REPO_ROOT} ..."

python3 "${REPO_ROOT}/scripts/check-capabilities.py"

rm -rf "${REPO_ROOT}/site"
mkdir -p "${REPO_ROOT}/site/historical"

cp "${REPO_ROOT}/docs/index.html"         "${REPO_ROOT}/site/index.html"
cp "${REPO_ROOT}/README.md"                "${REPO_ROOT}/site/CURRENT.md"
cp "${REPO_ROOT}/capabilities.json"        "${REPO_ROOT}/site/capabilities.json"
cp "${REPO_ROOT}/docs/capabilities.md"     "${REPO_ROOT}/site/capabilities.md"
cp "${REPO_ROOT}/docs/spec/brief.html"     "${REPO_ROOT}/site/historical/brief.html"
cp "${REPO_ROOT}/docs/spec/brief.md"       "${REPO_ROOT}/site/historical/brief.md"
cp "${REPO_ROOT}/docs/spec/SPEC.md"        "${REPO_ROOT}/site/historical/SPEC.md"
cp "${REPO_ROOT}/docs/spec/decisions.md"   "${REPO_ROOT}/site/historical/decisions.md"

touch "${REPO_ROOT}/site/.nojekyll"

echo "Site built:"
ls -lh "${REPO_ROOT}/site"
