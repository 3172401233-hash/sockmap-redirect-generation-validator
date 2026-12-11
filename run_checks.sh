#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

python3 -m compileall -q sockmap_redirect_generation tests
python3 -m unittest discover -s tests -v
python3 -m sockmap_redirect_generation acceptance \
  --output artifacts/acceptance-report.json \
  --packets 1000000
python3 -m sockmap_redirect_generation check-slo \
  --input examples/slo-measurement.json > artifacts/slo-check.json

echo "All checks passed."
