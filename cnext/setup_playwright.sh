#!/bin/bash
set -e
/tmp/cnext-venv/bin/pip install -q playwright
echo "=== pip done ==="
/tmp/cnext-venv/bin/playwright install chromium 2>&1 | tail -5
echo "=== chromium done ==="
/tmp/cnext-venv/bin/python -c "import playwright; print('playwright OK')"
