#!/bin/bash
set -e
/tmp/cnext-venv/bin/pip install -q ten 2>&1 | tail -5
echo "=== ten done ==="
/tmp/cnext-venv/bin/python -c "import ten; print('ten OK')"
echo "=== installing pwntools ==="
/tmp/cnext-venv/bin/pip install -q pwntools 2>&1 | tail -8
echo "=== pwntools done ==="
/tmp/cnext-venv/bin/python -c "from pwn import p64, ELF; print('pwntools OK')"
