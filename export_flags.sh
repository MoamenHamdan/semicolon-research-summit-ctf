#!/usr/bin/env bash
set -euo pipefail
[ -f .env ] || { echo 'Run ./generate_ctf_secrets.sh first.' >&2; exit 1; }

python3 - <<'PY'
import json
from pathlib import Path

data = {}
for line in Path('.env').read_text().splitlines():
    if '=' in line:
        key, value = line.split('=', 1)
        data[key] = value

items = [
 ('FLAG_BADGE_IDOR', 100), ('FLAG_GRANT_LOGIC', 100), ('FLAG_STORED_XSS', 100),
 ('FLAG_CORS', 200), ('FLAG_GRAPHQL', 200), ('FLAG_XPATH', 200),
 ('FLAG_WEBSOCKET', 300), ('FLAG_HPP', 300), ('FLAG_PROTO', 350),
 ('FLAG_SAML', 450), ('FLAG_ADMIN_REWRITE', 500),
 ('FLAG_CORS_EASY', 100), ('FLAG_SQLI_EASY', 100), ('FLAG_SQLI_BLIND', 250),
 ('FLAG_SQLI_UNION', 250), ('FLAG_BOOKING_LOGIC', 350),
]
out = [{'flag': data[key], 'points': points} for key, points in items]
Path('semicolon-research-flags.json').write_text(json.dumps(out, indent=2) + '\n')
print(f'Wrote semicolon-research-flags.json: {len(out)} flags / {sum(p for _, p in items)} points')
PY
