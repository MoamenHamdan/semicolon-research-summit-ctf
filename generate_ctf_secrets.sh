#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
from pathlib import Path
import secrets

def flag(label):
    return f"semsecCTF{{{label}_{secrets.token_hex(6)}}}"

defaults = {
    'FLASK_SECRET': secrets.token_urlsafe(48),
    'STUDENT_USERNAME': 'attendee',
    'STUDENT_PASSWORD': 'Summit!2026',
}
for key, label in (
    ('FLAG_BADGE_IDOR', 'badge_swap_was_not_authorized'),
    ('FLAG_GRANT_LOGIC', 'math_is_not_access_control'),
    ('FLAG_STORED_XSS', 'stored_markup_bites_back'),
    ('FLAG_CORS', 'origin_checks_need_boundaries'),
    ('FLAG_GRAPHQL', 'schema_knows_more_than_ui'),
    ('FLAG_XPATH', 'xml_paths_can_take_shortcuts'),
    ('FLAG_WEBSOCKET', 'rooms_need_real_membership'),
    ('FLAG_HPP', 'duplicate_keys_double_trouble'),
    ('FLAG_PROTO', 'objects_have_inherited_secrets'),
    ('FLAG_SAML', 'signed_once_read_twice'),
    ('FLAG_ADMIN_REWRITE', 'proxy_and_app_disagreed'),
    ('FLAG_CORS_EASY', 'cors_is_not_an_access_policy'),
    ('FLAG_SQLI_EASY', 'quotes_change_queries'),
    ('FLAG_SQLI_BLIND', 'boolean_answers_leak_secrets'),
    ('FLAG_SQLI_UNION', 'four_columns_tell_the_story'),
    ('FLAG_BOOKING_LOGIC', 'refunds_should_match_payments'),
):
    defaults[key] = flag(label)

path = Path('.env')
existing = {}
if path.exists():
    raw = path.read_text()
    # Repair a historic local-generator formatting error without replacing a live round's values.
    if '\\n' in raw and '\n' not in raw:
        raw = raw.replace('\\n', '\n')
    for line in raw.splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            existing[key] = value

new_keys = [key for key in defaults if key not in existing]
existing.update({key: value for key, value in defaults.items() if key not in existing})
path.write_text(''.join(f'{key}={existing[key]}\n' for key in defaults))
print('Added new CTF values: ' + ', '.join(new_keys) if new_keys else 'Existing CTF values preserved.')
PY

./export_flags.sh
