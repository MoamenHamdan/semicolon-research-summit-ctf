# Semicolon Research Summit CTF

An isolated, intentionally vulnerable workshop application. It is not production software and must never be connected to real identities, data, or internal services.

## Start a round

```sh
cd semicolon-research-summit-ctf
chmod +x generate_ctf_secrets.sh export_flags.sh
./generate_ctf_secrets.sh
docker compose up -d --build
```

- Student website: `http://SERVER_IP:8090`
- Operations Console: `http://SERVER_IP:9090`
- Upload file: `semicolon-research-flags.json`

The generated `.env` and flag JSON are intentionally ignored by Git. Keep them private.

## Update safely during a round

For source changes, rebuild only the modified services:

```sh
docker compose up -d --build summit operations-console
```

Do not run `./generate_ctf_secrets.sh` again during a live round: it preserves an existing `.env`, but your safe practice is to keep the generated file unchanged until the round ends.

## Validate before publishing

```sh
python3 -m venv /tmp/research-summit-venv
/tmp/research-summit-venv/bin/pip install -r requirements.txt
set -a; source .env; set +a
/tmp/research-summit-venv/bin/python test_lab.py
```

The verification script checks all 16 intended challenge routes without printing their flag values.

## Student walkthrough

After the event, the complete student-facing explanation is available in
[`STUDENT_WALKTHROUGH.md`](STUDENT_WALKTHROUGH.md). It contains the route-discovery
evidence, concepts, and lab-only solution paths without generated flag values.
