#!/usr/bin/env python3
"""provision the phase 2b relay key without it ever touching chat.

the agent generates relay_key into C:\\ProgramData\\local-agent\\config.json
at upgrade install (config ensure). the relay on the box still holds the
deploy-generated placeholder in /home/ubuntu/casu-mcp/.env, so agent ->
relay posts 401 and proposals/enrollment expire unanswered until the
values match.

this script moves the value machine-to-machine:
  1. reads relay_key from the lenovo config over break-glass ssh
     (captured in this process's memory only, never printed, never argv)
  2. pipes it over ssh stdin to the box, which rewrites
     LOCAL_AGENT_RELAY_KEY in casu-mcp/.env (mode 600 preserved)
  3. restarts casu-mcp and probes on the box: correct key -> 200 on
     GET /local-agent/relay/v1/revocations, wrong key -> 401
  4. prints only a sha256 fingerprint prefix + probe status codes

the relay key is a mailbox credential, not an approval credential
(config.go): knowing it mints no grants; every approval still needs
oz's passkey signature. that is why tacitus can carry it.

usage:
  provision-relay-key.py --check   # boolean only: is relay_key present
                                   # in the lenovo config yet? no value
                                   # leaves the lenovo, nothing changes
  provision-relay-key.py           # do the swap + restart + probe
                                   # (run after the v0.3.1 upgrade
                                   # install, before enrollment)
"""
import base64
import hashlib
import re
import subprocess
import sys

LENOVO_SSH = [
    "ssh", "-p", "2222", "-i", "/home/hatch/.ssh/id_ed25519",
    "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=15",
    "-o", "ProxyCommand=python3 /home/hatch/workspace/local-agent/proxyconnect.py %h %p",
    "oz@100.83.193.83",
]
BOX_SSH = [
    "ssh", "-i", "/home/hatch/.ssh/bouncer-aws.pem",
    "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
    "ubuntu@54.204.96.124",
]
KEY_RE = re.compile(r"^relay_[0-9a-f]{64}$")


def run(cmd, stdin=None):
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                       timeout=120)
    if p.returncode != 0:
        # stderr from ssh/powershell carries no key material; the key
        # only ever travels on stdout of step 1 / stdin of step 2.
        sys.exit(f"failed ({p.returncode}): {' '.join(cmd[:2])} ...\n{p.stderr.strip()}")
    return p.stdout


def lenovo_ps(script):
    return run(LENOVO_SSH + ["powershell", "-NoProfile", "-Command", script])


def check():
    out = lenovo_ps(
        "$c = Get-Content -Raw 'C:\\ProgramData\\local-agent\\config.json' "
        "| ConvertFrom-Json; "
        "if ($c.relay_key) { 'present' } else { 'absent' }")
    print("relay_key in lenovo config:", out.strip())
    return 0


def provision():
    key = lenovo_ps(
        "(Get-Content -Raw 'C:\\ProgramData\\local-agent\\config.json' "
        "| ConvertFrom-Json).relay_key").strip()
    if not KEY_RE.match(key):
        sys.exit("relay_key missing or malformed in lenovo config; "
                 "has the v0.3.1 upgrade install run? nothing changed.")
    fingerprint = hashlib.sha256(key.encode()).hexdigest()[:12]

    # box side: key arrives on stdin, is written into .env, service
    # restarted, probes run locally so the key never re-crosses.
    box_script = r"""
set -euo pipefail
IFS= read -r KEY
export KEY
python3 - <<'PYEOF'
import os
key = os.environ["KEY"]
path = "/home/ubuntu/casu-mcp/.env"
lines = open(path).read().splitlines()
out, done = [], False
for line in lines:
    if line.startswith("LOCAL_AGENT_RELAY_KEY="):
        out.append("LOCAL_AGENT_RELAY_KEY=" + key); done = True
    else:
        out.append(line)
if not done:
    out.append("LOCAL_AGENT_RELAY_KEY=" + key)
open(path, "w").write("\n".join(out) + "\n")
os.chmod(path, 0o600)
print("env updated")
PYEOF
sudo systemctl restart casu-mcp.service
for i in $(seq 1 15); do
  curl -sf -o /dev/null http://127.0.0.1:8007/healthz && break
  sleep 1
done
GOOD=$(curl -s -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer $KEY" \
  'http://127.0.0.1:8007/local-agent/relay/v1/revocations?node_id=provision-probe')
BAD=$(curl -s -o /dev/null -w '%{http_code}' \
  -H 'Authorization: Bearer relay_0000000000000000000000000000000000000000000000000000000000000000' \
  'http://127.0.0.1:8007/local-agent/relay/v1/revocations?node_id=provision-probe')
echo "probe correct-key=$GOOD wrong-key=$BAD"
[ "$GOOD" = 200 ] && [ "$BAD" = 401 ]
"""
    # script travels base64 in the remote command (it holds no secret);
    # stdin carries only the key. mixing `read` with a `bash -s` script
    # on the same stdin loses the key line to bash's read-ahead.
    b64 = base64.b64encode(box_script.encode()).decode()
    out = run(BOX_SSH + [f'bash -c "$(echo {b64} | base64 -d)"'],
              stdin=key + "\n")
    print(out.strip())
    print(f"relay key provisioned; sha256 fingerprint {fingerprint} "
          "(value never printed). enrollment can proceed.")
    return 0


if __name__ == "__main__":
    sys.exit(check() if "--check" in sys.argv[1:] else provision())
