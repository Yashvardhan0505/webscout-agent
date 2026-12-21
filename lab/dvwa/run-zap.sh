#!/usr/bin/env bash
# Logged-in ZAP scan of the LOCAL DVWA lab only (127.0.0.1 / lab network).
# Logs in with DVWA's built-in practice account, sets difficulty to low,
# fills the session into a temporary copy of the plan, runs ZAP, deletes the copy.
set -euo pipefail
cd "$(dirname "$0")"
B=http://127.0.0.1:4280
J=$(mktemp)
trap 'rm -f "$J" .plan.tmp.yaml' EXIT

token() { curl -s -c "$J" -b "$J" "$B/$1" | grep -o "user_token' value='[^']*" | cut -d"'" -f3; }

curl -s -c "$J" -b "$J" -o /dev/null -d "username=admin&password=password&Login=Login&user_token=$(token login.php)" "$B/login.php"
curl -s -c "$J" -b "$J" -o /dev/null -d "security=low&seclev_submit=Submit&user_token=$(token security.php)" "$B/security.php"
curl -s -b "$J" "$B/index.php" | grep -q 'logout.php' || { echo "login failed" >&2; exit 1; }

SID=$(awk '$6=="PHPSESSID"{print $7}' "$J" | tail -1)
# ZAP doesn't expand ${DVWA_COOKIE} in replacer rules, so fill it in here.
sed "s|\${DVWA_COOKIE}|PHPSESSID=$SID; security=low|" zap-dvwa-plan.yaml > .plan.tmp.yaml

MSYS_NO_PATHCONV=1 docker run --rm --network lab -v "$(pwd -W 2>/dev/null || pwd):/zap/wrk:rw" \
  zaproxy/zap-stable zap.sh -cmd -autorun /zap/wrk/.plan.tmp.yaml
