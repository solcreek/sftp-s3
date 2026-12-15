#!/usr/bin/env bash
# End-to-end smoke test of the built sftp-s3 binary using OpenSSH sftp against
# an S3-compatible store. Needs: sftp, sshpass, ssh-keygen, curl, cmp.
set -euo pipefail

BIN=${1:-./sftp-s3}
PORT=${PORT:-2229}
METRICS_PORT=${METRICS_PORT:-19090}
export AWS_REGION=${AWS_REGION:-us-east-1}
: "${S3_BUCKET:?set S3_BUCKET}"
: "${S3_ENDPOINT:?set S3_ENDPOINT}"
: "${AWS_ACCESS_KEY_ID:?set AWS_ACCESS_KEY_ID}"
: "${AWS_SECRET_ACCESS_KEY:?set AWS_SECRET_ACCESS_KEY}"

TMP=$(mktemp -d)
SRV=""
cleanup() {
	if [ -n "$SRV" ]; then
		kill "$SRV" 2>/dev/null || true
		wait "$SRV" 2>/dev/null || true
	fi
	rm -rf "$TMP"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$TMP/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$TMP/bob_key"
ALICE_HASH=$(printf 'alice-secret\n' | "$BIN" -hash-password 2>/dev/null)
BOB_PUB=$(cat "$TMP/bob_key.pub")

cat >"$TMP/users" <<EOF
alice:$ALICE_HASH
bob:$BOB_PUB
EOF

SFTP_HOST_KEY_FILE="$TMP/host_key" \
SFTP_USERS_FILE="$TMP/users" \
SFTP_METRICS_ADDR="127.0.0.1:$METRICS_PORT" \
PORT="$PORT" \
	"$BIN" 2>"$TMP/server.log" &
SRV=$!

ready=0
for _ in $(seq 50); do
	if curl -fsS "http://127.0.0.1:$METRICS_PORT/healthz" >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 0.1
done
if [ "$ready" -ne 1 ]; then
	cat "$TMP/server.log" >&2
	exit 1
fi

SSH_OPTS=(
	-P "$PORT"
	-o StrictHostKeyChecking=no
	-o UserKnownHostsFile=/dev/null
	-o LogLevel=ERROR
)

# 1. Password login (alice): mkdir, upload, special-character renames, ls, download, remove.
printf 'hello sftp-s3\n' >"$TMP/hello.txt"
printf 'special+chars%%20\n' >"$TMP/special.txt"
printf '<h1>報告</h1>\n' >"$TMP/report.html"

sshpass -p alice-secret sftp "${SSH_OPTS[@]}" -o BatchMode=no -o PubkeyAuthentication=no -b - alice@127.0.0.1 >"$TMP/alice.out" <<EOF
mkdir "sub dir"
put $TMP/hello.txt "secret.txt"
put $TMP/hello.txt "sub dir/hello.txt"
put $TMP/special.txt "sub dir/a+b%20c.txt.filepart"
rename "sub dir/a+b%20c.txt.filepart" "sub dir/a+b%20c.txt"
put $TMP/report.html "報告.html.filepart"
rename "報告.html.filepart" "報告.html"
ls "sub dir"
get "sub dir/a+b%20c.txt" "$TMP/special.back"
get "報告.html" "$TMP/report.back"
rm "sub dir/hello.txt"
rm "sub dir/a+b%20c.txt"
rmdir "sub dir"
rm "報告.html"
EOF

cmp -s "$TMP/special.txt" "$TMP/special.back"
cmp -s "$TMP/report.html" "$TMP/report.back"
grep -q "a+b%20c.txt" "$TMP/alice.out"

# 2. Public-key login (bob): round-trip and user isolation.
printf 'bob-data\n' >"$TMP/bob.txt"
sftp "${SSH_OPTS[@]}" -i "$TMP/bob_key" -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -b - bob@127.0.0.1 >/dev/null <<EOF
put $TMP/bob.txt bob.txt
get bob.txt $TMP/bob.back
rm bob.txt
EOF
cmp -s "$TMP/bob.txt" "$TMP/bob.back"

if sftp "${SSH_OPTS[@]}" -i "$TMP/bob_key" -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -b - bob@127.0.0.1 >/dev/null 2>&1 <<EOF
get ../alice/secret.txt $TMP/stolen
EOF
then
	echo "FAIL: bob accessed ../alice" >&2
	exit 1
fi

# 3. Clean up alice's secret.txt and verify wrong password is rejected.
sshpass -p alice-secret sftp "${SSH_OPTS[@]}" -o BatchMode=no -o PubkeyAuthentication=no -b - alice@127.0.0.1 >/dev/null <<<"rm secret.txt"
if sshpass -p wrong sftp "${SSH_OPTS[@]}" -o BatchMode=no -o PubkeyAuthentication=no -b - alice@127.0.0.1 >/dev/null 2>&1 <<<"ls"; then
	echo "FAIL: wrong password accepted" >&2
	exit 1
fi

# 4. Graceful shutdown on SIGTERM.
kill -TERM "$SRV"
wait "$SRV"
SRV=""
echo "PASS OpenSSH sftp smoke test"
