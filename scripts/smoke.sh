#!/usr/bin/env bash
# End-to-end smoke test of the built sftp-s3 binary using OpenSSH sftp against
# an S3-compatible store. Needs: sftp, sshpass, ssh-keygen, curl, cmp, od, awk.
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

wait_exit() {
	local pid=$1 tenths=$2
	for _ in $(seq "$tenths"); do
		if ! kill -0 "$pid" 2>/dev/null; then
			wait "$pid"
			return $?
		fi
		sleep 0.1
	done
	kill -KILL "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	return 1
}

cleanup() {
	if [ -n "$SRV" ]; then
		kill "$SRV" 2>/dev/null || true
		wait_exit "$SRV" 50 || true
	fi
	rm -rf "$TMP"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$TMP/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$TMP/bob_key"
ALICE_PW=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
ALICE_HASH=$(printf '%s\n' "$ALICE_PW" | "$BIN" -hash-password 2>/dev/null)
BOB_PUB=$(cat "$TMP/bob_key.pub")

cat >"$TMP/users" <<EOF
alice:$ALICE_HASH
bob:$BOB_PUB
EOF

# Clear inherited value forms so _FILE variables never conflict, and isolate
# objects under a random per-run prefix so shared buckets are never clobbered.
unset SFTP_USERS SFTP_HOST_KEY
RUN_ID=$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')
S3_PREFIX="sftp-s3-smoke/$RUN_ID/" \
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
	-o IdentitiesOnly=yes
	-o LogLevel=ERROR
)

# 1. Password login (alice): mkdir, upload, special-character renames, ls, download, remove.
printf 'hello sftp-s3\n' >"$TMP/hello.txt"
printf 'special+chars%%20\n' >"$TMP/special.txt"
printf '<h1>報告</h1>\n' >"$TMP/report.html"

SSHPASS="$ALICE_PW" sshpass -e sftp "${SSH_OPTS[@]}" -o BatchMode=no -o PubkeyAuthentication=no -o KbdInteractiveAuthentication=no -b - alice@127.0.0.1 >"$TMP/alice.out" <<EOF
mkdir "sub dir"
put "$TMP/hello.txt" "secret.txt"
put "$TMP/hello.txt" "sub dir/hello.txt"
put "$TMP/special.txt" "sub dir/a+b%20c.txt.filepart"
rename "sub dir/a+b%20c.txt.filepart" "sub dir/a+b%20c.txt"
put "$TMP/report.html" "報告.html.filepart"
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
awk '/^sftp> ls / {in_ls=1; next} in_ls && /^sftp> / {exit} in_ls {print}' "$TMP/alice.out" | grep -Fq "a+b%20c.txt"

# Also verify keyboard-interactive login with the same password.
SSHPASS="$ALICE_PW" sshpass -e sftp "${SSH_OPTS[@]}" -o BatchMode=no -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=yes -b - alice@127.0.0.1 >/dev/null <<<"ls"

# 2. Public-key login (bob): round-trip and user isolation (direct and traversal).
printf 'bob-data\n' >"$TMP/bob.txt"
sftp "${SSH_OPTS[@]}" -i "$TMP/bob_key" -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -b - bob@127.0.0.1 >/dev/null <<EOF
put "$TMP/bob.txt" "bob.txt"
get "bob.txt" "$TMP/bob.back"
rm "bob.txt"
EOF
cmp -s "$TMP/bob.txt" "$TMP/bob.back"

if sftp "${SSH_OPTS[@]}" -i "$TMP/bob_key" -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -b - bob@127.0.0.1 >/dev/null 2>&1 <<EOF
get "secret.txt" "$TMP/stolen"
EOF
then
	echo "FAIL: bob accessed alice's secret.txt directly" >&2
	exit 1
fi
if sftp "${SSH_OPTS[@]}" -i "$TMP/bob_key" -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -b - bob@127.0.0.1 >/dev/null 2>&1 <<EOF
get "../alice/secret.txt" "$TMP/stolen"
EOF
then
	echo "FAIL: bob accessed ../alice/secret.txt" >&2
	exit 1
fi

# 3. Clean up alice's secret.txt and verify wrong password is rejected.
SSHPASS="$ALICE_PW" sshpass -e sftp "${SSH_OPTS[@]}" -o BatchMode=no -o PubkeyAuthentication=no -o KbdInteractiveAuthentication=no -b - alice@127.0.0.1 >/dev/null <<<"rm secret.txt"
if SSHPASS="wrong" sshpass -e sftp "${SSH_OPTS[@]}" -o BatchMode=no -o PubkeyAuthentication=no -o KbdInteractiveAuthentication=no -b - alice@127.0.0.1 >/dev/null 2>&1 <<<"ls"; then
	echo "FAIL: wrong password accepted" >&2
	exit 1
fi

# 4. Graceful shutdown on SIGTERM.
kill -TERM "$SRV"
if ! wait_exit "$SRV" 50; then
	echo "FAIL: server did not exit cleanly on SIGTERM" >&2
	cat "$TMP/server.log" >&2 || true
	exit 1
fi
SRV=""
echo "PASS OpenSSH sftp smoke test"
