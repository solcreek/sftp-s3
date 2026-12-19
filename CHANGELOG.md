# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
break configuration.

## Unreleased

- Added `SFTP_MAX_CONNECTIONS_PER_USER` (`0` to `10000`, default unlimited)
  to cap concurrent logged-in sessions per user without counting
  `connection limit` failures toward failed-login bans, and added per-user
  `allowed_ips` IP/CIDR allowlists in JSON users files (checked against
  PROXY protocol client addresses when enabled and carried over from
  SFTPGo `filters.allowed_ip` by `sftp-s3 import-sftpgo`), along with
  `ip not allowed` and `connection limit` audit reasons and metrics.
- JSON users files now accept an optional `permissions` list (`read`,
  `write`, `delete`) per user (defaulting to full access when omitted).
  Denied SFTP operations return permission denied and emit failed audit
  events, and `sftp-s3 import-sftpgo` maps compatible root permissions.
- Directory listings now stream lazily one `ListObjectsV2` page at a time
  instead of buffering every page in memory before sending entries.
- Renaming a file whose name holds characters such as `%`, `+`, `?` or
  non-ASCII letters (`報告.html`) works. The copy request
  named the source unencoded, so depending on the store such a rename
  failed as "no such file" or with an error, and the file kept its
  temporary name.
- An upload whose client rewrites the start of a chunk it sent ahead of
  the rest keeps the rest of that chunk. Before, the shorter rewrite
  replaced the whole chunk, and the upload succeeded without the chunk's
  remaining bytes. A rewrite starting elsewhere inside a chunk sent ahead
  still fails the upload, as before.
- A ban counts as a repeat, and lasts twice as long as the last one, only
  within `SFTP_BAN_MAX_DURATION` of the end of the last ban, as documented.
  Failed logins in between no longer extend that.
- `sftp-s3 import-sftpgo` skips users whose S3 bucket or key prefix the
  gateway would refuse (such as a bucket containing `/` or an unclean
  prefix like `a//b/`).
- Uploads respect SFTP open flags: `O_APPEND` is rejected as unsupported
  instead of silently overwriting, and `O_CREATE|O_EXCL` fails if the
  target object already exists.
- Downloads pin to the object's `ETag` and `Content-Length`, so an
  overwrite mid-transfer fails loudly instead of returning mixed bytes,
  and reading to EOF skips an extra past-EOF S3 request.
- The SSH handshake drops weak SHA-1 key-exchange/MAC algorithms and NIST
  curve key exchanges, keeping modern post-quantum and SHA-2 suites.
- Idle logged-in sessions now close after `SFTP_IDLE_TIMEOUT` (default `15m`;
  `0` turns it off), refreshed by SFTP activity and SSH
  `keepalive@openssh.com` requests, logging `reason=idle_timeout` on
  `session_end`. Graceful shutdown (`SIGTERM`) now closes idle connections at
  once while letting active uploads and downloads finish.
- Renaming objects larger than 5 GiB now uses S3 multipart copy
  (`CreateMultipartUpload`, parallel `UploadPartCopy`, and
  `CompleteMultipartUpload`), removing the 5 GiB rename limit while keeping
  headers, metadata, and target `Content-Type`, and aborting on error without
  deleting the source.

## 0.2.3 — 2026-12-14

- Uploads and renames set `Content-Type` for recognized file extensions.
  This lets HTTP clients render files such as HTML pages previously
  served as `application/octet-stream`. Existing objects keep their
  type. To update one, copy it onto itself with
  `aws s3api copy-object
  --metadata-directive REPLACE --content-type <type>`. `REPLACE` drops
  every header the request leaves out, so pass back what `head-object`
  reports for the object, including `--metadata`, `--cache-control`,
  `--content-encoding`, `--content-disposition`, `--content-language`,
  `--expires` and `--website-redirect-location`.
- Renaming a file to the same key no longer risks deleting it on stores
  that accept self-copies.

## 0.2.2 — 2026-11-05

- `keyboard-interactive` login, **on by default**: it asks for the user's
  password as one hidden question and checks it exactly like `password`
  (bcrypt or plaintext, failure delay, bans, `SFTP_MAX_AUTH_TRIES`). SFTPGo
  and OpenSSH offer it, and clients such as FileZilla prefer it, so users
  moved from SFTPGo log in as before. ssh offers methods per server, so
  key-only users are asked too and always fail. `SFTP_KEYBOARD_INTERACTIVE=off`
  (`gateway.Config.NoKeyboardInteractive`) stops offering it.
  - **Log and metric changes:** `login` and `login_failed` events can have
    `method=keyboard-interactive`, and `sftp_s3_logins_total` has a
    `keyboard-interactive` series (it counted as `other` before).

## 0.2.1 — 2026-11-05

- AWS module: `port` sets the public SFTP port (default 22), so a server
  replacing SFTPGo can keep 2022 and its clients need no change. The
  `known_hosts` output writes `[host]:port` for a non-default port, and a
  new `sftp_port` output reports it.
- AWS module: `extra_bucket_names` lets the gateway role use more existing
  buckets, for JSON users with buckets of their own. The module does not
  change them; the `extra_bucket_policy_statements` output holds each
  one's VPC-endpoint statement to merge by hand, and `gateway_role_arn`
  names the role.
- AWS module: the users and host-key parameters use the
  `Intelligent-Tiering` tier, so values over the 4 KB Standard limit (an
  SFTPGo server's three host keys with RSA-4096 are about 4.3 KB) are
  stored as Advanced parameters instead of failing. The README's
  `put-parameter` commands pass `--tier Intelligent-Tiering` and read the
  values with `file://`.
- AWS module: on EC2 the gateway logs to the CloudWatch log group
  `/<name>` too, through docker's `awslogs` driver; before, the audit log
  was lost with a replaced instance. Applying this replaces an EC2
  instance (about 2 minutes, same address). ECS stacks keep their log
  group (a `moved` block renames it in the state).

## 0.2.0 — 2026-11-05

- Health check and Prometheus metrics, off by default:
  `SFTP_METRICS_ADDR` (e.g. `:9090`) starts an HTTP listener, separate from
  the SFTP port and without authentication (keep it private), serving
  `GET /healthz` and `GET /metrics`. `/healthz` is 200 while the server
  accepts connections and 503 from SIGTERM on, while sessions drain; it
  does not call S3. `/metrics` has connections (accepted, rejected by
  limit or ban, open, max), active sessions, logins by method, login
  failures by reason, file operations by op and result, bytes received and
  sent, bans and banned clients, and the version. Login and operation
  counts come from the audit events, so they match the audit log. Labels
  are fixed sets: no user names, keys or addresses. No new dependency. A
  bad address, or the SFTP port, stops the server at startup.
- `examples/kubernetes` sets `SFTP_METRICS_ADDR=:9090`, uses `/healthz` as
  the readiness probe and adds `prometheus.io` scrape annotations.

- The AWS SDK no longer prints a `DEBUG Response has no supported checksum`
  line to stderr for every ranged download, which broke JSON log parsing.
- Audit log: logins, failed logins, uploads (logged when the S3 upload
  completes or is aborted), downloads, mkdir, rmdir, remove, rename,
  setstat and session ends are each logged as one info-level event with
  `audit=<event>`, a per-connection `session` id, `remote` and `user`, and
  a `result` (`ok` or `failed`, with the error). See the README for every
  event's attributes. Secrets are never logged.
- `SFTP_LOG_FORMAT=json` logs one JSON object per line (default `text`);
  `SFTP_LOG_LEVEL` sets the level (`debug`, `info`, `warn`, `error`;
  default `info`). Invalid values stop the server at startup. The AWS,
  Kubernetes and Fly.io setups log JSON.
  - **Log changes:** the `login` line has `method` (`password` or
    `publickey`) and `fingerprint` instead of `auth`; `upload done` is
    replaced by the `upload` event (`duration_ms` instead of `secs` and
    `MBps`); `upload start` is logged at debug level; `login refused:
    client was banned during the login` is now a `login_failed` event with
    `reason=banned`. `remote` is always a string, also in JSON.
- Clients that fail to log in too often are banned before the SSH
  handshake. A client is an IPv4 address or an IPv6 /64; by default 10
  failures in 10 minutes ban it for 15 minutes, doubling on repeat bans up
  to 24 hours. Health checks and connections that never try to log in are
  not counted. Settings: `SFTP_BAN_THRESHOLD` (`0` turns bans off),
  `SFTP_BAN_WINDOW`, `SFTP_BAN_DURATION`, `SFTP_BAN_MAX_DURATION`. Bans are
  per process, need real client IPs, and ban everyone behind a shared NAT
  address (see README). **On by default.**
- `SFTP_MAX_AUTH_TRIES` sets the login attempts per connection (default 6).
- SIGHUP reloads the users from `SFTP_USERS_FILE` without dropping
  sessions; an invalid file is logged and the current users stay. Open
  sessions keep the bucket and prefix they authenticated with, even when
  their user is removed: restart to end them. SIGHUP no longer stops the
  process (before, Go's default ended it), also when only `SFTP_USERS` is
  set.
- Several host keys: `SFTP_HOST_KEY` / `SFTP_HOST_KEY_FILE` may hold one
  PEM private key per type (ed25519, ecdsa, rsa) concatenated, so clients
  that pinned any of an old server's keys keep connecting. `-check` and the
  startup log show every fingerprint.
  - **Breaking:** text outside the PEM blocks (a comment line, an appended
    `.pub` line) is now an error at startup; before, it was ignored. Two
    keys of the same type are refused.
  - **Log change:** the `listening` line no longer has a `fingerprint`
    attribute; each key is logged on its own `host key` line.
  - `gateway.Config.HostKey` is now `HostKeys`.
- `sftp-s3 import-sftpgo <dump.json>` converts the users of an SFTPGo JSON
  data dump to a JSON users file: bcrypt hashes, public keys, bucket and key
  prefix, with a warning for every setting it cannot carry over. Login
  methods denied in SFTPGo stay denied; users SFTPGo would not let in over
  SFTP (disabled, expired, SSH denied, two-factor over SSH) are skipped. It
  never reads the S3 secrets in the dump.
- A JSON users format (`SFTP_USERS` / `SFTP_USERS_FILE` starting with `{`)
  that gives each user their own bucket and prefix, including a bucket
  root. `S3_BUCKET` is optional when every user names a bucket, and
  `-check` reaches every bucket.
- The user's root directory now refuses mkdir, remove, rename and writes
  with "permission denied". Before, `mkdir /` and `rmdir /` created or
  removed a marker object for the user's prefix.

- `-version` reports the module version for binaries built with
  `go install github.com/solcreek/sftp-s3@<version>` (it printed `dev`).

## 0.1.0 — 2026-11-02

First public release.

- SFTP server backed by S3: streaming multipart uploads, ranged downloads,
  directories, rename, and per-user prefixes.
- S3-compatible stores: AWS S3, Google Cloud Storage, Cloudflare R2, MinIO,
  RustFS, SeaweedFS and versitygw.
- Users: public keys (authorized_keys format), bcrypt hashes or plaintext
  passwords in `SFTP_USERS`; several keys per user.
- `SFTP_USERS_FILE` and `SFTP_HOST_KEY_FILE` for Docker and Kubernetes
  secrets.
- `-check` validates the configuration and reaches the bucket;
  `-hash-password` makes bcrypt hashes; `-version`.
- Hardening: a delay after wrong passwords, a login timeout, and a
  connection cap (`SFTP_MAX_CONNECTIONS`).
- `SFTP_PROXY_PROTOCOL=on` reads PROXY protocol v1/v2 headers, so logs
  show client addresses behind Fly.io and other TCP proxies.
- Graceful shutdown on SIGTERM.
- Deployment: an OpenTofu / Terraform module for AWS (ECS Fargate + NLB, or
  EC2), a Kubernetes kustomization, and a Docker Compose example.
- Releases: binaries for Linux, macOS and Windows, and a multi-arch image at
  `ghcr.io/solcreek/sftp-s3`, all signed with cosign.
