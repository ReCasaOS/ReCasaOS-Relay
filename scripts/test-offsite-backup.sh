#!/usr/bin/env bash
# Self-check of offsite-backup.sh and probe.sh with stub tools (no network, no real key):
#   bash scripts/test-offsite-backup.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin" "$t/backups" "$t/remote"
fail() { echo "FAIL: $*" >&2; exit 1; }

# age: writes a marker then the input; rclone: "remote:" is $t/remote.
cat > "$t/bin/age" <<'S'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case $1 in -r) shift 2;; -o) out=$2; shift 2;; *) in=$1; shift;; esac; done
{ echo AGE; cat "$in"; } > "$out"
S
cat > "$t/bin/rclone" <<S
#!/usr/bin/env bash
p() { echo "$t/remote/\${1#remote:}"; }
case \$1 in
	copyto) mkdir -p "\$(dirname "\$(p "\$3")")"; cp "\$2" "\$(p "\$3")";;
	size) echo "{\"count\":1,\"bytes\":\$(stat -c %s "\$(p "\$3")")}";;
	delete) echo "\$@" > "$t/deleted";;
esac
S
chmod +x "$t/bin/"*
export PATH="$t/bin:$PATH"

cat > "$t/env" <<S
BACKUP_DIR=$t/backups
AGE_RECIPIENT=age1test
DEST_RCLONE=remote:relay
S
echo old > "$t/backups/relay-20261214T031700Z.tgz"; touch -d '2 days ago' "$t/backups/relay-20261214T031700Z.tgz"
echo new > "$t/backups/relay-20261215T031700Z.tgz"

bash "$here/offsite-backup.sh" "$t/env" >/dev/null
[ "$(cat "$t/remote/relay/relay-20261215T031700Z.tgz.age")" = "$(printf 'AGE\nnew')" ] || fail "newest archive not copied encrypted"
[ ! -e "$t/remote/relay/relay-20261214T031700Z.tgz.age" ] || fail "an older archive was copied"
grep -q -- '--min-age 30d' "$t/deleted" || fail "no retention at the destination"
ls -A "$t/backups" | grep -q offsite && fail "temporary encrypted file left behind"

touch -d '2 days ago' "$t/backups/relay-20261215T031700Z.tgz"
bash "$here/offsite-backup.sh" "$t/env" 2>/dev/null && fail "a stale archive was accepted"
touch "$t/backups/relay-20261215T031700Z.tgz"
echo GPG_RECIPIENT=x >> "$t/env"
bash "$here/offsite-backup.sh" "$t/env" 2>/dev/null && fail "two recipients accepted"

# probe.sh: a bare host only; curl stubbed to fail, then to answer 200.
for bad in https://relay.example.org/ relay.example.org/admin/ relay.example.org:443; do
	rc=0; bash "$here/probe.sh" "$bad" >/dev/null 2>&1 || rc=$?
	[ "$rc" = 2 ] || fail "probe accepted $bad"
done
printf '#!/usr/bin/env bash\nfor a; do case $a in https://*) echo "$a" >> %s;; esac; done\necho 000\n' "$t/urls" > "$t/bin/curl"
chmod +x "$t/bin/curl"
PROBE_RETRY_SECONDS=0 bash "$here/probe.sh" relay.example.org >/dev/null 2>&1 && fail "probe passed on a dead relay"
[ "$(sort -u "$t/urls")" = "https://relay.example.org/" ] || fail "probe asked another path: $(sort -u "$t/urls")"
printf '#!/usr/bin/env bash\necho 200\n' > "$t/bin/curl"
bash "$here/probe.sh" relay.example.org >/dev/null || fail "probe failed on a live relay"
echo "ok"
