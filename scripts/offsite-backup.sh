#!/usr/bin/env bash
# Encrypts the newest nightly relay backup to a public key and copies it off the server.
#
#   offsite-backup.sh [env file]        (default /etc/recasaos-relay/offsite.env)
#
# The env file (root-owned, 0600) sets:
#   BACKUP_DIR         where the nightly archives are (default /root/relay-backup)
#   AGE_RECIPIENT      an age public key (age1...), or
#   GPG_RECIPIENT      a gpg key id or fingerprint already in root's keyring (one of the two)
#   DEST_RCLONE        an rclone remote and folder (remote:relay-backups), or
#   DEST_SCP           an scp target (user@host:/folder), key-based, already in known_hosts (one of the two)
#   KEEP_DAYS          rclone only: copies older than this are deleted at the destination (default 30, 0: never)
#   MAX_AGE_HOURS      refuse an archive older than this: the nightly backup failed (default 26)
#
# Only the public key is on the server: what leaves it can be read only with the private key,
# which stays with the operator. Exits non-zero on any failure, so a systemd unit shows it failed.
set -euo pipefail

env_file=${1:-/etc/recasaos-relay/offsite.env}
# shellcheck disable=SC1090
[ -r "$env_file" ] && . "$env_file"
BACKUP_DIR=${BACKUP_DIR:-/root/relay-backup}
KEEP_DAYS=${KEEP_DAYS:-30}
MAX_AGE_HOURS=${MAX_AGE_HOURS:-26}

die() { echo "offsite-backup: $*" >&2; exit 1; }

if [ -n "${AGE_RECIPIENT:-}" ] && [ -z "${GPG_RECIPIENT:-}" ]; then ext=age
elif [ -n "${GPG_RECIPIENT:-}" ] && [ -z "${AGE_RECIPIENT:-}" ]; then ext=gpg
else die "set exactly one of AGE_RECIPIENT and GPG_RECIPIENT"; fi
if [ -n "${DEST_RCLONE:-}" ] && [ -z "${DEST_SCP:-}" ]; then dest=rclone
elif [ -n "${DEST_SCP:-}" ] && [ -z "${DEST_RCLONE:-}" ]; then dest=scp
else die "set exactly one of DEST_RCLONE and DEST_SCP"; fi

newest=$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'relay-*.tgz' -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-)
[ -n "$newest" ] || die "no relay-*.tgz in $BACKUP_DIR"
age_s=$(( $(date +%s) - $(stat -c %Y "$newest") ))
[ "$age_s" -le $(( MAX_AGE_HOURS * 3600 )) ] || die "$newest is $(( age_s / 3600 )) h old: the nightly backup did not run"

name=$(basename "$newest").$ext
tmp="$BACKUP_DIR/.offsite-$name"
trap 'rm -f "$tmp"' EXIT
umask 077
if [ "$ext" = age ]; then
	age -r "$AGE_RECIPIENT" -o "$tmp" "$newest"
else
	gpg --batch --yes --trust-model always --recipient "$GPG_RECIPIENT" --output "$tmp" --encrypt "$newest"
fi
size=$(stat -c %s "$tmp")
[ "$size" -gt 0 ] || die "empty encrypted file"

if [ "$dest" = rclone ]; then
	rclone copyto "$tmp" "${DEST_RCLONE%/}/$name"
	got=$(rclone size --json "${DEST_RCLONE%/}/$name" | sed -n 's/.*"bytes":\([0-9]*\).*/\1/p')
	[ "$got" = "$size" ] || die "copy of $name: ${got:-no} bytes at the destination, $size sent"
	# Old copies go only once the new one is known good.
	if [ "$KEEP_DAYS" -gt 0 ]; then
		rclone delete --min-age "${KEEP_DAYS}d" --include 'relay-*.tgz.*' "${DEST_RCLONE%/}"
	fi
else
	host=${DEST_SCP%%:*} dir=${DEST_SCP#*:}
	[ "$host" != "$DEST_SCP" ] && [ -n "$dir" ] || die "DEST_SCP: want user@host:/folder"
	scp -q -o BatchMode=yes "$tmp" "$host:$dir/$name"
	got=$(ssh -o BatchMode=yes "$host" "wc -c < '$dir/$name'" | tr -d ' ')
fi
[ "$got" = "$size" ] || die "copy of $name: ${got:-no} bytes at the destination, $size sent"
echo "offsite-backup: $name ($size bytes) copied to $dest"
