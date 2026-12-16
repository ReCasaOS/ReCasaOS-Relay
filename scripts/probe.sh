#!/usr/bin/env bash
# Outside probe: asks https://<host>/ only (never another path: the relay counts unknown paths
# against the caller), and alerts when it does not answer 200 after three tries a minute apart.
#
#   probe.sh relay.example.org [webhook URL]
#
# The webhook, if given, gets a JSON POST {"content": ..., "text": ...} (Discord and Slack
# incoming webhooks both read one of the two). Exits 1 when the relay is down.
set -uo pipefail

host=${1:?usage: probe.sh <relay host> [webhook URL]}
webhook=${2:-}
case $host in
	*/* | *:* | *\?* | *#* | *@* | '' ) echo "probe: give a bare host name, not a URL: $host" >&2; exit 2 ;;
esac
url="https://$host/"

for try in 1 2 3; do
	code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$url" 2>/dev/null)
	[ "$code" = 200 ] && { echo "probe: $url 200"; exit 0; }
	[ "$try" -lt 3 ] && sleep "${PROBE_RETRY_SECONDS:-60}"
done

msg="Relay probe: $url answered ${code:-nothing} three times in a row ($(date -u +%Y-%m-%dT%H:%MZ))"
echo "probe: $msg" >&2
if [ -n "$webhook" ]; then
	body=$(printf '{"content":"%s","text":"%s"}' "$msg" "$msg")
	curl -fsS -o /dev/null --max-time 15 -H 'Content-Type: application/json' -d "$body" "$webhook" || echo "probe: webhook failed" >&2
fi
exit 1
