# Keeping a relay safe: off-site copy, restore, outside probe, deploys

Section 7 of [self-hosting.md](self-hosting.md) says what the state is and how to back it up by hand. This page is for an operator who runs one relay for real and wants to survive losing the server: a nightly backup copied off the server, a restore onto a new server with its checks, a probe from outside, and a way to deploy that does not race anything.

Nothing here has been played on a real relay yet: the first restore is meant to be a drill on a throwaway machine, and its time goes in the table of section 2.

## 1. Off-site copy

`scripts/offsite-backup.sh` takes the newest `relay-*.tgz` of the nightly backup, encrypts it to a **public** key (age or gpg) and copies it to an rclone remote or an scp target. The private key never goes on the server: a stolen server or a stolen copy reads nothing. It refuses an archive older than 26 hours (the nightly backup did not run) and checks the size of what arrived. Exit code non-zero on any failure.

It expects a nightly backup job of the operator's own (not in this repository) to write `relay-<stamp>.tgz` files into one folder (`/root/relay-backup` by default), each holding what self-hosting.md section 7 lists: both SQLite databases (copied consistently, e.g. through SQLite's online backup), the Headscale keys, and the config files that are not in git (`.env`, Compose overrides, `Caddyfile.tls*`, `derp.local.yaml`). The job must capture both databases at the same point (self-hosting.md section 7 stops the services for this): a fleet created between two separate captures would exist in one database and not the other. It must also write under a temporary name and rename to `relay-*.tgz` only once the archive is complete, so this script never picks up a half-written one. The paths inside that archive are the job's choice: the restore below names the files, and the first drill confirms where they sit.

Whoever holds the destination credential can delete the copies. Prefer a credential that can write but not delete (an append-only key, or a bucket with object lock) and let the provider's lifecycle rule expire old copies, with `KEEP_DAYS=0` here.

Once, on the operator's own computer (not the server):

```
age-keygen -o relay-offsite.key      # prints "Public key: age1..."
```

Keep `relay-offsite.key` where you keep passwords (and a paper copy): without it no copy can be read. Then on the server:

```
apt install age rclone               # or: openssh-client for scp, gnupg for gpg
install -m 0755 scripts/offsite-backup.sh /usr/local/sbin/relay-offsite
install -d -m 0700 /etc/recasaos-relay
cat > /etc/recasaos-relay/offsite.env <<'EOT'
AGE_RECIPIENT=age1...                # the public key printed above
DEST_RCLONE=offsite:relay-backups    # an rclone remote set up with `rclone config`, or:
# DEST_SCP=backup@host.example:/srv/relay-backups
KEEP_DAYS=30
EOT
chmod 600 /etc/recasaos-relay/offsite.env
cp ops/relay-offsite.service ops/relay-offsite.timer /etc/systemd/system/
systemctl daemon-reload
systemctl start relay-offsite.service && journalctl -u relay-offsite -n 5    # first copy, by hand
systemctl enable --now relay-offsite.timer                                     # then daily, 04:05 UTC
```

**Read one copy back, off the server** (the proof that the copy is usable): fetch it to your computer, then

```
age -d -i relay-offsite.key -o relay.tgz relay-<stamp>.tgz.age
tar tzf relay.tgz                    # both databases, the Headscale keys, the config files
```

`bash scripts/test-offsite-backup.sh` checks the script with stub tools (CI runs it).

## 2. Restore onto a new server

The order matters: the new server is ready before DNS moves, so boxes find a working relay the moment they resolve it. Start a clock when you decide to restore.

1. **Host.** Same OS family, Docker with the Compose plugin. Open the same ports as the old one: 22/tcp, 80/tcp, 443/tcp, 53/tcp and 53/udp (with sharing), 3478/udp.
2. **Code.** `git clone` the repository and `git checkout` the tag the old relay ran (the footer of `/admin`, or the image tags in your Compose override).
3. **Archive.** Fetch the newest copy to your computer, decrypt it there (section 1), copy `relay.tgz` to the new server, `mkdir -m 700 restore && tar xzf relay.tgz -C restore`. Run `tar tzf` first if you do not know the archive's layout: the file names below are the ones self-hosting.md section 7 lists, `<path>` is where your archive keeps them (to be written here after the first drill).
4. **Config.** Put `.env`, your Compose overrides, `Caddyfile.tls*`, `derp.local.yaml` and, if you edited it, `headscale/config.yaml` from the archive into the checkout (a fresh checkout's `server_url` is the example one: check it before moving DNS). If the new server has another IP address, change `SHARE_PUBLIC_IP` (and `SHARE_PUBLIC_IP6`) in `.env` and the `<ip>:53:53` port bindings of your sharing override.
5. **Idle rule.** The janitor removes fleets idle for `IDLE_AFTER` (30 days by default), counted from the last activity stored in the archive, and some fleets may already be close to it. Before the first start, set a long `IDLE_AFTER` in `.env` (`8760h`: every version accepts it; `0`, off, only on a version that knows that switch) and remove it once the checks below pass.
6. **State.** Create the containers without starting them, copy the state in, then start (use your `-f` options throughout):

   ```
   docker compose create
   docker run --rm --volumes-from "$(docker compose ps -aq headscale)" -v "$PWD/restore:/restore:ro" alpine \
     sh -c 'cp /restore/<path>/db.sqlite /restore/<path>/noise_private.key /var/lib/headscale/'
   docker run --rm --volumes-from "$(docker compose ps -aq enrolment)" -v "$PWD/restore:/restore:ro" alpine \
     sh -c 'cp /restore/<path>/relay.db /data/ && { [ ! -f /restore/<path>/autoban.json ] || cp /restore/<path>/autoban.json /data/; } && chown -R 65532:65532 /data'
   docker compose up -d
   docker ps -a                         # every container Up, none left in "Created"
   ```

   The copies keep `cp`'s owner (root); enrolment runs as 65532, hence its `chown`. Whether Headscale wants another owner for its files is checked at the first drill (it runs as root in its image at the time of writing).

7. **DNS.** Point the relay's name (`A`, and `AAAA` if any) at the new address, and the glue record of the sharing zone (`ns.<SHARE_DOMAIN>`, self-hosting.md section 14) too. A low TTL set ahead of time (300 s) makes this take minutes instead of hours.
8. **Checks** (each one is a proof, keep the output with the time):
   - `curl -s -o /dev/null -w '%{http_code}\n' https://<relay>/` answers `200` (Caddy obtains a new certificate on the first request after DNS moved; a few seconds).
   - Fleets are all there: the count at the top of `/admin` equals the archive's, `python3 -c "import sqlite3; print(sqlite3.connect('restore/<path>/relay.db').execute('select count(*) from fleets').fetchone()[0])"`.
   - Nodes are all there: `docker compose exec headscale headscale nodes list -o json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'` equals the same count read from the archive's `db.sqlite` (`select count(*) from nodes`).
   - Nodes come back: on `/admin` the "online" chips rise within minutes as boxes resolve the new address; a box that was online before is online again within 15 minutes.
   - Sharing: `dig +short <name>.<SHARE_DOMAIN> @<new address>` answers the new address, and one shared app opens from outside.
   - A master's Fleet page lists its boxes online (ask its owner, or use your own fleet).
9. **Stop the clock** and write the line below.

| Date | Drill or real | Archive age | Until `/` answers 200 | Until every node online | Notes |
|---|---|---|---|---|---|
| | | | | | |

## 3. Outside probe

`scripts/probe.sh <host> [webhook]` asks `https://<host>/` and nothing else: the relay counts unknown paths and failed sign-ins against the caller (automatic bans, `/admin` throttle), so a probe must never ask another path. It refuses anything but a bare host name. It tries three times, a minute apart, before it alerts, so a deploy or a reboot (10 to 60 s) does not page anyone.

Two ways to run it:

- **GitHub Actions** (`.github/workflows/probe.yml`, every 15 minutes): set the repository variable `RELAY_PROBE_HOST` (the relay's name) to turn it on, and the secret `RELAY_PROBE_WEBHOOK` (a Discord or Slack incoming webhook) for the alert. Without the webhook a failed run is the alert: GitHub mails it to whoever last edited the schedule. Limits: GitHub may delay scheduled runs by several minutes, and **turns scheduled workflows off after 60 days without activity in the repository** (it mails a warning first); while down, each run alerts again.
- **cron on another machine** (a home box, not the relay itself): `*/5 * * * * /path/probe.sh relay.example.org https://hooks.example/…`.

## 4. Deploys

Two ways; pick one and keep to it.

**By hand on a tag (recommended for one relay with a few fleets).** Once: remove the `watchtower` service from your Compose override (`docker compose <-f options> up -d --remove-orphans` removes its container), and pin every image of `compose.image.yaml` to a tag (`ghcr.io/recasaos/recasaos-relay-enrolment:vX.Y.Z`, the same for `-share` and `-derper`), never `latest`: with `latest`, a checkout pins nothing and a rollback by checkout leaves the new image running. Then, for each release, after its run is green:

```
git fetch --tags && git checkout vX.Y.Z
# set vX.Y.Z on the three images of compose.image.yaml
docker compose <-f options> pull
docker compose <-f options> up -d
docker ps -a                       # every container Up, none left in "Created"
```

Compose does not notice a changed bind-mounted file: when a release changes `Caddyfile` (or its notes ask you to change your `Caddyfile.tls*`), apply that and `docker compose <-f options> restart front`, and follow that release's steps in self-hosting.md section 6. Then the probe (or `curl` on `/`), and `/admin/journal` showing `front` lines. A rollback is the same with the previous tag. A recreate cuts the relay 10 to 35 s. Why: the images watchtower follows (`share`, `enrolment`) are this repository's own, so all it ever does is ship a tag within a minute, unseen; `front` and every Compose change need a hand deploy anyway; and a hand deploy in the minute after a tag collides with watchtower's own swap (seen once: containers left in "Created", about 110 s down instead of about 35 s).

**Keep watchtower.** Then never run `compose pull` or `up -d` in the minute after a tag: wait until watchtower has swapped `share` and `enrolment` (`docker inspect` their `org.opencontainers.image.version` label), then `git checkout` the tag and `up -d` only for what the Compose files changed, or `docker stop` watchtower before and start it after. Finish with `docker ps -a`.
