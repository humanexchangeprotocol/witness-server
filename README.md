# HEP Witness Server

A small Node.js service that records cooperative-act attestations and relays encrypted messages between exchanging parties for the Human Exchange Protocol. Attestation only. Does not host the app, does not see message contents, does not store identity.

For details on what HEP is, see [humanexchangeprotocol.org](https://humanexchangeprotocol.org).

This README covers running a witness in three settings: on a local network only, on the public internet via an opened router port, and on the public internet behind a reverse proxy. All three settings use the same software and the same operator path; only the network shape differs.

A witness is identified by its Ed25519 public key, generated on first run and persisted in `server_key.json`. Domain names are not required and not part of the trust model. The key file is the witness's permanent identity.

---

## Hardware and software

- Raspberry Pi 3B+ or newer with 1 GB RAM, or any Linux / macOS / Windows machine
- Node.js 20.x or later
- Persistent network connection
- Roughly 200 MB RAM in normal operation, modest disk

The witness is pure JavaScript with no native dependencies, so it runs on ARM (Pi) and x86 alike without recompilation.

---

## Quick start

```bash
git clone https://github.com/humanexchangeprotocol/witness-server.git
cd witness-server
npm install
node server.js
```

The witness listens on port 3141. Configurable via the `HCP_PORT` environment variable.

On first run, the witness generates an Ed25519 signing key (`server_key.json`) and a SQLite database (`witness.db`) in the working directory. The signing key is the witness's permanent identity; back it up. The next section covers why and how.

Confirm the server is responding:

```bash
curl http://localhost:3141/status
```

You should see a JSON response with `version`, uptime, peer count, and a `server_pubkey` field. The `server_pubkey` is the 64-character hex form of the witness's public key. This identifier never changes for the life of this `server_key.json` file.

---

## Back up `server_key.json`

The signing key file is the witness's identity. Treat it the way you would treat the private key for an SSH server you operate.

- **If `server_key.json` leaks**, anyone who holds it can sign arbitrary statements as your witness. Treat that as a compromise: stop the witness, generate a new key, retire the old pubkey from any seed lists. There is no in-band revocation; loss of secrecy means loss of the identity.
- **If `server_key.json` is deleted or lost**, the next start generates a new keypair. Your previous pubkey is permanently gone. Any users who knew your old pubkey now have no way to reach you under that identity; your witness becomes a brand-new witness from their perspective. There is no recovery procedure, by design.

Back the file up at install time and after any operational change that could touch it. A copy on encrypted external media or a password manager attachment is sufficient. Do not commit it to git; the `.gitignore` already excludes it.

The same applies to `witness.db` (the attestation database) and `server_state.json` (the sequence counter for signed broadcasts). These three files together represent the witness's accumulated state. The repo's `.gitignore` excludes all three.

---

## Step-by-step install on Raspberry Pi OS

Before you buy or set up anything: a Pi at home is only useful as a witness if your home connection has a real public address of its own and you can forward ports on your router. Connections behind CGNAT (common on mobile, 5G home and some fiber plans) cannot be reached from outside. Check first; see "Becoming reachable" and Option A below, or the Host a server page on humanexchangeprotocol.org. If your connection fails that check, a small rented VPS is the path.

This walks through a clean install on Raspberry Pi OS Bookworm. The same commands work on Ubuntu, Debian, and other Debian-derived systems. On non-Debian Linux, substitute your package manager for `apt`.

If your Pi has both wired and wireless options available, ethernet is the more reliable first-boot path. Pi Imager's wifi customization has been observed to silently fail to apply on some installs; ethernet has been reliable on the same hardware. Once the Pi is running and reachable, wifi can be configured directly on the device.

### 1. Update the system

```bash
sudo apt update
sudo apt upgrade -y
```

### 2. Install Node.js 20

The Node version in Raspberry Pi OS's default repositories is too old. Use the official NodeSource installer:

```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
```

Verify:

```bash
node --version
```

You should see `v20.x.x`.

### 3. Install git (if not already present)

```bash
sudo apt install -y git
```

### 4. Clone, install dependencies, run

```bash
cd ~
git clone https://github.com/humanexchangeprotocol/witness-server.git
cd witness-server
npm install
node server.js
```

You should see output similar to:

```
[keys] Generated new server keypair
[keys] Public key: a1b2c3...
[db] Created new database
[db] Tables ready. Witnessed mints in DB: 0
[server] Listening on port 3141
[server] Endpoints:
         POST /witness     submit mint for attestation
         POST /ping        proof-of-human heartbeat attestation
         ...
```

Note your public key. From another device on the same network, you can reach the witness at `http://<pi-local-ip>:3141/status`.

In this basic mode, the witness runs only while the terminal is open. Closing the terminal kills it. The next section sets it up to run continuously.

---

## Run as a service (so it survives reboots)

This step uses systemd, the standard service manager on Raspberry Pi OS and most modern Linux. After this, the witness starts at boot, restarts if it crashes, and keeps running when you log out.

Create the service file:

```bash
sudo nano /etc/systemd/system/hep-witness.service
```

Paste this in. Adjust `User=` and `WorkingDirectory=` to match your username and the path you cloned to. On a default Raspberry Pi OS install where the user is `pi`, no changes needed:

```ini
[Unit]
Description=HEP Witness Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=pi
WorkingDirectory=/home/pi/witness-server
ExecStart=/usr/bin/node server.js
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Save (`Ctrl+O`, Enter) and exit (`Ctrl+X`).

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable hep-witness
sudo systemctl start hep-witness
```

Verify:

```bash
sudo systemctl status hep-witness
curl http://localhost:3141/status
```

Tail the live log:

```bash
sudo journalctl -u hep-witness -f
```

Press `Ctrl+C` to stop tailing (this does not stop the server). To stop or restart the service:

```bash
sudo systemctl stop hep-witness
sudo systemctl restart hep-witness
```

To remove the service entirely (leaving the witness files in place so you can run it manually again later):

```bash
sudo systemctl stop hep-witness
sudo systemctl disable hep-witness
sudo rm /etc/systemd/system/hep-witness.service
sudo systemctl daemon-reload
```

To remove the witness fully, also delete `~/witness-server`. Back up `server_key.json` first if you might run a witness again later under the same identity.

---

## Operator hygiene

A few rules that keep upgrades and diagnostics predictable.

**Never hand-edit `server.js` or `package.json` in your install directory.** The working tree must stay clean. If `git status` ever shows modified or untracked changes inside the witness directory, the next `git pull` either fails or merges unpredictably, and a future upgrade will silently include or break your hand-edit. To change behavior, use environment variables (see below). To change code, fork the repo, push your change there, and have your install track your fork; that keeps the working tree consistent with its origin.

**Backups stay outside the working tree.** When upgrading, put backup files in a sibling directory (for example `/opt/hep-witness.backup-2026-05-13/`) rather than inside the install directory. Backup files like `server.js.pre-2.5.0` accumulating inside the install directory clutter `git status` and create the same drift problem as hand-edits.

**Inspect, do not modify, while the witness is running.** `cat`, `tail -f`, `journalctl`, `/status`, and `/peers` are all safe against a running witness. Stop the witness (`sudo systemctl stop hep-witness`) before any procedure that changes files in the working tree.

---

## Upgrade path

The witness upgrades by replacing the source code while preserving the three state files (`server_key.json`, `witness.db`, `server_state.json`). The pubkey-as-identity property is the property that lets upgrades happen without re-bootstrapping anything else on the network.

### Standard upgrade (your install is a git checkout)

```bash
sudo systemctl stop hep-witness
cd ~/witness-server
git pull
npm install
sudo systemctl start hep-witness
sudo journalctl -u hep-witness -n 20 --no-pager
```

The state files live outside the git working tree (protected by `.gitignore`), so `git pull` cannot disturb them. The boot log should show the same `[keys] Loaded existing server keypair` and `[keys] Public key:` lines as before, with the same pubkey.

### Clone-and-swap upgrade (your install is not a git checkout)

If an older install was put in place by hand-copying files rather than cloning the repo, use this pattern. It is also the safer pattern for any upgrade that worries you.

```bash
sudo systemctl stop hep-witness
cd /path/to/parent
git clone https://github.com/humanexchangeprotocol/witness-server.git witness-server-new
cp witness-server/server_key.json witness-server-new/
cp witness-server/witness.db witness-server-new/
cp witness-server/server_state.json witness-server-new/ 2>/dev/null || true
cd witness-server-new
npm install
cd ..
mv witness-server witness-server.backup-$(date +%F)
mv witness-server-new witness-server
sudo systemctl start hep-witness
sudo journalctl -u hep-witness -n 20 --no-pager
```

Adjust paths to match your install. The backup directory can be deleted after a few days of healthy operation on the new install.

---

## Public-internet operation

Local-network operation is fully supported and is the default. This section covers what changes when you want users outside your local network to reach the witness.

The witness is identified by its public key, not by a domain name. The name is not part of the trust model, but phones can only reach a witness that has one (see below).

### What phones need: a name with a certificate

The HEP app is a web page served over HTTPS, and a browser on an HTTPS page will only call addresses that are also HTTPS. So for phones to reach your witness, it must answer at `https://<a name>` on port 443 with a valid certificate. A bare IP, or any other port, works for other witnesses but not for phones.

Tell the witness the name it is reachable at, and it will announce that name in signed gossip:

```
HCP_PUBLIC_IP=yourname.duckdns.org
HCP_PUBLIC_PORT=443
HCP_URL=https://yourname.duckdns.org
```

`HCP_PUBLIC_IP` takes a name, not only an IP; the setting kept its old label. With port 443 the network describes you as `https://yourname.duckdns.org`.

### Option A: opened router port with a free name

Open port 443 on your home router and forward it to the machine running the witness. Get a free dynamic DNS name (duckdns.org works) so the name follows your home IP. Then put a small TLS front in front of the witness on that machine: Caddy gets and renews a Let's Encrypt certificate for the name by itself, and proxies to `127.0.0.1:3141`. Test by opening `https://yourname.duckdns.org/status` from a phone on cellular data (not your home wifi). If the page shows your `server_pubkey`, phones can reach you.

### Option B: reverse proxy with TLS (for operators who already run a web server)

If you already operate a domain and a web server, you can put the witness behind nginx (or any reverse proxy) and serve it over HTTPS. The IONOS production witness at `witness.thesitefit.com` follows this pattern.

Sketch:

- The witness listens on `localhost:3141` (no public binding).
- nginx terminates TLS on 443 and proxies to `http://127.0.0.1:3141`.
- The TLS certificate comes from Let's Encrypt or equivalent.

Configuration of nginx and TLS is outside the scope of this README; both are standard topics with extensive documentation elsewhere. The witness side requires no additional configuration for this option.

Note that the domain in this case is a convenience for clients, not part of the trust model. The witness's pubkey is what clients verify against. Two witnesses behind the same domain at different times would be two different witnesses.

### Becoming reachable to users in the wild

Phones trust the witnesses in the app's seed list (`HEP_SEEDS`) and any a person adds by hand. Since app v2.142.0 a phone can also learn your witness through gossip:

1. Set `HCP_SEEDS` to one or more network witnesses (for example `https://witness.thesitefit.com`). Your witness announces itself to them with a signed message, they check it can be reached at the name you announced, and they list you in their signed peer list. A fresh witness does this in about half a minute: its first announce goes out before it knows their keys, and a signed follow-up goes out 30 seconds later.
2. When someone who trusts your witness starts an exchange on it, the code they show begins with your witness's street (two letters drawn from your public key).
3. A stranger's phone that does not know that street asks the witnesses it trusts for their signed peer lists, checks each signature, finds your street, and confirms your key at `/status` before joining.

What a learned witness may do: carry exchanges. It is not added to the stranger's trust set and it never attests the record (attestation goes to a witness the phone trusts). Every check that protects an exchange from a hostile witness still applies to it. From app v2.143.0 a phone also saves a few learned witnesses as carriers, so it can still start and join exchanges if the witnesses it trusts are taken down.

Flood limits (witness v2.14.0): a witness lists at most 256 peers and at most 3 from the same owner (one registrable domain name; a free name service such as DuckDNS counts as one owner with 16 places; a bare IP is its own owner). Running many witnesses under one name does not earn more places. Phones apply similar limits to their own saved list. If your witness is refused with "peer limit reached", the seed already lists as many witnesses from your domain or name service as it allows.

Getting into the seed list itself is not self-service yet. If you have stood up a witness and want to be considered, open an issue on this repo with your pubkey and a brief description of your hosting setup.

---

## Witness as good guest on a shared machine

Most witness operators will run the witness on a machine they also use for other things, not on a dedicated witness box. The witness is built to be a good guest on a shared host.

- **Resource footprint.** Roughly 200 MB RAM steady-state, modest disk (the database grows slowly), one TCP port. No background CPU when idle.
- **No conflict with other services on the same machine** unless something else is bound to port 3141. Configurable via `HCP_PORT` if there is a collision.
- **Stop and start without uninstalling.** `sudo systemctl stop hep-witness` halts the witness without removing it. Restart with `sudo systemctl start hep-witness`. State files persist across stops and starts.
- **Survives reboots** once the systemd unit is enabled. Survives crashes (the unit restarts the witness automatically).
- **Removable without residue.** See the systemd section above for full uninstall steps.

If you take the machine down for maintenance, you can leave the witness's port forwarding rule in place; clients will fail to connect during the outage and rotate to other witnesses if they have any seeded.

You do not need to run a 24/7 server to be useful. HEP is designed to be offline-first; witnesses are an enhancement, not a requirement. A network of imperfect hosts whose collective availability is high serves the protocol better than a few perfect ones. If your machine reboots once a week, sleeps overnight, or goes offline when you travel, that is fine. Honest participation matters more than uptime.

---

## Environment variables

All env vars are optional. The witness runs with reasonable defaults.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HCP_PORT` | `3141` | TCP port the witness listens on. |
| `HCP_DB` | `./witness.db` | Path to the SQLite database file. |
| `HCP_KEY` | `./server_key.json` | Path to the signing key file. |
| `HCP_STATE` | `./server_state.json` | Path to the sequence counter file. |
| `HCP_PUBLIC_IP` | (unset) | Public name (or IP) this witness announces itself at in signed gossip. For phones to reach you it must be a name with a certificate, with `HCP_PUBLIC_PORT=443`. |
| `HCP_PUBLIC_PORT` | falls back to `HCP_PORT` | Public port this witness announces. Set if external port and internal port differ. |
| `HCP_URL` | (unset) | Legacy public URL announcement field. Used by older clients. Optional. |
| `HCP_SEEDS` | (empty) | Comma-separated list of seed peer URLs to attempt at startup. Used by witnesses that want to join an existing peer network. |
| `HCP_PEER_MAX` | `256` | Most peers this witness keeps. New peers are refused once it is full; known peers always refresh. |
| `HCP_PEER_PER_OWNER` | `3` | Most peers kept from one owner (registrable domain name, or one IP). |
| `HCP_PEER_PER_FREE` | `16` | Most peers kept from one free name service (DuckDNS and similar), which counts as a single owner. |
| `HCP_PROBE_DISABLED` | (unset) | When set to `1`, skips the inbound-reachability self-check on startup. Useful when running behind a reverse proxy where the self-check cannot reach the public endpoint. |
| `HCP_HEARTBEAT_INTERVAL_MS` | `900000` (15 min) | Override the heartbeat interval. Mainly for tests. |
| `HCP_DEBUG` | (unset) | When set to `1`, registers a `POST /debug/heartbeat` endpoint for testing. Off in production. |
| `HEP_SESSION_AUTOCANCEL` | (unset) | When set to `1`, an exchange session ends for both people once one of them has been silent for 60 seconds. Off by default: the witness reports presence and logs "Would cancel" lines but does not end anything on its own. |

The `HCP_` prefix is historical (the project was previously named Human Credit Protocol). The variable names are retained to avoid breaking existing operator scripts.

---

## Endpoints

The witness exposes the following HTTP endpoints. Full payload shapes are in the protocol spec at humanexchangeprotocol.org.

| Endpoint | Purpose |
| --- | --- |
| `GET /status` | Health check. Returns version, pubkey, uptime, peer count and retention. No activity counts. |
| `GET /stats` | Version, uptime and peer count. No activity counts. |
| `POST /witness` | Attest a mint hash. Kept six hours so a retry gets the same answer. |
| `POST /ping/challenge` | Get a 60-second challenge for a ping. |
| `POST /ping` | Heartbeat attestation. Signs the hash of the chain's latest record in; stores nothing. |
| `PUT /relay/:id` | Deposit a settlement payload for a counterparty to retrieve. |
| `GET /relay/:id` | Retrieve a deposited settlement. |
| `POST /session/join` | Join an exchange session by code, with a fresh session key or (since 2.12.0) a commitment to one. |
| `POST /session/reveal` | Reveal the session key behind a commitment, accepted only once the other side has joined. |
| `GET /session/:code` | Poll session state. |
| `POST /session/:code/thread` | Push a sealed snapshot to the session. Plaintext is refused. |
| `POST /session/:code/propose` | Submit a sealed proposal. An unsealed one is refused. |
| `POST /session/:code/confirm` | Confirm a proposal in a session. |
| `POST /session/:code/cancel` | End the session for both people. Nothing is recorded. |
| `POST /pipe`, `POST /pipe/:code/redeem`, `POST /pipe/:code/owner`, `POST /pipe/:code/close` | Invite pipes: introduce two session codes through a QR. No names. |
| `POST /announce` | Register this witness or a peer in the gossip network. Signed-mode variant carries an Ed25519 signature. |
| `GET /peers` | List active peer witnesses. `?signed=1` returns the list inside a signed envelope. |
| `POST /update` | Signed self-update broadcast. Used by peers to push current endpoint info. |

The signed-mode endpoints (`POST /announce` signed variant, `GET /peers?signed=1`, `POST /update`) are part of the cryptographic-identity protocol. Clients verify the returned signatures against pubkeys they already trust.

## What a witness holds

A witness is a notary of two sealed packets. Anyone can run one, so the design assumes a hostile operator and gives it nothing about the people using it. Every endpoint has an allowlist of the fields it accepts; anything else is dropped before it reaches a row or a log. What a witness may hold in clear is fixed: session codes, chain fingerprints, public keys (including per-session keys and a hash commitment to one), the act hash and signatures, the encrypted packets, timestamps, and, from v2.15.0, close boxes (a box code derived by the two phones from values the witness never sees, one sealed blob, a time; in memory only, fifteen minutes, so a phone can finish an exchange on a backup witness when the first one stops delivering). From v2.16.0 an uncapped invite pipe (a room, for a group exchange) may carry a four-letter room code, a session code by another name, so it can be found by a code a person types; it finds the room for at most two hours and only until the room is closed. A witness can see that one fingerprint opened a room and which fingerprints joined it, as it could for any invite pipe; it sees no names, no terms and not who was left out. Sessions are kept two hours, invite pipes 24 hours, witnessed mint hashes six hours, ping challenges 60 seconds. There is no presence lookup, no ping log and no activity statistics.

Upgrading from 2.9.0 or earlier rebuilds the database on first start: readable fields an older version kept are removed and the file is compacted. Any backup taken before the upgrade still holds those fields; delete it once the new version checks out.

---

## Troubleshooting

**`npm install` fails with permission errors.** You may have run an earlier command with `sudo` and ended up with files owned by root. Fix ownership: `sudo chown -R $(whoami):$(whoami) ~/witness-server`.

**`Error: EADDRINUSE :::3141`.** Something else is on port 3141. Find and stop it, or use a different port: `HCP_PORT=4242 node server.js`.

**`/status` returns nothing or connection refused.** The server is not running. Check `sudo systemctl status hep-witness` if you set up the service, or look at the terminal where you ran `node server.js`.

**The Pi's local IP keeps changing.** Set a DHCP reservation in your router admin so the Pi gets the same local IP every time.

**Fresh Pi boots but does not appear on the network after a Pi Imager wifi customization.** Observed on at least one install. Workaround: boot via ethernet, then configure wifi directly on the device (`sudo raspi-config` or `nmcli`). Investigation is ongoing; if you have hit this, an issue with your Pi model, OS image, and gateway brand is welcome.

**Witness boots with a new pubkey when I expected the old one.** Something happened to `server_key.json`. Stop the witness immediately. Check whether you have a backup of the original key file. If not, the previous identity is gone; you are now running a new witness. Restore the backup over the new file (with the witness stopped), then start the witness and confirm via `/status` that the original pubkey is back.

**After an upgrade, `/status` returns 502 or the witness will not start.** Check `sudo journalctl -u hep-witness -n 50 --no-pager`. The most common cause is a missed `npm install` after a `git pull` introduced a new dependency.

---

## Where to get help

- Issues: [github.com/humanexchangeprotocol/witness-server/issues](https://github.com/humanexchangeprotocol/witness-server/issues)
- Project home: [humanexchangeprotocol.org](https://humanexchangeprotocol.org)

---

## License

MIT. See LICENSE.
