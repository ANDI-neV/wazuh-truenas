<img src="assets/icon.svg" width="64" height="64" alt="">

# Wazuh agent for TrueNAS SCALE

Connects a TrueNAS SCALE machine to a Wazuh 5 server, without syslog. It is the
official Wazuh agent image with a configuration for TrueNAS and a small script
that reads the TrueNAS API.

Needs TrueNAS 25.04 or newer. Tested on TrueNAS 25.10.5.

## Install

1. **Wazuh:** create an enrollment token. It already contains the server's address.
2. **TrueNAS:** under *Credentials > Users*, add a user with *TrueNAS Access* and the
   role *Readonly Admin*, then add an API key for that user.
3. **TrueNAS:** install the app, either [with the form](#with-the-form) or
   [with YAML](#with-yaml). YAML is less typing and collects a little more.
4. **Wazuh, once per server:** [add the TrueNAS integration](#add-the-truenas-integration-to-wazuh).

The agent appears in Wazuh as `truenas`. The token is only used for the first
connection, so it may expire afterwards.

### With YAML

Go to *Apps > Discover Apps > ⋮ > Install via YAML*, paste
[`compose.yaml`](compose.yaml), and fill in the token and the key.

### With the form

Go to *Apps > Discover Apps > Custom App* and fill in these fields. Leave the others
as they are.

| Field | Value |
| --- | --- |
| Application Name | `wazuh` |
| Repository | `ghcr.io/andi-nev/wazuh-truenas` |
| Tag | `5.0.0` |
| Environment Variables | `WAZUH_ENROLLMENT_TOKEN` and `TRUENAS_API_KEY` |
| Restart Policy | Unless Stopped |
| Host Network | on |

Then add four entries under *Storage*:

| Type | Mount Path | Host Path | Read Only |
| --- | --- | --- | --- |
| ixVolume, with the dataset name `data` | `/var/ossec/etc` | | off |
| Host Path | `/host/etc` | `/etc` | on |
| Host Path | `/host/usr/lib/os-release` | `/usr/lib/os-release` | on |
| Host Path | `/host/var/lib/dpkg` | `/var/lib/dpkg` | on |

The form refuses `/var/log`, so let TrueNAS send its system log to the app instead:
under *System > Advanced Settings > Syslog > Configure*, add the syslog server
`127.0.0.1:5140` with the transport *UDP*. This stays inside the NAS. Leave *Include
Audit Logs* off, because the app already reads the audit log.

Compared with YAML, the form cannot collect app logs, the list of running processes,
sudo commands and the kernel audit. On TrueNAS 25.10, requests to the web interface are
missing too. TrueNAS's form does not allow the folders and the setting they need.

### Add the TrueNAS integration to Wazuh

Wazuh drops messages it has no decoder for, and it has none for TrueNAS's audit log and
alerts. The installer adds what is missing through Wazuh's own API: an integration
called `truenas` with one decoder and three rules, and a detector that evaluates the
rules. You can see and delete them in the dashboard. It installs no software, and
running it again only adds what is missing. Without this step, everything else works.

**If Wazuh runs in Docker**, run this on the Docker host:

```sh
docker run --rm -it --network container:single-node-wazuh.indexer \
  --entrypoint /wazuh/install.py ghcr.io/andi-nev/wazuh-truenas:5.0.0
```

It asks for the password of the Wazuh user `admin`. `single-node-wazuh.indexer` is the
indexer's container in Wazuh's single-node setup; `docker ps` shows the name if yours
differs. The command borrows that container's network, so no port has to be opened.

**If Wazuh is installed from packages**, run this on the indexer's machine:

```sh
git clone https://github.com/andi-nev/wazuh-truenas
python3 wazuh-truenas/image/wazuh/install.py
```

To run it on another machine, add the indexer's address, such as
`https://wazuh.example.com:9200`, and put `WAZUH_CA=/path/to/root-ca.pem` in front of
`python3`, so that the script can verify the server.

**Updating Wazuh** within 5.x keeps the integration, because it is stored with Wazuh's
other data. In Docker, never add `-v` to `docker compose down`: that deletes all of
Wazuh's data. To check after an update, run the installer again. It reports that both
parts are already installed, or adds what is missing.

## What Wazuh gets

| Wazuh feature | Works | Source |
| --- | --- | --- |
| Logins, SSH, services | yes | `/var/log`, or TrueNAS's syslog setting |
| Kernel audit, sudo commands | YAML only | `/var/log/audit/audit.log` |
| TrueNAS web interface and API: logins, changes to users, shares, apps, settings | yes, after step 4 | TrueNAS API |
| SMB logins and file access | yes, after step 4, for shares with auditing turned on | TrueNAS API |
| TrueNAS alerts, such as a degraded pool | yes, after step 4 | TrueNAS API |
| Requests to the web interface | YAML only on TrueNAS 25.10 | nginx log |
| App logs | YAML only | Docker's log files |
| File integrity | yes, for `/etc` | read-only mount |
| Inventory: packages, OS, hardware, network, ports | yes | read-only mounts, host network |
| Inventory: processes | YAML only | host processes |
| Vulnerabilities of TrueNAS itself | yes | Wazuh compares the package inventory |
| Vulnerabilities of apps | yes, as events | [Trivy](https://trivy.dev) scans each app's image daily |
| Inventory: users, groups, services | no | The agent would report its own container. Changes to users and groups are in the audit log. |
| Configuration assessment (SCA) | no | Wazuh has no TrueNAS policy, and the Debian one would check the container. |
| Rootkit check | no | Would check the container. |
| Active response: lock an account | yes, if you allow it, with limits | TrueNAS API, see [below](#locking-accounts) |
| Active response: block an IP address | no | TrueNAS has no firewall setting for it. |
| Remote agent upgrade | no | Update the app instead. |

**App logs** reach Wazuh as they are, but Wazuh only keeps lines it understands.
Apache-style access logs work right away. For apps such as nginx, PostgreSQL,
MySQL or Redis, turn on the matching integration in Wazuh.

**App vulnerabilities** appear among the events and findings, not in the
Vulnerability Detection inventory, which only covers the machine's own packages.
Each vulnerability is reported once per image, with all
packages it affects. The package description names the app's image. Images from private registries and
images built on the NAS are skipped, and the app's log says so.

## Settings

| Variable | Default | |
| --- | --- | --- |
| `WAZUH_ENROLLMENT_TOKEN` | | required |
| `TRUENAS_API_KEY` | | without it: no audit log, alerts or app vulnerabilities |
| `WAZUH_AGENT_NAME` | `truenas` | name in Wazuh |
| `TRUENAS_URL` | `wss://127.0.0.1/api/current` | change it if the web interface uses another HTTPS port or address. Must be this NAS, because its certificate is not verified. |
| `TRIVY_SEVERITY` | `HIGH,CRITICAL` | app vulnerabilities to report |
| `TRIVY_IGNORE_UNFIXED` | `true` | `false` also reports those without a fix |

## Locking accounts

Wazuh can lock a TrueNAS account when it detects an attack, and unlock it after a
while. This is off until you do two things:

- **TrueNAS:** give the user of the API key the role *Account Write*. Add a group under
  *Credentials > Groups*, connect it to the role under *Credentials > Groups >
  Privileges > Add*, and add the user to the group. Without the role, Wazuh's request
  fails and nothing happens.
- **Wazuh:** create an active response of the type *stateful* with the executable
  `disable-account` under *Explore > Active Responses*, and a monitor that triggers it.

It locks the user named in the event, but never `root`, nor the only administrator who
can log in. An account that was already locked stays locked. Stopping the app unlocks
the accounts it has locked. If TrueNAS crashes or cannot be reached at that moment,
unlock them under *Credentials > Users*.

Know the limits before you rely on it:

- A lock only stops new logins with a password. Sessions that are already open, SSH keys
  and API keys keep working.
- If failed logins trigger it, anyone who knows a user name can lock that user out.
- A key with *Account Write* can change passwords, so whoever controls the container or
  your Wazuh server gains power over the NAS's accounts.

## Good to know

- The container runs as root, sees the NAS's processes, and can read its `/etc` and
  logs. All mounts are read-only, and it does not get the Docker socket.
- Wazuh shows the NAS as Debian 12, because TrueNAS is built on Debian. The list of its
  vulnerabilities is long, and only TrueNAS updates can shorten it. Wazuh counts a
  vulnerability once for every package it affects, and Debian splits many programs into
  several packages. Hiding some of them would make the inventory wrong.
- Listening ports appear without the program behind them. Reading that would need
  a permission that amounts to full control of the NAS.
- App logs are sent to your Wazuh server. If an app logs secrets, they go there too.
- The vulnerability database needs about 2 GB of disk, and another 1.6 GB if an app
  contains Java. The download is 160 MB a day, and 1 GB every three days for Java.
- While the Wazuh server is unreachable, the script waits, and sends the audit entries
  of that time afterwards. What happens in the first minute of an outage can get lost.
- A stopped app still counts as installed, so its vulnerabilities stay listed until you
  delete the app.
- To enroll again, for example with another Wazuh server, delete the app with its
  volumes and install it again.

## Image size

About 360 MB on disk and 130 MB to download: 142 MB is Wazuh's official agent image,
177 MB is Trivy, and 40 MB is Python. The agent is not available for Alpine Linux, and
rebuilding it on a small Debian image would save about 25 MB, but this project would then
have to maintain the enrollment and startup scripts that Wazuh maintains now.

## Development

`image/` is the image, `image/wazuh/` is what the installer adds to Wazuh, and
`test/mock_truenas.py` imitates the TrueNAS API for trying the image without a NAS.

```sh
docker build -t ghcr.io/andi-nev/wazuh-truenas:5.0.0 image
docker run --rm -v "$PWD/test:/test:ro" --entrypoint python3 \
  ghcr.io/andi-nev/wazuh-truenas:5.0.0 /test/test_collector.py
```

`collector.py` gives TrueNAS events the field and action names that Wazuh's own rules
look for. The decoder only copies them, so a new event type needs a new image but no
change in Wazuh.

GitHub builds and tests every change. To publish, push a tag: `v5.0.0` publishes the
image `5.0.0`, and `v5.0.0-2` publishes a later fix as both `5.0.0-2` and `5.0.0`, so
TrueNAS offers it as an update. The first part is the version of the Wazuh agent. Keep it
at or below the version of the server, which is also why there is no `latest`.
