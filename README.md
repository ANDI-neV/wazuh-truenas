<img src="assets/icon.svg" width="64" height="64" alt="">

# Wazuh agent for TrueNAS SCALE

Connects a TrueNAS SCALE machine to a Wazuh 5 server, without syslog. It is the
official Wazuh agent image with a configuration for TrueNAS and a small script
that reads the TrueNAS API.

Needs TrueNAS 25.04 or newer.

## Install

1. **Wazuh:** create an enrollment token. It already contains the server's address.
2. **TrueNAS:** under *Credentials > Users*, add a user with *TrueNAS Access* and the
   role *Readonly Admin*, then add an API key for that user.
3. **TrueNAS:** go to *Apps > Discover Apps > ⋮ > Install via YAML*, paste
   [`compose.yaml`](compose.yaml), and fill in the token and the key.
4. **Wazuh, once per server:** teach it to read TrueNAS's audit log and alerts. On a
   machine that reaches the Wazuh indexer, run

   ```sh
   git clone https://github.com/andi-nev/wazuh-truenas
   python3 wazuh-truenas/wazuh/install.py https://127.0.0.1:9200
   ```

   Without this step, Wazuh silently drops those two. Everything else works.

The agent appears in Wazuh as `truenas`. The token is only used for the first
connection, so it may expire afterwards.

## What Wazuh gets

| Wazuh feature | Works | Source |
| --- | --- | --- |
| Logins, SSH, services | yes | `/var/log/auth.log` and `/var/log/syslog` |
| Kernel audit, sudo commands | yes | `/var/log/audit/audit.log` |
| TrueNAS web interface and API: logins, changes to users, shares, apps, settings | yes, after step 4 | TrueNAS API |
| SMB logins and file access | yes, after step 4, for shares with auditing turned on | TrueNAS API |
| TrueNAS alerts, such as a degraded pool | yes, after step 4 | TrueNAS API |
| Requests to the web interface | yes | nginx log |
| App logs | yes | Docker's log files |
| File integrity | yes, for `/etc` | read-only mount |
| Inventory: packages, OS, hardware, network, ports, processes | yes | read-only mounts, host network and processes |
| Vulnerabilities of TrueNAS itself | yes | Wazuh compares the package inventory |
| Vulnerabilities of apps | yes, as events | [Trivy](https://trivy.dev) scans each app's image daily |
| Inventory: users, groups, services | no | The agent would report its own container. Changes to users and groups are in the audit log. |
| Configuration assessment (SCA) | no | Wazuh has no TrueNAS policy, and the Debian one would check the container. |
| Rootkit check | no | Would check the container. |
| Active response: lock an account | yes, if you allow it | TrueNAS API, see [below](#locking-accounts) |
| Active response: block an IP address | no | TrueNAS has no firewall setting for it. |
| Remote agent upgrade | no | Update the app instead. |

**App logs** reach Wazuh as they are, but Wazuh only keeps lines it understands.
Apache-style access logs work right away. For apps such as nginx, PostgreSQL,
MySQL or Redis, turn on the matching integration in Wazuh.

**App vulnerabilities** appear among the events and findings, not in the
Vulnerability Detection inventory, which only covers the machine's own packages.
The package description names the app's image. Images from private registries and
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
while. Two things turn this on:

- **TrueNAS:** the user of the API key needs the role *Account Write* in addition to
  *Readonly Admin*. With the read-only key, Wazuh's request fails and nothing happens.
- **Wazuh:** create an active response with the executable `disable-account` under
  *Explore > Active Responses*, and a monitor that triggers it.

It locks the user named in the event. `root` is never locked, and TrueNAS refuses to
lock the last administrator. Connections that are already open stay open.

Choose the trigger with care. If failed logins trigger it, anyone who knows a user name
can lock that user out. And a key with *Account Write* can change passwords, so whoever
controls the container or your Wazuh server gains power over the NAS's accounts.

## Good to know

- The container runs as root, sees the NAS's processes, and can read its `/etc` and
  logs. All mounts are read-only, and it does not get the Docker socket.
- Listening ports appear without the program behind them. Reading that would need
  a permission that amounts to full control of the NAS.
- App logs are sent to your Wazuh server. If an app logs secrets, they go there too.
- The vulnerability database needs about 2 GB of disk, and another 1.6 GB if an app
  contains Java. The download is 160 MB a day, and 1 GB every three days for Java.
- To enroll again, for example with another Wazuh server, delete the app with its
  volumes and install it again.

## Development

`image/` is the image, `wazuh/` is what `install.py` adds to Wazuh, and
`test/mock_truenas.py` imitates the TrueNAS API.

```sh
docker build -t ghcr.io/andi-nev/wazuh-truenas:5.0.0 image
```

`collector.py` gives TrueNAS events the field and action names that Wazuh's own rules
look for. The decoder only copies them, so a new event type needs a new image but no
change in Wazuh.

To publish, push a tag such as `v5.0.0`. The version is that of the Wazuh agent.
Keep it at or below the version of the server.
