# ServerSecurityGo

**English** | [Русский](README.ru.md) | [简体中文](README.zh-CN.md)

[![Release](https://img.shields.io/github/v/release/Zagorsky17/ServerSecurityGo)](https://github.com/Zagorsky17/ServerSecurityGo/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Process monitoring and analysis for Linux servers (Ubuntu, Debian). It looks for suspicious processes, signs of malware and unauthorized access. The scanner reads `/proc` and scores every process on a combination of verifiable indicators. It explains each score, keeps a history of changes and shows everything in a web dashboard and a terminal UI. The interface is available in English and Russian (see [Language](#language)).

**The application only observes.** It never kills processes, deletes files or blocks connections. All decisions stay with the administrator.

- A lazygit-style terminal UI: on the server, just type `serversecuritygo`. The web dashboard over an SSH tunnel is optional.
- A single static binary with no dependencies: only the Go standard library, with both interfaces embedded in the binary.
- By default the dashboard is reachable only at `127.0.0.1:8090`.
- Risk levels are `INFO`, `LOW`, `MEDIUM`, `HIGH` and `CRITICAL`. Every level comes with an explanation: which rules fired, with what weight and on which facts.

## Contents

- [Installation from GitHub](#installation-from-github)
- [Terminal UI](#terminal-ui)
- [Web dashboard (optional)](#web-dashboard-optional)
- [Features](#features)
  - [Open ports](#open-ports)
  - [Audit results](#audit-results)
  - [fail2ban](#fail2ban)
  - [Server metrics](#server-metrics)
  - [Network load and signs of a DDoS](#network-load-and-signs-of-a-ddos)
- [Scanner self-checks](#scanner-self-checks)
- [How risk is scored](#how-risk-is-scored)
- [Examples of detected anomalies](#examples-of-detected-anomalies)
- [Detection limitations](#detection-limitations)
- [Where it has been tested](#where-it-has-been-tested)
- [Configuration](#configuration)
- [Language](#language)
- [Remote access](#remote-access)
- [Updating, rollback, removal, logs](#updating-rollback-removal-logs)
- [Console mode and demo](#console-mode-and-demo)
- [Building and testing](#building-and-testing)
- [Project layout](#project-layout)
- [Security](#security)
- [Contributing](#contributing)

## Installation from GitHub

On the server, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/Zagorsky17/ServerSecurityGo/main/scripts/install.sh | bash
```

To install a specific version:

```bash
curl -fsSL https://raw.githubusercontent.com/Zagorsky17/ServerSecurityGo/main/scripts/install.sh | SSG_VERSION=v1.2.2 bash
```

What the installer does:

1. Clones the repository into `/opt/serversecuritygo`. The repository is public, so no deploy key is needed.
2. Builds from source if Go 1.27.5 or later is available. Otherwise it downloads the [release binary](https://github.com/Zagorsky17/ServerSecurityGo/releases) for Linux amd64 or arm64 and checks its SHA-256 against `SHA256SUMS` from the same release before execution. Starting with v1.2.1, installation and updates require no GitHub CLI or GitHub login. The installer does not verify the build signature on the server.
3. Creates `/opt/serversecuritygo/.env` from `.env.example` with permissions `600`.
4. Installs the optional `serversecuritygo.service` without enabling or starting it.
5. Creates the link `/usr/local/bin/serversecuritygo`, so the interface opens with a single command.

If `git` or `curl` is missing, the installer installs it with `apt-get`. It makes no other changes to the system and does not touch other directories in `/opt`.

If v1.2.0 stopped because GitHub CLI was missing, rerun the first command without `SSG_VERSION`. Starting with v1.2.1, the installer can resume from a clean release checkout with an empty `bin` directory. It stops if it finds configuration files, a binary or local changes. For an existing installation, use `/opt/serversecuritygo/scripts/update.sh`.

Where things live:

| What | Where |
|---|---|
| Code and binary | `/opt/serversecuritygo`, `/opt/serversecuritygo/bin/serversecuritygo` |
| Settings | `/opt/serversecuritygo/.env` (mode 600, never committed) |
| Allowlist (optional) | `/opt/serversecuritygo/allowlist.json` |
| History and metrics | `/var/lib/serversecuritygo` (mode 700): `state.json`, `events.jsonl`, `audit-baseline.json`, `metrics.json` |
| Backups | `/var/backups/serversecuritygo` (mode 700) |
| Logs | journald: `journalctl -u serversecuritygo` |
| systemd unit | `/etc/systemd/system/serversecuritygo.service` |
| Launch command | `/usr/local/bin/serversecuritygo` (link to the binary) |
| Terminal UI socket | `/run/serversecuritygo/api.sock` (mode 600, root only; created when the service starts) |

Manual installation without the script:

```bash
git clone https://github.com/Zagorsky17/ServerSecurityGo /opt/serversecuritygo
cd /opt/serversecuritygo
make build          # or download a release binary into bin/serversecuritygo
install -m 600 .env.example .env
install -m 644 deploy/serversecuritygo.service /etc/systemd/system/
systemctl daemon-reload
./bin/serversecuritygo
```

## Terminal UI

This is the main way to work. Connect to the server over SSH and type:

```bash
serversecuritygo
```

**Server status** opens first. Select a row and press `Enter` to inspect it. The seven sections are Overview, Processes, Network, Security, Resources, History and Scanner.

Panels are numbered consecutively in section order. A `›` marks the selected panel in the list. The Network section shows `[4] Network`, `[5] Ports`, `[6] Network load` and `[7] UFW`. When network load monitoring is off, UFW becomes panel 6. Use `Tab` and `Shift+Tab` to follow the same order and reach panels beyond ten.

In the web dashboard, select a section and then a tab. A direct link such as `#tab=metrics` still opens that tab.

Brief, Standard and Detailed views keep HIGH and CRITICAL counts and coverage gaps visible. **HIGH and above** includes CRITICAL. Process filters are kept separately for suspicious and all processes during the session. A selected process retains its identity when sorting changes. The interface reports when it disappears from the snapshot.

| Keys | Action |
|---|---|
| `[` / `]` | previous / next section |
| `D` / `P` | cycle the view / resource profile |
| `1`…`9`, `0` (the tenth panel), `Tab` / `Shift+Tab` | switch panel |
| `↑` `↓` / `j` `k`, `PgUp` `PgDn`, `g` `G` | select a row; scroll in the details |
| `Enter` / `→`, `Esc` / `←` | go to the details and back |
| `/` | filter the panel by name, PID, path, user, indicator or risk level |
| `s`, `t`, `K` | sort processes (risk, CPU, memory, PID, name), tree view, kernel threads |
| `r`, `p` | scan now (on the Audit results panel — run the audit now), pause auto-refresh |
| `y` | copy the main value of the selected item to your computer's clipboard (OSC 52, works over SSH): the command line of a process, the fix command of an audit check, the IP of a fail2ban ban, the address:port of an open port, the remote IP of a connection |
| `c` | copy menu: everything in the details — IPs, commands, paths, facts, recommendations; `Enter` or `1`…`9` copies an item |
| `Y` | copy the selected item as JSON |
| `v` | plain text mode: the details as plain text without frames, colors or wrapping, for selecting with the mouse; any key returns to the interface |
| `m` | turn the mouse off and on; while it is off, the terminal's own text selection works |
| `+` / `z` | expand the active side to full screen (press again to return) |
| `w` | chart window on the Metrics panel: hour → day → 30 days |
| `L` | interface language: English / Russian |
| `?`, `q` | help, quit |

The mouse works too: a click selects a panel and row, and the wheel scrolls. Because the interface takes the mouse, the terminal cannot select text at the same time: press `m` to hand the mouse back to the terminal (or hold `Option` in iTerm2, `Shift` in most Linux terminals and Windows Terminal), or use `v` for plain text.

**Where the data comes from.** By default, `serversecuritygo` runs a local diagnostic session. Ctrl+C or `q` stops its scanner, audit and metrics workers; history stays in memory for this session. The default quick mode checks running processes, sockets and configuration without the heavy PID-space, filesystem, package-integrity, recent-file and ELF sweeps. Skipped checks remain visibly incomplete; a quick result is not a full security assessment. Use `tui --full` to run those sweeps during the session, with higher CPU and memory use. The source is shown in Summary.

For an existing installation, disable the old background service once: `systemctl disable --now serversecuritygo`. Configuration and saved history are preserved. Persistent monitoring is optional: `systemctl enable --now serversecuritygo`, then explicitly connect with `serversecuritygo tui --socket /run/serversecuritygo/api.sock`. Only root can access this socket; the client shows saved service history. Closing that client leaves the separately started service running.

```bash
serversecuritygo tui --full             # full checks during this session
serversecuritygo tui --refresh 2s       # refresh the screen more often
```

To see the processes of all users, run the interface as root. In service mode the service already collects the data.

If copying with `y` or `c` does not work: OSC 52 is supported by iTerm2, kitty, WezTerm, Alacritty, Windows Terminal and modern xterm. In tmux, it needs `set -g set-clipboard on`. macOS Terminal.app does not support OSC 52: use `v` (plain text mode) and select the text with the mouse — a long command is wrapped by the terminal and copied as one line.

## Web dashboard (optional)

The web dashboard shows the same data in a browser. It listens only on `127.0.0.1:8090`. To open it from your own computer, use an SSH tunnel:

Start the optional background service with `systemctl enable --now serversecuritygo` before using the dashboard.

```bash
ssh -L 8090:127.0.0.1:8090 root@<server-IP>
# then open http://127.0.0.1:8090 in your browser
```

If you connect with a dedicated key, add `-i ~/.ssh/<key> -o IdentitiesOnly=yes`.

The dashboard does not have to run all the time: `SSG_LISTEN_ADDR=off` in `.env` plus `systemctl restart serversecuritygo` turns it off completely — no HTTP port is opened, while scanning, history, the audit and metrics keep running and stay visible in the terminal interface. To bring it back, put the address back and restart the service.

While no password is set, the service lets only root into the dashboard: for every connection to `127.0.0.1` it looks up the socket owner in `/proc/net/tcp`. A tunnel opened as root works, while other users on the server (for example, a compromised `www-data`) get error 403. If you log in over SSH as your own user, add its UID to `SSG_LOCAL_UIDS` (for example, `0,1000`) or set a password.

## Features

### Diagnostic summaries

The Scanner section shows Linux process CPU as a percentage of one core, resident memory (RSS), task timings, failures or incomplete runs and the last event log write. CPU needs two readings at least one second apart. Missed intervals are estimated from consecutive starts. A queued check can run later. The local session keeps its event log in memory.

The timeline groups events with the same process identifier. For records without that identifier, a shared minute indicates only a time match. Expand the group to see the original events. The System panel folds routine LOW and INFO results. Use `i` or **Show all results, including LOW and INFO** to see them.

Audit results initially show failures, warnings, unavailable checks and change checks. Select **All results** to inspect passes and advice. In TUI, `i` toggles all results in the audit and system panels; searching includes their details. UFW settings and reading limitations precede configuration file contents.

Failed-login records are grouped by IP, log source and authentication method within fixed 15-minute UTC intervals. Counts refer to records, not unique attempts: different logs can describe the same attempt. Successful logins and records without a source, IP or timestamp remain separate. Expand a web group or select it in TUI to inspect every event; `Y` copies the selected group as a JSON array (a single event remains an object). Web group details initially show up to 400 records; **Show all** reveals the rest. No raw events or findings are removed from the API or history.

**Data collection** reads `/proc` and related sources:

| Data | Source |
|---|---|
| PID, PPID, name, state, threads, start time, CPU (utime+stime) | `/proc/PID/stat` |
| UID/EUID/GID, RSS, PID inside namespaces | `/proc/PID/status` |
| Command line (secrets are masked) | `/proc/PID/cmdline` |
| Executable, deleted flag, permissions, owner | `/proc/PID/exe` (readlink + stat) |
| Working directory | `/proc/PID/cwd` |
| Open files and sockets | `/proc/PID/fd/*` |
| TCP/UDP/Unix sockets for every network namespace | `/proc/PID/net/{tcp,tcp6,udp,udp6,unix}` |
| Namespaces and containers (docker, containerd, kubernetes, podman, lxc) | `/proc/PID/ns/*`, `/proc/PID/cgroup` |
| Presence of `LD_PRELOAD`/`LD_AUDIT` (names only, values are never stored) | `/proc/PID/environ` |
| Users | `/etc/passwd` |
| Server addresses (to tell public ports from private ones) | `/proc/net/fib_trie`, `/proc/net/if_inet6` |
| ufw state and rules | `/etc/ufw/ufw.conf`, `/etc/default/ufw`, `/etc/ufw/user.rules`, `/etc/ufw/user6.rules` |
| SSH settings | `/etc/ssh/sshd_config` with `Include` and `Match`, `/etc/ssh/ssh_host_*_key` permissions |
| Accounts (password hashes are never shown or stored — only the algorithm type) | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/login.defs`, `/etc/environment`, root's `.profile` and `.bashrc` |
| sudo rules | `/etc/sudoers` with `@include`/`@includedir`, aliases and `Defaults` |
| Published Docker ports, container name and image | `docker-proxy` arguments, `<data-root>/containers/*/config.v2.json` (environment variables are not read into memory structures and never shown) |
| Boot time, memory, kernel | `/proc/stat`, `/proc/meminfo`, `/proc/sys/kernel/osrelease` |
| Server metrics | `/proc/stat`, `/proc/loadavg`, `/proc/meminfo`, `/proc/pressure/*`, `/proc/diskstats`, `/proc/net/dev`, `/proc/uptime`, `/proc/vmstat`, `/proc/self/mounts` + `statfs` |

System persistence checks cover `/etc/ld.so.preload`, cron (`/etc/crontab`, `/etc/cron.*`, `/var/spool/cron`), systemd units in `/etc/systemd/system`, `/etc/rc.local`, `/etc/init.d`, `/etc/profile.d`, `.bashrc`, `update-motd.d` and `authorized_keys`.

The **terminal UI** is described [above](#terminal-ui). **Web dashboard** (light and dark themes):

1. **Suspicious** — processes with indicators, sorted by risk. Each row shows the indicators, score, first and last seen time, and a recommendation.
2. **All processes** — search, sorting by any column, filters by PID/PPID, user, name, path and minimum risk level.
3. **Tree** — parent and child relationships, collapsible branches, highlighting of matches.
4. **Network** — sockets with their owning processes, filters by protocol, state and external addresses.
5. **Open ports** — what the server listens on and where it is reachable from; see [Open ports](#open-ports).
6. **Audit results** — the SSH, account, sudo and kernel-parameter audit; see [Audit results](#audit-results).
7. **History** — process start and exit, changes of exe, cmdline or user, risk increases and decreases, new indicators, new listening ports, system findings, security setting changes.
8. **System** — server details, scanning limitations (privileges, container), persistence checks and dangerous open ports.
9. **Metrics** — CPU and steal, load, PSI, memory, disks and network with charts for the hour, the day and 30 days; see [Server metrics](#server-metrics).
10. **Network load** — half-open connections per port, connection sources, kernel counters and attack findings; see [Network load and signs of a DDoS](#network-load-and-signs-of-a-ddos).
11. **Process card** — all collected data, the score explanation, facts behind every indicator, recommendations, the ancestor chain, children, sockets, open files and the process history. You can copy the command line and the card as JSON, and link directly to a card (`#p=<key>`).

The dashboard refreshes automatically every 5 to 60 seconds, or not at all. Auto-refresh pauses while a process card is open.

### Open ports

The most common real cause of a VPS break-in is a service that accidentally listens on `0.0.0.0`: Redis without a password, MongoDB, the Docker API, an admin panel. The **Open ports** tab (panel `5` in the terminal UI, `GET /api/exposure`, a table at the end of `serversecuritygo scan`) lists every listening TCP socket and bound UDP socket:

- **reachability**: *public* (any address outside the ranges below, including `0.0.0.0` and `::` — all interfaces, the server's public addresses are listed next to them), *private network* (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`, link-local), *local only* (`127.0.0.0/8`, `::1`) or *inside a container* (a socket in its own network namespace, reachable from outside only through a published port);
- the owning process, user and container; for Docker — the container name, image and port mapping;
- the **recognized service** from the built-in table: Redis, Docker API, MongoDB, Elasticsearch/OpenSearch, etcd, kubelet, Jupyter, memcached, PostgreSQL, MySQL/MariaDB, RabbitMQ, CouchDB, SMB, RDP, VNC, Telnet, FTP, rpcbind, NFS, SNMP, Prometheus exporters, and public UDP services abused for DDoS amplification (DNS, NTP, SSDP/UPnP, chargen, CLDAP, WS-Discovery). A service is recognized by port and process name (or container image); a match by port number only lowers the level by one step, because another program may use the port;
- the **ufw** state for the port: *open* (an allow rule from any address), *blocked* (ufw is active and does not allow the port for everyone) or *bypasses ufw*.

The level is the danger of the service being reachable, not a sign of compromise: Redis reachable from the internet is CRITICAL, PostgreSQL is HIGH, a Prometheus exporter is LOW. If ufw blocks the port, the level drops to LOW with a note that only the firewall protects the service. Every dangerous public port becomes a system finding with that level (it appears in the System tab, in the history and in the log) and an indicator of the `exposure` category in the card of the process holding the port. That indicator is not "strong": on its own it raises a legitimate process no higher than LOW.

**Docker bypasses ufw.** Docker inserts its iptables rules before ufw's, so `ufw deny 6379` does not close a port published as `-p 6379:6379`. If ufw is active and a container port is published on all interfaces without a ufw rule allowing it, the dashboard reports `fw_docker_bypass` (HIGH) and suggests publishing the port as `127.0.0.1:PORT:PORT` or restricting it in the `DOCKER-USER` chain. Published ports are read from `docker-proxy` arguments and from the containers' `config.v2.json`, so they are visible with `userland-proxy: false` as well. The Docker API is not used: its socket grants root, and an observer does not need it.

To silence a deliberately open port, add an allowlist rule for the process with the indicator ID (for example, `{"exe": "/usr/lib/postgresql/16/bin/postgres", "rules": ["exposed_database"]}`): the process indicator and the system finding are both shown as suppressed and no longer count. Ports published by Docker without a listening process (`userland-proxy: false`) cannot be suppressed this way.

### Audit results

Most VPS break-ins come not from zero-day exploits but from password logins, a stray `NOPASSWD: ALL` or a forgotten user. The **Audit results** tab (panel `6` in the terminal UI, `GET /api/audit`, the `serversecuritygo audit` command) checks the configuration — the causes of a break-in rather than its traces.

The service runs the audit right at startup and then every `SSG_AUDIT_INTERVAL` (1 hour by default). The **Check now** button (`r` on the panel in the terminal UI) runs it immediately, for example after you have fixed something; a new check does not start while one is running. The tab shows when the last check ran and how many checks passed: "N of M passed" counts only checks with a pass, fail or warning result (tips, n/a and unknown are not counted).

Every check has a result (*pass*, *fail*, *warning*, *tip*, *n/a* — for example, sshd is not installed, *unknown* — no permission to read), its severity, facts with a file and line (`/etc/ssh/sshd_config.d/50-cloud-init.conf:1 PasswordAuthentication yes`), a recommendation and often a ready-made fix command. The application never runs the command: you run it yourself. For SSH changes, first check key login in a separate session.

| Group | Checks |
|---|---|
| SSH | `ssh_root_login`, `ssh_password_auth`, `ssh_empty_passwords`, `ssh_kbd_interactive` (password via PAM even with `PasswordAuthentication no`), `ssh_max_auth_tries`, `ssh_x11_forwarding`, `ssh_tcp_forwarding` (`GatewayPorts`), `ssh_weak_crypto` (CBC, 3DES, RC4, MD5, SHA-1, DSA), `ssh_authkeys_file` (non-standard key file or `AuthorizedKeysCommand`), `ssh_host_keys_perms`, `ssh_config_perms`, tips `ssh_allow_users`, `ssh_banner_version`, `ssh_port` |
| Accounts | `acct_uid0_extra`, `acct_empty_password`, `acct_service_shell`, `acct_weak_hash` (MD5, DES), `acct_new`, `acct_priv_groups` (`sudo`, `admin`, `wheel`, `docker`, `lxd`, `disk`, `adm`, `shadow`), `acct_duplicate_ids`, `acct_passwd_perms`, `acct_home_perms`, `acct_root_path` |
| sudo | `sudo_nopasswd_all` (MEDIUM for the default cloud users `ubuntu`, `debian`, `admin`…), `sudo_no_auth`, `sudo_gtfobins` (`vim`, `less`, `find`, `systemctl` and others that drop to a root shell), `sudo_wildcard`, `sudo_writable_cmd`, `sudo_env_keep` (`LD_PRELOAD`, `PYTHONPATH`, `!env_reset`), `sudo_files_perms`, `sudo_changed` |
| Kernel | Readiness for a network attack: `net_syncookies`, `net_conntrack_max` (a full connection tracking table drops new connections), `net_icmp_broadcast` (smurf amplification), tips `net_syn_backlog`, `net_somaxconn`, `net_synack_retries`, `fw_ssh_ratelimit` (a `ufw limit` rule for the SSH port or a fail2ban jail). Values come from `/proc/sys`; the fix command appends the parameter to `/etc/sysctl.d/90-hardening.conf`. If the conntrack module is not loaded, the check is n/a |

The sshd configuration is parsed the way sshd reads it: `Include` is expanded in place, the first value of a key wins, `Match` blocks are shown separately ("password login is allowed for user X"), and missing keys take OpenSSH defaults. The parser for sudoers handles `@include`/`@includedir` (skipping files with a dot in the name, like sudo), aliases, line continuation and `Defaults`.

**Changes.** The service remembers user names and UIDs, privileged group members and SHA-256 checksums of sudoers files in `/var/lib/serversecuritygo/audit-baseline.json` (mode 600, no passwords or file contents). A new user, a new member of a privileged group or a sudoers change makes `acct_new`, `acct_priv_groups` or `sudo_changed` fail for 24 hours, so the next run does not quietly clear the alert. If a file cannot be read during a run, its part of the baseline is kept, so nothing is reported as new afterwards. Every change of a result ("was pass, now fail", "fixed") is recorded in the History tab and in the log. A one-off `serversecuritygo audit` has nothing to compare with, so change checks are n/a there.

### fail2ban

The **fail2ban** tab (a panel in the terminal UI, `GET /api/fail2ban`) appears only when fail2ban is installed: there is `/etc/fail2ban` and `fail2ban-server` (or the dpkg package), or the `fail2ban-server` process is running. Without fail2ban there is no tab, no panel and no empty placeholder; the API answers `{"installed": false}`.

What it shows, for the last `SSG_AUTH_LOG_DAYS` days (14 by default):

- status: running or not, version, enabled jails with `maxretry`, `findtime`, `bantime` (and `bantime.increment`) and the file that enabled each jail; the configuration is read like fail2ban does it: `jail.conf`, `jail.d/*.conf`, `jail.local`, `jail.d/*.local`, with `[DEFAULT]` and `%(name)s` substitution;
- current bans: IP, jail, since, until (or permanent), how many times the address has been banned (repeat offenders), and a ready-made `fail2ban-client set <jail> unbanip <IP>` command — the application never runs it;
- password brute-force intensity: attempts (`Found` lines) and bans per day and per hour (charts in the dashboard, block-character sparklines in the terminal), totals for 24 hours and for the period, the peak hour;
- the most active addresses and /24 subnets (/64 for IPv6) with several attacking addresses; addresses from `ignoreip` that keep trying are marked;
- recent events: bans, unbans, restored and extended bans, fail2ban and jail restarts.

Data comes only from files: `/var/log/fail2ban.log` (the path is taken from `logtarget` in `fail2ban.conf`/`fail2ban.local`) and its rotated copies, including `.gz`. `fail2ban-client` is not called. Rotated files are parsed once and the current file is read incrementally; the summary is recalculated only when the log, the configuration or the fail2ban state changes (and at most once a minute otherwise). Counters older than the period are dropped. Current bans are reconstructed from the log (a ban without a later unban, taking `bantime` into account; a fail2ban restart lifts all bans until `Restore Ban`); the exact list is `fail2ban-client status sshd`. IP addresses are personal data: they stay in the service's memory and are not written to `state.json` or the event history. The amount of data read is limited (256 MB per file, 200,000 distinct addresses in total), so the log of a heavily attacked server cannot exhaust the service's memory.

Brute force on a public server never stops, so the statistics are informational and do not affect process scores. System checks:

| ID | Level | When |
|---|---|---|
| `fail2ban_not_running` | MEDIUM | fail2ban is installed but `fail2ban-server` is not running: brute-force protection is off |
| `fail2ban_sshd_disabled` | LOW | SSH is reachable from the internet, but no enabled jail protects it |
| `fail2ban_log_unavailable` | INFO | the log is written to journald/syslog (`logtarget = SYSTEMD-JOURNAL`) or the file cannot be read |

`fail2ban_sshd_disabled` can be suppressed with an allowlist rule for the `sshd` process.

### Server metrics

The **Metrics** tab (`GET /api/metrics?range=1h|24h|30d`) answers the question "why is the server slow": because of your processes, because memory ran out, or because of the hosting provider. The section only appears when the service collects metrics (`SSG_METRICS_ENABLED=true`).

What a separate lightweight goroutine takes every `SSG_METRICS_INTERVAL` (5 s by default) — more often than processes are scanned, otherwise a half-minute spike would be invisible:

- **CPU** by component (user, system, I/O wait, **steal**) in total and per core; steal is the time the hypervisor gave to other virtual machines while yours waited for the CPU: with steady steal the server is slow for reasons other than your processes. On bare metal steal is always 0, and the panel says plainly that this is not a virtual machine;
- **load average** 1/5/15 relative to the core count and **PSI pressure** (`/proc/pressure/*`, the share of time tasks waited for CPU, memory or disk); on kernels before 4.20 or with `psi=0` the block is simply absent;
- **memory and swap**, **partition usage** (including inodes), **disk I/O** (MB/s and device busy time), **interface traffic** (MB/s, packets/s, drops), **uptime**;
- everything comes from `/proc` and `statfs`: not a single external command, not a single outgoing connection. Network filesystems (NFS, CIFS, sshfs) are not measured: `statfs` on an unreachable server would hang, and the metrics goroutine with it.

The **Now** column uses the latest reading for every window. A dash indicates missing or stale data. Charts preserve peaks and leave gaps between missing samples. Disk throughput in MB/s and utilization in percent have separate scales. Use the arrow keys, Home and End on a web chart to inspect individual samples.

The General, VPN, Web server, Database and Docker profiles prioritize different metrics. The overview compares the current value with the median and the middle 80% of completed 15-minute averages over the previous day, once at least 24 intervals are available. Profiles leave absolute alert thresholds and trust settings unchanged.

Series are kept in memory with decreasing detail: **hour** — every reading, **day** — per minute, **30 days** (`SSG_METRICS_RETENTION`) — per 15 minutes. Each point keeps an average and a maximum, so a short spike does not disappear when averaged (on the chart it shows as a pale fill above the line). Aggregates are written to `/var/lib/serversecuritygo/metrics.json` every five minutes and on shutdown, so the day and month charts survive a service restart; raw readings are never saved to disk. A corrupt file does not prevent startup: it is moved aside to `.corrupt` and the series start over.

Inside a container `/proc/stat` and `/proc/meminfo` show the host rather than the container limits — the interface says so.

Metrics **do not affect** process risk: an overloaded server is a question of VPS quality, not of a break-in. But findings derived from them appear in the System section, in the event history and in the `scan` report:

| ID | Level | When |
|---|---|---|
| `steal_high` | LOW | VM steal above `SSG_STEAL_THRESHOLD` (10% by default) for at least 10 minutes |
| `disk_almost_full` | MEDIUM | a partition or its inodes are more than `SSG_DISK_FULL_THRESHOLD` (90%) full: on a full disk logs stop being written, leaving nothing to investigate a break-in with |
| `load_high` | INFO | load average above two per core for more than 15 minutes |
| `memory_pressure` | INFO | memory PSI above 10% or swap usage up by at least 64 MiB in 10 minutes, sustained for one minute |
| `oom_recent` | LOW | the `oom_kill` counter in `/proc/vmstat` has grown: the kernel ran out of memory and killed a process |

Disk or inode usage above the threshold is reported immediately. High steal must persist for 10 minutes, high load for 15 minutes and memory pressure for 1 minute. A rise in the OOM kill counter stays visible for an hour. A one-off `scan` has no previous readings, so only `disk_almost_full` can appear from this group.

### Network load and signs of a DDoS

The **Network load** tab (`GET /api/netload`) answers the question "the server is not responding — is this an attack or the application?". The section appears together with metrics (`SSG_METRICS_ENABLED=true`): the same goroutine samples the kernel counters.

**Boundaries.** The application only observes: it does not block addresses, does not change firewall rules and creates no load. There is no load testing in it: sending a flood of requests would make it an attack tool. And most importantly — **a volumetric attack that saturates the link to the server is not visible from inside at all**: the server only sees what reached it. Such an attack is stopped by the provider or a CDN, and the application says so plainly instead of promising "protection".

What you see:

- **ports**: half-open connections (`SYN_RECV`, `NEW_SYN_RECV` — a handshake started and never finished), established connections, the accept queue and its limit (the `backlog` from `tx_queue:rx_queue` of the listening socket), the number of distinct addresses and the owning process;
- **sources**: individual addresses and subnets (/24 for IPv4, /64 for IPv6) with connection, half-open and address counts; trusted and private networks are marked;
- **kernel counters** per second: SYN cookies, listen socket drops, receive drops, UDP errors, retransmits, packets, established connections, orphaned sockets and conntrack table usage. The same counters go into the metric series (`net_syn_rate`, `net_listen_drops`, `net_conntrack`, `net_rx_drops`, `net_udp_errors`, `net_estab`, `net_orphan`, `net_retrans`) and appear on the hour, day and 30-day charts.

The data comes from `/proc` only: `net/netstat`, `net/snmp`, `net/sockstat`, `net/softnet_stat`, `net/stat/nf_conntrack`, `net/dev`, `sys/net/*` and the `net/tcp`, `net/tcp6` tables. There are no external IP reputation databases and never will be (the autonomy rule).

| ID | Level | When |
|---|---|---|
| `net_syn_flood` | MEDIUM; HIGH at half-open ≥ 90% of backlog or dropped SYNs | SYN cookies > 50/s for over 30 s **or** ≥ 256 half-open and ≥ 50% of backlog on a port (two consecutive scans) |
| `net_listen_overflow` | MEDIUM | `ListenOverflows`/`ListenDrops` > 10/s for over a minute **or** the accept queue ≥ 90% of backlog: the application is not accepting connections fast enough — an attack or too few workers |
| `net_conn_flood_ip` | LOW; MEDIUM above 5 × the threshold | one address holds more than `SSG_NET_CONN_PER_IP` (200) connections, two consecutive scans |
| `net_conn_flood_subnet` | MEDIUM | one subnet holds more than 4 × the threshold from ≥ 20 distinct addresses |
| `net_conn_surge` | LOW | incoming connections ≥ 1000 and ≥ `SSG_NET_SURGE_FACTOR` × usual (needs six hours of baseline) |
| `net_conntrack_full` | MEDIUM; HIGH at ≥ 95% or on losses | the conntrack table is ≥ 80% full for over a minute: the kernel starts dropping new connections |
| `net_orphans_high` | LOW | orphaned sockets ≥ 50% of `tcp_max_orphans`, or `TCPAbortOnMemory` is growing |
| `net_udp_flood` | MEDIUM / LOW | `RcvbufErrors` > 100/s (the application cannot read UDP fast enough) or `NoPorts` > 1000/s (a flood to closed ports) |
| `net_rx_drops` | MEDIUM | receive drops > 1000/s: the kernel or the network card cannot keep up |
| `net_pps_surge` | LOW | incoming packets ≥ 50,000/s and ≥ `SSG_NET_SURGE_FACTOR` × usual |
| `net_ddos_suspected` | HIGH | findings from at least **two groups** fired (SYN, connections, kernel, UDP) — a single symptom also appears with a surge of real visitors |
| `net_table_truncated` | INFO | more connections than `SSG_NET_MAX_SOCKETS`: the numbers in the section are understated |

**Holding and hysteresis.** A finding appears only if the condition holds for 30–120 seconds (or two consecutive scans for the connection-based ones), and is cleared after five minutes without exceeding. A single spike is not an alarm, and during an attack the finding does not flicker and does not flood the history with events.

**False positives.** For a site behind a CDN every visitor arrives from the CDN's addresses — put its ranges into `SSG_NET_TRUSTED_NETS` and they will no longer count as flood sources (the table marks them as trusted). For private networks and for subnets the threshold is automatically four times higher. Outgoing connections of the server never become sources, nor do connections to itself. Relative thresholds ("N times the usual") do not apply until there are six hours of metrics. Any finding can be suppressed by an allowlist rule with its ID.

**Socket coverage.** The scanner streams network tables and keeps up to `SSG_NET_MAX_SOCKETS` entries per scan (100,000 by default) across all namespaces. TCP listeners and unconnected UDP sockets take priority. `net_table_truncated` indicates omitted sockets. Missing, unreadable or malformed tables make the inventory incomplete. AF_PACKET has a separate limit.

The overview shows the last measurement per source. After three missed intervals the data is marked stale. A dash in the metrics panel means the measurement is unavailable. The event log retries failed writes on subsequent scans and at shutdown, with up to 2 MiB pending in memory. The status shows pending bytes, corrupt records and losses. Pending events may be lost on exit if storage remains unavailable.

Full mode runs background scans one at a time and slows them down under CPU, memory or disk pressure. The terminal loads details for the selected panel from compatible services. The browser pauses automatic refresh in hidden tabs.

### UFW and PID sweep timing

In the TUI, UFW opens with **Ports and rules summary**: saved state, main policies, listening and published ports with addresses/processes, and IPv4/IPv6 user-rule declarations in file order. The summary is independent of the Ports filter; the UFW filter applies to the source-file list. Enter focuses detail scrolling; `Y` copies UFW and port data as JSON. The summary shows up to 100 ports and 100 declarations with an explicit limit message. Before/after rules and manual entries without tuples remain available in the source files; a listening port alone does not prove network reachability.

Open **UFW** under **Network**. It shows saved incoming, outgoing and forwarding policies, IPv6, logging, application profiles, conntrack modules and the sysctl file. Open the full contents of `ufw.conf`, `/etc/default/ufw`, `before/user/after.rules` and their IPv6 counterparts, `before/after.init`, `sysctl.conf`, the file selected by `IPT_SYSCTL` and `applications.d` profiles. In the TUI, select a file and press Enter to scroll its details; `/` filters paths and contents, and `y` copies the path and `Y` copies JSON. Expand a file in the web panel. API: `GET /api/ufw`, with the same authorization as other sections.

This is on-disk configuration; changes may not have been applied. Active kernel rules and third-party Docker rules are not verified here. Reads execute no commands and are limited to 1 MiB per file, 4 MiB total and 1000 profiles; errors, exceeded limits and missing required files are explicit. Missing settings are not replaced with assumed defaults. [UFW evaluation order](https://manpages.ubuntu.com/manpages/noble/man8/ufw-framework.8.html): before → user → after, separately for IPv4 and IPv6.

During a full PID sweep, the warning shows elapsed time, approximate remaining time and the percentage of the range covered. Times use `HH:MM:SS`; the estimate uses the current sweep's average speed and varies with load. It shows “calculating” until initial measurements are available. Cancellation or failure freezes the elapsed time; each new pass resets it. Display updates with scanner snapshots (`SSG_SCAN_INTERVAL`), and a successful result includes total duration.

### Hidden processes, kernel modules and package integrity

Results appear in **System**, history and `scan` reports. The service compares `/proc` listings with task TGIDs and parent PIDs, then confirms a missing process leader by PID and start time twice, 50 ms apart. Ordinary thread IDs, exited processes and reused PIDs are excluded. A separate worker probes all PID numbers in batches of 1,024 with 100 ms pauses, repeating after `SSG_ROOTKIT_INTERVAL` (default `10m`). A large PID range takes several minutes; short-lived processes can be missed. `loadavg` task counts are not used as proof of hiding because namespaces and concurrent task creation make that inference unreliable.

Module checks compare `/proc/modules` with live loadable modules in `/sys/module` twice. Built-in modules and loading/unloading transitions are excluded. `rootkit-modules.json` stores the initial module set for the current boot. `kmod_hidden` and `hidden_process` are CRITICAL; `kmod_new` and `kmod_unsigned` are MEDIUM. Known external driver names reduce `kmod_unsigned` to LOW, without establishing trust. `kernel_tainted` is informational: [kernel taint flags](https://docs.kernel.org/admin-guide/tainted-kernels.html) also describe warnings, hardware faults and external drivers. `kmod_unindexed` and `kmod_origin_unavailable` report missing `modules.dep` entries or an unavailable index. Neither proves the actual module load path.

The service verifies selected package files at startup and every `SSG_INTEGRITY_INTERVAL` (default `24h`), reading at up to 16 MiB/s. Scope: `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, systemd binaries, PAM modules, OpenSSH helpers, libc, libpam, libkeyutils and libaudit, including usrmerge and architecture-specific library directories. It reads dpkg status, `.list`, `.md5sums`, conffiles and diversions directly; alternative symlinks are not treated as unpackaged regular executables. Busy or changing dpkg metadata produces an incomplete result. Files without a package checksum are explicitly reported as unverified.

`bin_modified` is CRITICAL for SSH, privilege/login tools, common inspection tools, PAM and libc; other mismatches are HIGH. `integrity.json` records SHA-256 after the first successful service verification following installation. A verified package version change refreshes the reference; a hash or metadata change within the same version retains the old reference and raises a finding. `bin_unpackaged` is INFO. After independently checking a manually installed executable, an exact rule such as `{"exe":"/usr/bin/my-tool","rules":["bin_unpackaged"]}` accepts its SHA-256 on the next successful service pass after restarting the service. Wildcards and rules without an explicit `bin_unpackaged` ID do not accept a file. A later hash change still raises `bin_modified`.

```bash
serversecuritygo scan --full --min-risk INFO --format json --output /root/full-scan.json
```

`--full` waits for the PID sweep and file verification and supports cancellation. One-shot scans and local TUI sessions read service baselines without rewriting them. A quick `scan` leaves these checks pending and returns code **3**, including with `--fail-on none`, unless a finding triggers code 1. `rootkit_unavailable`, `rootkit_sweep_pending`, `integrity_pending`, `integrity_unavailable` and `integrity_unverified` also make the report incomplete and appear as warnings regardless of the risk filter. Completed passes include their timestamp (`rootkit_sweep_complete`, `integrity_complete`). Demo mode does not probe the host with these checks.

The baseline is local trust established on first observation, not an independent authenticity check. MD5 and the [local dpkg database](https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html) can be modified by root; the local SHA-256 baseline can also be replaced. A compromised kernel can deceive both procfs and sysfs. Verification against independently trusted `.deb` archives is a later stage. Read limits are explicit: 100,000 `/proc` entries, 16,384 module entries, 64 MiB of dpkg metadata per pass, and 1 GiB per hashed file; exceeding a limit produces an incomplete result rather than a clean verdict.

## Scanner self-checks

The service checks its installation and scan freshness independently of the scan loop. Findings appear in System, overview warnings, history and `scan` reports. Self-checks do not change server settings or automatically apply allowlist changes.

| Finding | Meaning |
|---|---|
| `self_binary_changed` — CRITICAL | The running binary's startup SHA256 differs from the installation baseline. Linux reads `/proc/self/exe`, checking the running inode even after its pathname is replaced. |
| `self_unit_changed` — HIGH | A `serversecuritygo.service`, `serversecuritygo.service.d/*.conf` or shared `service.d/*.conf` file changed, appeared or disappeared under `/etc`, `/run`, `/usr/local/lib`, `/usr/lib` or `/lib/systemd/system`. Evidence lists affected paths. |
| `self_baseline_changed` — HIGH | The baseline changed after startup; comparisons continue against the original baseline. |
| `self_allowlist_changed` — MEDIUM | The allowlist changed, appeared or disappeared. Only its path and SHA256 are persisted; contents are never included in history. Loaded rules remain active until restart. |
| `self_scan_stalled` — HIGH | No successful scan completed for more than three scan intervals, including the first scan. Failed scans do not refresh the last-success timestamp. |
| `self_clock_back` — MEDIUM | Wall time moved backwards by more than one second relative to monotonic time between checks. The warning remains until restart; clock adjustments do not affect scan timeouts. |
| `self_check_unavailable` — MEDIUM | A missing/corrupt baseline, unreadable file, unsupported file type or size limit prevents verification. This means an incomplete check, not verified integrity. |

Installation and updates atomically write `/var/lib/serversecuritygo/self.sha256` with mode `600` before starting the service. This fixed path does not depend on `SSG_DATA_DIR`. Rollback restores the previous baseline together with the binary. The service never creates or refreshes this baseline itself. For manual installation, after verifying the binary and unit files, run from the project directory as root:

```bash
source scripts/lib.sh
write_self_baseline
systemctl restart serversecuritygo
```

This accepts the current files as the baseline: investigate changes before using it to clear a warning. Checksums do not replace trusted release signatures; an attacker with root can replace both the program and its baseline. Unit checks cover files on disk, including overridden files; they do not prove which configuration systemd has already loaded. Legitimate administrator changes also require review.

The running observer checks files at least every five seconds under normal operation. Allowlists must be regular files up to 1 MiB, without symlinks; rule loading enforces the same limits. `SSG_DATA_DIR/self-allowlist.json` stores observation state with mode `600` to detect changes across restarts. One-shot `scan` and local TUI use memory and do not modify service state. Demo mode does not check the real installation.

`GET /api/status` includes `stale`; `/healthz` returns `503` before the first successful scan and when scan data is stale. Integrity findings alone do not fail the liveness endpoint: inspect the report. Unavailable self-checks make `scan` incomplete (exit `3`, unless a finding takes precedence with exit `1`); even `--fail-on none` preserves incomplete status.

The unit enables `WatchdogSec=30s` and `NotifyAccess=main`. Local `WATCHDOG=1` notifications continue while scans are fresh. When heartbeats stop, systemd restarts only ServerSecurityGo; other processes and networking are untouched. With the default 30-second scan interval, data becomes stale after 90 seconds without a result, followed by the watchdog timeout. Protocol references: [systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) and [sd_notify](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html).

## How risk is scored

Each rule produces an **indicator**: a set of facts saying what was read and where, for example `/proc/3101/exe → /dev/shm/.x/kworkerds`. An indicator by itself makes no claim about maliciousness. It has a weight, a category, and a "strong" flag if it is rarely legitimate on its own.

1. The sum of weights gives the base level: LOW from 1 point, MEDIUM from 15, HIGH from 35, CRITICAL from 60.
2. The level is capped by the **number of independent categories** (location, file integrity, masquerading, launch chain, network, command line, behavior, environment, privileges, persistence):
   - one category and no strong indicator — at most **LOW**. So a name alone, a path alone or high load alone never goes above LOW;
   - one category with a strong indicator — at most **MEDIUM**;
   - two categories with fewer than two strong indicators — at most **HIGH**;
   - **CRITICAL** requires three or more categories, or two strong indicators.
3. Informational indicators (running in a container, listening on a port, insufficient privileges) are shown but do not affect the score.
4. The allowlist suppresses indicators of known legitimate processes. A suppressed indicator is not hidden: it is shown struck through and mentioned in the explanation.
5. Known legitimate cases are handled separately. A binary in `/usr` deleted by `apt upgrade` gets 4 points instead of 20. `runc` via memfd is weakened. A systemd journal Unix socket on a service's stdout is not treated as a reverse shell. `node`, `java` and `python` as parents of a shell produce only a weak indicator.

Example explanation from a process card:

> Total CRITICAL: 102 points, 4 indicators, 2 categories (command line, network), 2 strong. Fired: "Shell or interpreter I/O connected to a network socket" +40 (strong); "Command line contains a reverse shell construct" +35 (strong); … This is an assessment based on indirect indicators, not proof of compromise.

The dashboard and the terminal UI show this text in the selected language.

## Examples of detected anomalies

All examples are included in the demo data (`serversecuritygo demo`) and in the automated tests.

| Scenario | Indicators fired | Level |
|---|---|---|
| Miner in `/dev/shm/.x/`, `argv[0]="[kworker/u8:2]"`, connection to port 3333, sustained CPU load | exe in temp dir, hidden dir, kernel thread masquerade, pool port, root from writable dir, sustained CPU | CRITICAL |
| `nginx` → `sh -c 'bash -i >& /dev/tcp/…/4444 0>&1'` → `bash` with fd 0/1/2 on a TCP socket | network service spawned a shell, reverse shell construct, stdin/stdout on a socket, shell with an external connection | CRITICAL |
| `/tmp/.ICE-unix/dbus-daemon (deleted)` with `LD_PRELOAD`, listening on `0.0.0.0:31337` | temp dir, deleted binary, system service name outside system paths, LD_PRELOAD, suspicious listener | CRITICAL |
| `cron` → `sh -c 'curl … \| sh'` | download and immediate execution, scheduler runs a download | HIGH |
| Process from `memfd:` (fileless execution) | running from memory | MEDIUM |
| Compiler at 95% CPU | sustained load only | LOW |
| `sshd` after a package update (`/usr/sbin/sshd (deleted)`) | system binary replaced | LOW |
| Non-empty `/etc/ld.so.preload` | global library preloading | HIGH (system) |
| Cron job `curl … \| sh` | suspicious autostart command | MEDIUM (system) |
| Recently modified `authorized_keys` | recent SSH key change | LOW (system) |

Full list of rule IDs for the allowlist:
`exe_in_temp`, `exe_hidden_path`, `cwd_in_temp`, `exe_deleted`, `exe_memfd`, `exe_world_writable`, `exe_setuid_nonstd`, `exe_system_nonroot`, `kthread_masquerade`, `system_name_masquerade`, `name_mismatch`, `unusual_name`, `empty_cmdline`, `cmdline_truncated`, `unicode_control`, `web_spawns_shell`, `scheduler_suspicious`, `stdio_socket`, `revshell_pattern`, `download_exec`, `miner_pattern`, `miner_name`, `pool_port`, `shell_network`, `suspicious_listen`, `cpu_sustained`, `mem_sustained`, `ld_preload`, `root_from_writable`, `exposed_database`, `exposed_docker_api`, `exposed_admin_panel`, `exposed_remote_access`, `exposed_file_sharing`, `exposed_info_service`, `exposed_amplifier`. System checks: `ld_so_preload`, `autostart_suspicious`, `autostart_temp`, `autostart_recent`, `ssh_key_command`, `ssh_keys_recent`, `ssh_keys_not_regular`, `fw_docker_bypass`, the `exposed_*` IDs above for dangerous public ports, `fail2ban_not_running`, `fail2ban_sshd_disabled`, `fail2ban_log_unavailable`, `steal_high`, `disk_almost_full`, `load_high`, `memory_pressure`, `oom_recent`, `net_syn_flood`, `net_listen_overflow`, `net_conn_flood_ip`, `net_conn_flood_subnet`, `net_conn_surge`, `net_conntrack_full`, `net_orphans_high`, `net_udp_flood`, `net_rx_drops`, `net_pps_surge`, `net_ddos_suspected`, `net_table_truncated`.

### Persistence, process memory and Docker security

Persistence checks include login-shell users from `/etc/passwd` (including homes outside `/home`), shell profiles, cron/at/incron, systemd services/timers/user units/drop-ins/generators, PAM, motd, udev, Xsession/autostart, SysV init, network/apt/logrotate hooks, SSH rc/config and Git hooks under `/opt/*` and `/var/www/*`. PAM commands in temporary directories receive CRITICAL; local systemd/SysV files without package ownership are inventory information. A complete local dpkg index is required before declaring a file unowned. A PAM module reference that cannot be found in standard directories is INFO: optional modules may legitimately be absent; an existing unowned module remains HIGH. `hosts` repository overrides are reported for review; DNS addresses and empty shell history are inventory, not proof of tampering. System symlink targets are resolved within the inspected host root, with a cycle limit. User-controlled symlinks and unreadable, oversized or excessive files make the check incomplete. Persistence reads are limited to 1 MiB and 4,096 lines/file, 32 MiB/scan, 4,096 directory entries, 20,000 path candidates and 64 PAM module directories.

Process cards display TracerPid, named CapEff/CapPrm/CapBnd/CapAmb, NoNewPrivs and Seccomp. Executable mappings identify temporary/deleted libraries and anonymous executable memory. Known JIT runtimes receive lower weight; a deleted library receives lower weight only when a replacement exists in the process root and the host package index applies. A foreign mount namespace never inherits host package ownership. Tracer links require a matching PID/start-time key. Maps are limited to 1 MiB/process, 256 distinct executable mappings and 32 MiB/scan. Environ is streamed with an 8 MiB/process and 32 MiB/scan budget; only the first 4,096 bytes per entry are inspected. Limits and denied access are visible. Only derived environment flags are retained; `/proc/environ` may omit shell changes made after startup.

Docker checks read bounded `config.v2.json` and `hostconfig.json` files (2 MiB/file, 32 MiB total, at most 4,096 containers), including a configured `data-root`. They inspect privileged mode, Docker socket and sensitive host mounts, added capabilities, host namespaces, explicitly unconfined seccomp/AppArmor, configured root user, devices and secret-like environment **names**. Both bind syntax and structured mounts are supported. Stopped containers are labelled as saved configuration. Familiar Docker-management image names reduce the socket finding to HIGH but do not establish trust. Socket permissions and docker group membership are also reviewed; restrictive root-only sockets are accepted. Container names/images are attached to process findings. These are configuration observations, not a verification of live isolation. Docker API is never called; containerd/Podman security metadata is deferred.

New process rule IDs: `ptrace_attached`, `lib_from_temp`, `lib_deleted`, `anon_exec_memory`, `history_disabled`, `prompt_command_net`, `ld_library_path_temp`, `proc_dangerous_caps`, `proc_ambient_caps`.
New system rule IDs: `systemd_unit_no_package`, `pam_exec`, `pam_module_unusual`, `library_search_path`, `sysv_no_package`, `shell_history_disabled`, `hosts_override`, `dns_configuration`, `persistence_unavailable`, `package_ownership_unavailable`, `ctr_privileged`, `ctr_docker_sock`, `ctr_host_root_mount`, `ctr_dangerous_caps`, `ctr_host_namespaces`, `ctr_no_seccomp`, `ctr_no_apparmor`, `ctr_runs_as_root`, `ctr_devices`, `ctr_secrets_in_env`, `ctr_sock_perms`, `container_unavailable`. System findings appear in the existing System view and reports. The process allowlist applies to the new process rules; `systemd_unit_no_package` also accepts an exact unit path as `exe`. Docker/system advisories otherwise remain visible.

Source semantics: [Linux proc documentation](https://docs.kernel.org/filesystems/proc.html), [Docker security](https://docs.docker.com/engine/security/) and [Docker seccomp](https://docs.docker.com/engine/security/seccomp/).

## Detection limitations

This is a heuristic tool for initial triage, not an antivirus or an EDR.

- **Kernel-level rootkits** can hide processes, files and sockets directly in `/proc`. The scanner sees what the kernel shows. User-space rootkits that use `LD_PRELOAD` and `/etc/ld.so.preload` do not affect the scanner itself (a static Go binary without libc), but they can distort the output of `ps`, `ls` and other tools.
- **Snapshots, not events.** Scans run every `SSG_SCAN_INTERVAL` (30 s by default), so processes that live shorter than the interval may be missed. Complete launch auditing requires auditd or eBPF.
- **Limited file analysis.** Integrity checks cover selected package files; ELF analysis and optional webshell checks use bounded heuristics. They do not inspect every file or provide a general malware signature database. External IP reputation is not used. Command-line patterns (`stratum+tcp`, `/dev/tcp/`) can be evaded by renaming or obfuscation.
- **Privileges.** Without root, exe, cwd, fd and environ of other users' processes are unreadable. The same happens with `hidepid` on `/proc`, `kernel.yama.ptrace_scope=3` and strict AppArmor or SELinux profiles. The scanner reports this in a banner and in the process card.
- **Containers.** Inside a container the scanner sees only that container's PID namespace, so run it on the host. Exe and cwd paths of containerized processes are relative to the container filesystem, so comparisons with the host's system paths can be wrong.
- **False positives** are possible for developer tools (`go run` from `/tmp`, CI builds), custom services in non-standard directories, legitimate mining and `curl | sh` installers. The allowlist exists for these.
- **CPU%** is computed from the `utime+stime` delta between scans with `CLK_TCK=100`, which is the value on x86_64 and arm64 in Ubuntu and Debian. On first observation the average since process start is shown (marked with `*`).
- **Sockets** without a known owner (TIME_WAIT, kernel sockets, no privileges) are shown as "unknown". If a socket is shared by several processes (systemd socket activation, nginx master and workers), the Network table names the first owner found, while each process card shows the socket in full.
- **Open ports** are judged by the address a socket listens on and by ufw only. A service bound to the server's own private address (for example `172.31.5.10` on AWS or GCP) is shown as *private network*, although with the provider's 1:1 NAT it may be reachable from the internet through the public IP; check the provider's security groups. Rules added with `iptables`/`nftables` directly, firewalld and cloud firewalls are not read.
- Fields missing on older kernels (for example `NSpid` before 4.1) are tolerated: that information is simply not shown.

## Where it has been tested

| Environment | What was verified |
|---|---|
| Ubuntu 24.04.4 LTS, kernel 6.8.0, x86_64, 1 vCPU / 2 GB, Docker (test VPS) | installation with the README command; the service running under systemd restrictions (exe, fd and sockets read for every process, no restrictions); the dashboard over an SSH tunnel; `update.sh`, `rollback.sh` and `logs.sh`; history persisting across restarts; password login; refusal to start on a network address without a password or TLS; detection of harmless simulations (kworker masquerade from `/tmp`, a binary deleted after start, bash with input from a TCP socket); the terminal UI in tmux in both modes, its own scanning and connecting to the service through the socket (panels, tree, filter, details, help) |
| GitHub Actions `ubuntu-latest` | all tests, the real `/proc` test as root, a one-off scan of the runner, shellcheck |
| macOS | tests on a fake `/proc`, demo mode, the web dashboard in Chrome |

The quick terminal session and `scan --full` ran in a Debian 12 arm64 container with an isolated PID namespace. A complete Debian host installation with systemd and automatic rollback after startup failure remain unverified. Manual rollback was tested previously.

The VPS observations above cover earlier versions. For the current installation, open **Scanner** and compare CPU, RSS and task times under your own workload. Quick mode and full scans run different checks.

## Configuration

All variables are listed with detailed comments (in Russian) in [`.env.example`](.env.example). The main ones:

| Variable | Default | Purpose |
|---|---|---|
| `SSG_LISTEN_ADDR` | `127.0.0.1:8090` | web dashboard address (`off` disables the dashboard; the service keeps scanning) |
| `SSG_SOCKET_PATH` | `/run/serversecuritygo/api.sock` | terminal UI socket (`off` disables it) |
| `SSG_SCAN_INTERVAL` | `30s` | scan period (minimum `2s`) |
| `SSG_ROOTKIT_INTERVAL` | `10m` | pause after a complete PID sweep (minimum `1m`) |
| `SSG_INTEGRITY_INTERVAL` | `24h` | pause after package integrity verification (minimum `1m`) |
| `SSG_AUTH_PASSWORD_HASH` | — | password hash (`serversecuritygo hash-password`) |
| `SSG_ALLOWED_HOSTS` | — | allowed host names for network access |
| `SSG_TLS_CERT` / `SSG_TLS_KEY` | — | built-in HTTPS |
| `SSG_TRUST_PROXY_TLS` | `false` | HTTPS is terminated by a reverse proxy |
| `SSG_CPU_THRESHOLD` / `SSG_CPU_SUSTAIN_SCANS` | `80` / `10` | high load threshold and duration |
| `SSG_HISTORY_RETENTION` | `168h` | how long to keep data about exited processes |
| `SSG_ALLOWLIST_FILE` | `/opt/serversecuritygo/allowlist.json` | allowlist |
| `SSG_LANG` | — (auto) | default language: `ru` or `en` |
| `SSG_AUDIT_ENABLED` | `true` | security settings audit in the service |
| `SSG_AUDIT_INTERVAL` | `1h` | how often to repeat the audit (minimum `1m`) |
| `SSG_AUTH_LOG_DAYS` | `14` | how many days of the fail2ban log to analyze (1–365) |
| `SSG_METRICS_ENABLED` | `true` | server metrics collection (CPU, steal, memory, disks, network) |
| `SSG_METRICS_INTERVAL` | `5s` | metrics sampling period (minimum `1s`) |
| `SSG_METRICS_RETENTION` | `720h` | how long 15-minute metric aggregates are kept |
| `SSG_STEAL_THRESHOLD` | `10` | steal threshold, %, for the `steal_high` finding |
| `SSG_DISK_FULL_THRESHOLD` | `90` | used space or inodes, % (strictly above) |
| `SSG_NET_CONN_PER_IP` | `200` | connections from one address for `net_conn_flood_ip` |
| `SSG_NET_SURGE_FACTOR` | `5` | how many times the usual counts as a surge |
| `SSG_NET_TRUSTED_NETS` | — | trusted networks (CDN, proxy): never counted as flood sources |
| `SSG_NET_MAX_SOCKETS` | `100000` | combined TCP, UDP and Unix socket limit across all namespaces |

Exited-process history is limited to 4096 records and an 8 MiB budget (strings and accounting overhead). The oldest exited records are removed when either limit is reached, with a `history_trimmed` event; active processes are retained. Retention is a maximum age, not a guaranteed history depth. `state.json` is limited to 16 MiB: an oversized or unsafe file causes a startup error and remains untouched. Back up that file before moving it aside. New command lines redact quoted assignments; existing data and archives are not automatically scrubbed.

After editing `.env`, run `systemctl restart serversecuritygo`.

**Allowlist.** Copy [`allowlist.example.json`](allowlist.example.json) to `/opt/serversecuritygo/allowlist.json`. A rule sets `exe` and `name` (with `*` and `?` wildcards), `user` and a list of `rules` (indicator IDs). A rule with no conditions is ignored, so nothing gets suppressed by accident. A process sets its own name (`comm`), so a rule without `exe` matches only if the name also matches the executable's file name: a miner calling itself `node` is not covered by `{"name": "node"}`. For programs running on an interpreter (for example, `gunicorn` on Python), specify `exe`. The service warns about rules without `exe` in its log at startup.

## Language

Every text the user sees is available in English and Russian: the web dashboard and login page, the terminal UI, indicator titles, evidence, score explanations, recommendations, history events, scan warnings, `scan` and `--help` output, the service log and error messages.

- **Web dashboard.** The **English / Русский** button in the header (and on the login page) switches the language instantly; the choice is stored in the browser. Until the user picks a language, the dashboard uses `SSG_LANG`, or the browser language (`Accept-Language`) if it is not set.
- **Terminal UI.** The `L` key switches the language. The initial language is `SSG_LANG`, or the terminal locale (`LC_ALL`, `LC_MESSAGES`, `LANG`).
- **Command line and service log.** `SSG_LANG`, otherwise the locale. With an empty, `C` or `POSIX` locale (typical for systemd services) the output is in Russian, so set `SSG_LANG=en` in `/opt/serversecuritygo/.env` for an English service log.

The scanner stores texts as messages (a catalog key and arguments) and every client renders them in its own language, so two users can watch the same server in different languages at the same time. Translations live in [`internal/i18n`](internal/i18n): `catalog_*.go` holds Russian and English side by side, and tests check that every key has both translations with the same placeholders.

**JSON API.** Text fields (`title`, `evidence`, `recommendation`, `explanation`, `recommendations`, `warnings`, event `details`) are either a plain string (a fact from the system, such as a path) or a message object `{"key": "…", "args": […]}` (`{"sep": "…", "parts": […]}` for joined text). The catalog for one language is served at `GET /i18n/en.json` or `/i18n/ru.json`. `scan --format json` outputs ready-made text in the process language instead of message objects. Error messages of the API follow the `X-SSG-Lang` request header.

## Remote access

The recommended way is an SSH tunnel (see above): nothing is exposed.

If you need direct access, the service starts only when all of these conditions are met:

1. A password is set:
   ```bash
   /opt/serversecuritygo/bin/serversecuritygo hash-password
   # paste the printed SSG_AUTH_PASSWORD_HASH=... line into .env
   ```
2. The host name used to open the dashboard is set: `SSG_ALLOWED_HOSTS=mon.example.com`.
3. HTTPS is enabled: either `SSG_TLS_CERT` and `SSG_TLS_KEY`, or a reverse proxy with HTTPS plus `SSG_TRUST_PROXY_TLS=true`. Without application TLS, the listener must use loopback (`127.0.0.1` or `[::1]`), including with `SSG_TRUST_PROXY_TLS=true`. A network backend requires TLS between the proxy and the application.

Example for nginx: the application stays on `127.0.0.1:8090`, and nginx serves the dashboard over HTTPS. In `.env`, set `SSG_TRUST_PROXY_TLS=true` and a password. With `SSG_TRUST_PROXY_TLS=true` the service refuses to start without a password, because it cannot tell whether the proxy exposes it to the internet.

```nginx
server {
    listen 443 ssl;
    server_name mon.example.com;
    ssl_certificate     /etc/letsencrypt/live/mon.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mon.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_set_header Host 127.0.0.1;
        # Client address for login rate limiting: without it every
        # client looks like 127.0.0.1 and shares one counter.
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

The password is stored only as a PBKDF2-SHA256 hash (600,000 iterations). After five failed attempts, login from that address (for IPv6, from that /64 network) is blocked for 15 minutes. An attempt is counted before the password is checked, so parallel requests cannot bypass the limit, and no more than two passwords are checked at once. Behind a reverse proxy, the client address is taken from `X-Forwarded-For` set by the proxy (see the example above). Sessions live in memory, and cookies are marked `HttpOnly`, `SameSite=Strict` and `Secure`.

You can also restrict access by IP with a firewall, for example `ufw allow from <your IP> to any port 443`.

## Updating, rollback, removal, logs

Update and rollback restart and health-check the service only if it was active beforehand. A stopped service stays stopped. Installation does not capture a full host baseline automatically; create one when needed with `serversecuritygo baseline save --name installation`.

```bash
/opt/serversecuritygo/scripts/update.sh            # to the latest release
/opt/serversecuritygo/scripts/update.sh v1.2.2     # to a specific version
/opt/serversecuritygo/scripts/rollback.sh          # return to the version before the last update
/opt/serversecuritygo/scripts/logs.sh              # journal (last 100 lines, then follow)
/opt/serversecuritygo/scripts/logs.sh -p warning --since today
/opt/serversecuritygo/scripts/uninstall.sh         # remove the service, keep files and history
/opt/serversecuritygo/scripts/uninstall.sh --purge # also remove /opt/serversecuritygo and history
/opt/serversecuritygo/scripts/uninstall.sh --full  # complete removal (see below)
```

How updates are protected against failures:

- before updating, the history, `.env` and `allowlist.json` are archived to `/var/backups/serversecuritygo`, keeping the last 5 archives;
- the new binary is checked (`version`), and the old one is kept as `bin/serversecuritygo.prev`;
- after restart `/healthz` is checked; if the service does not come up, the previous version is restored automatically.
- once the sources are switched, the update is finished by the script from the new version, so its new steps take effect right away. The exception is updating from v0.1.x: the new script did not run there yet, so create the link `/usr/local/bin/serversecuritygo` manually (`ln -sfn /opt/serversecuritygo/bin/serversecuritygo /usr/local/bin/serversecuritygo`) or run `update.sh` again.

Backups are not deleted, even with `--purge`.

**Updating to v0.3.0 (English language).** Run `update.sh` as usual; no migration is needed, and the existing history is kept. After the update:

- the web dashboard opens in the browser language and has an **English / Русский** switch; in the terminal UI the language is switched with `L`;
- the service log stays in Russian unless you add `SSG_LANG=en` to `/opt/serversecuritygo/.env` and run `systemctl restart serversecuritygo`;
- if your own scripts read the JSON API, note that text fields may now be message objects (see [Language](#language)); `scan --format json` still outputs plain text.

### Complete removal

This removes the application as if it had never been on the server: the service and its traces in systemd, the link `/usr/local/bin/serversecuritygo`, `/opt/serversecuritygo`, the history in `/var/lib/serversecuritygo` and the backups in `/var/backups/serversecuritygo`. This cannot be undone.

```bash
/opt/serversecuritygo/scripts/uninstall.sh --full -y
```

If `/opt/serversecuritygo` has already been deleted or damaged, a single command does the same cleanup without the scripts:

```bash
systemctl disable --now serversecuritygo 2>/dev/null; \
rm -rf /etc/systemd/system/serversecuritygo.service /etc/systemd/system/serversecuritygo.service.d; \
systemctl daemon-reload; systemctl reset-failed serversecuritygo 2>/dev/null; \
[ -L /usr/local/bin/serversecuritygo ] && rm -f /usr/local/bin/serversecuritygo; \
rm -rf /opt/serversecuritygo /var/lib/serversecuritygo /var/backups/serversecuritygo /run/serversecuritygo
```

What the command leaves alone, and why:

- **the `git`, `curl` and `ca-certificates` packages.** The installer adds them only if they were missing, but other programs need them too. If you are sure you do not need them: `apt-get remove git curl`;
- **journald entries.** There is no way to delete one service's entries without wiping the whole system journal. They disappear on their own as the journal rotates.

To confirm that nothing is left:

```bash
systemctl status serversecuritygo        # Unit serversecuritygo.service could not be found.
ls -d /opt/serversecuritygo /var/lib/serversecuritygo /var/backups/serversecuritygo /usr/local/bin/serversecuritygo   # No such file or directory
```

Service status: `systemctl status serversecuritygo`.

## Console mode and demo

A one-off scan that does not touch the service history:

```bash
/opt/serversecuritygo/bin/serversecuritygo scan --env-file /opt/serversecuritygo/.env
/opt/serversecuritygo/bin/serversecuritygo scan --min-risk MEDIUM --sample 2s      # accurate CPU from two samples
/opt/serversecuritygo/bin/serversecuritygo scan --format json --min-risk INFO > scan.json
```

A one-off check of the security settings (SSH, accounts, sudo); `--all` also shows passed checks:

```bash
/opt/serversecuritygo/bin/serversecuritygo audit
/opt/serversecuritygo/bin/serversecuritygo audit --format json > audit.json
```

**Report formats.** `scan` and `audit` take `--format`:

| Format | For |
|---|---|
| `text` (default) | the terminal |
| `json` | scripts and Ansible: a stable schema with `schema_version`, `verdict`, `incomplete` |
| `html` | the server owner: one self-contained file (built-in CSS, no scripts, light and dark themes) with the verdict, summary, findings and recommendations |
| `md` | documentation or a ticket: Markdown tables, everything taken from the system is escaped |

`--output FILE` writes the report to a file with mode 600 (the report contains command lines and paths) instead of the screen. The file is replaced atomically; a symbolic link is refused, and a device such as `/dev/null` is written to directly:

```bash
serversecuritygo audit --format html --output /root/audit.html
serversecuritygo scan --format md --output /root/scan.md
```

**Exit codes** let you run the checks from cron, CI, Ansible or monitoring:

| Code | Meaning |
|---|---|
| `0` | no findings of the `--fail-on` level or higher |
| `1` | there are findings of the `--fail-on` level or higher (default `HIGH`) |
| `2` | error: `/proc` cannot be read at all, broken configuration, wrong flag |
| `3` | no such findings, but the check is incomplete: some data could not be read (run as root) |

`--fail-on` takes `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` or `none`. Findings take precedence over incompleteness: code 1 is returned even if some data was not read. `--fail-on none` makes the code independent of findings (only 2 and 3 remain). **Note for existing scripts:** `scan` used to always exit with 0; now it exits with 1 when there are HIGH or CRITICAL findings — add `--fail-on none` where the old behavior is needed. For `scan`, the level is the highest risk of a process or system finding (`--min-risk` only filters the output); for `audit`, the highest severity of a "fail" or "warning" check.

```bash
# daily at 6:00: the audit report into a file, a mail from cron if something is wrong
0 6 * * * /opt/serversecuritygo/bin/serversecuritygo audit --fail-on HIGH --format md --output /root/audit.md || echo "security settings need attention: /root/audit.md"
```

Demo mode with fictional data runs on Linux and macOS:

```bash
go run ./cmd/serversecuritygo demo --tui   # in the terminal
go run ./cmd/serversecuritygo demo         # in the browser: http://127.0.0.1:8090
```

## Building and testing

For a bounded repeatability run on the synthetic `/proc` fixture with temporary on-disk history, use the command below. It checks stable event counts and history reload; it does not measure real-world detection accuracy or replace long observation of a live service. Test directories are removed automatically. The ordinary test suite runs 30 iterations without waiting.

```bash
SSG_TEST_SOAK_DURATION=20m go test ./internal/scanner -run '^TestDiagnosticStability$' -count=1 -timeout 25m -v
```

Requires Go 1.27.5 or newer; there are no external modules.

```bash
make build        # bin/serversecuritygo for the current OS
make build-linux  # dist/serversecuritygo-linux-{amd64,arm64} + SHA256SUMS
make test         # go test -race ./...
make vet          # gofmt + go vet
```

Tests use a fake `/proc` tree (`internal/fakeproc`), so they pass on any OS. On Linux, `TestRealProc` additionally reads the real `/proc`. On every push and pull request, GitHub Actions runs the tests on Ubuntu, the `/proc` test as root, a one-off scan of the runner, shellcheck on the scripts and cross-compilation. A `v*` tag builds a release.

## Project layout

```
cmd/serversecuritygo/     entry point: tui (default), serve, scan, demo, hash-password, version
internal/
  procfs/                 reading /proc: stat, status, cmdline, exe, fd, ns, cgroup, net
  detect/                 rules, risk scoring, explanations, allowlist, system checks
  exposure/               open ports: reachability, dangerous services, ufw, published Docker ports
  audit/                  security settings audit: sshd_config, accounts, sudoers; background runner
  netload/                network load: half-open connections per port, sources, /proc/net counters, attack findings with holding
  metrics/                server metrics: CPU and steal, load, PSI, memory, partitions, disks, network; ring buffers and metrics.json
  fail2ban/               fail2ban: jail configuration, log parsing (incl. .gz), current bans, brute-force statistics
  report/                 scan and audit reports: text, JSON, HTML, Markdown; exit codes
  safefile/               safe reading of files an attacker may control (no symlinks, FIFOs, size limit)
  redact/                 masking secrets in command lines
  history/                process history and event log (state.json, events.jsonl)
  scanner/                periodic scanning: collect → analyze → history
  web/                    HTTP server, authentication, API; static/ holds the embedded web dashboard
  i18n/                   English and Russian translations, message type, language detection
  tui/                    terminal UI (no external libraries: termios, ANSI, mouse)
  view/                   data views shared by the web dashboard and the terminal UI
  config/                 settings from environment variables
  fakeproc/               fake /proc for tests and demo data
  model/                  shared data structures
deploy/serversecuritygo.service   hardened systemd unit
scripts/                  install.sh, update.sh, rollback.sh, uninstall.sh, logs.sh, lib.sh
.env.example              all settings with comments
allowlist.example.json    allowlist example
.github/workflows/        CI and releases
```

API (JSON, for automation; text fields are described in [Language](#language)): `GET /api/status`, `/api/processes`, `/api/process/{key}`, `/api/tree`, `/api/connections`, `/api/exposure`, `/api/audit`, `/api/fail2ban`, `/api/metrics?range=1h|24h|30d`, `/api/netload`, `/api/events?limit=N`, `/api/system`, `/api/ufw`, `/api/logins`, `/api/timeline`, `/api/changes`, `/api/learning`, `POST /api/rescan` and `POST /api/audit/run` (with the `X-CSRF-Token` header from `/api/status`), `GET /healthz`.

## Security

- Read-only: the code contains no kill calls, file deletion or network rule changes.
- The terminal UI gets its data through a Unix socket with mode `600` in a `700` directory. The file permissions are the authorization, so only root can connect. Control characters from process names and command lines are never written to the terminal, so a process name cannot execute an escape sequence in your terminal.
- By default the web dashboard listens only on `127.0.0.1`. A network address will not start without a password, `SSG_ALLOWED_HOSTS` and HTTPS.
- Without a password, the dashboard is available only to users listed in `SSG_LOCAL_UIDS` (root by default): the owner of every loopback connection is looked up in `/proc/net/tcp`, and everyone else gets 403. Otherwise any local user could read what the service collects as root: paths, open files and sockets of other users' processes, and check results.
- A `Host` header check protects against DNS rebinding, a CSRF token protects every POST request, and CSP forbids inline scripts. Process names and command lines are rendered as text only, so an attacker cannot inject HTML through the name of their process.
- Secrets in command lines are masked **before** analysis, storage and output: `--password=…`, mysql `-pPASSWORD`, `user:pass@` in URLs, `*_TOKEN=…`, AWS and GitHub keys, JWTs, bot tokens. Environment variable values never reach the history. Passwords, cookies and command lines are never written to the log.
- The service runs as root, because otherwise other users' processes are invisible, but with reduced capabilities: `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. The filesystem is read-only for the service except `/var/lib/serversecuritygo`, and it runs with `NoNewPrivileges`, a system call filter, and the limits `MemoryMax=256M` and `CPUQuota=50%`.

## Contributing

Contributions are very welcome! We gratefully accept bug reports, false-positive reports, ideas and pull requests.

- Before you start, please read the [contributing guidelines](CONTRIBUTING.md#english) and the [code of conduct](CODE_OF_CONDUCT.md#english).
- For bugs and suggestions, please [open an issue](https://github.com/Zagorsky17/ServerSecurityGo/issues/new/choose); templates are provided.
- **Please do not report vulnerabilities in public issues.** See [SECURITY.md](SECURITY.md#english) for how to report them.

## License

MIT, see [LICENSE](LICENSE).

### Login records and incident investigation

The **Logins** panel reads local SSH authentication, sudo/su and account-management events, wtmp/btmp/utmp and sparse lastlog records. SSH SHA256 fingerprints are matched to each user's `authorized_keys`. Failed attempts are aggregated by IP, user and hour. The service retains seen IPs in `auth-state.json`; the initial import establishes a baseline rather than treating every address as new. Retention is the shorter of `SSG_AUTH_LOG_DAYS` and `SSG_HISTORY_RETENTION`. `SSG_AUTH_LOG_ENABLED=false` disables this collector.

The **Timeline** panel and `/api/timeline?since=48h` combine process history, login events and recent file metadata. `/api/logins` uses the same authentication as other APIs. File ctime is an inode change time, not a creation time: chmod/chown and package maintenance also change it. A recent ctime with an old mtime is context for investigation, not proof of timestomping. Package-update windows are approximate and do not suppress findings.

File metadata is collected by a separate hourly worker so traversal does not delay process scans or watchdog heartbeats. Timeline reports the initial scan as pending until its result is available.

```sh
serversecuritygo triage --format html --output /root/triage.html
serversecuritygo triage --full --format json --output /root/triage.json
serversecuritygo timeline --since 48h --format md --output /root/timeline.md
serversecuritygo recent --days 3 --format json --output /root/recent.json
serversecuritygo collect --output /var/backups/serversecuritygo/evidence.tar.gz
```

`triage` includes the process scan, configuration audit, authentication records, recent files and ten priority checks with shell-quoted verification commands. `--full` waits for the PID sweep, selected dpkg integrity checks and the bounded SUID/capability inventory. Verification commands are displayed, never executed. Reports support text/JSON/HTML/Markdown and the existing `--fail-on` exit codes. With `SSG_HOST_ROOT` pointing to an image and the default `/proc`, investigation commands exclude the analysis machine's live processes and clearly report unavailable live checks. One-shot commands do not write service history or authentication baselines.

`collect` creates a new archive, refuses overwrite, requires a private destination directory (700), and writes the archive and entries with mode 600. It includes process/network/audit data, bounded persistence and log copies, maps, environment **names with every value omitted**, executable SHA256 hashes and copies of deleted/memfd executables when accessible. `/proc/PID/exe` is the only intentional file-symlink exception; PID identity and executable metadata are rechecked. `MANIFEST.sha256` hashes the stored archive members; `collection.json` records omissions. The CLI also prints the archive SHA256. Do not execute collected binaries. Collection is CLI-only; no archive download or collection endpoint is enabled in the web panel.

The default total collection budget is 500 MiB (`SSG_COLLECT_MAX_MB`), with 50 MiB per executable (`SSG_COLLECT_MAX_BINARY_MB`) and a three-minute deadline. The total budget bounds compressed output, uncompressed members and executable reads; individual configuration/log files are limited to 2 MiB. Private keys, shadow/gshadow and `.env` files are excluded; recognized secrets in text are masked. Archives still contain personal data and potentially sensitive commands; keep them private. A manifest demonstrates consistency of captured bytes, not host authenticity or an atomic filesystem snapshot.

Authentication reads have byte/event bounds: at most 5,000 events and keys, fixed auth.log rotations (`.1`, `.2.gz`), and explicit incomplete warnings for unavailable or over-limit sources. glibc little-endian amd64 and arm64 accounting layouts are supported; unknown image architectures are not guessed. Binary journald parsing remains a later stage: hosts without auth.log have limited authentication visibility. SSH key options/custom `AuthorizedKeysFile`, journal-vacuum intent and all log-rotation schemes cannot be inferred reliably. Journal-size decreases and shell-history suppression require review; empty logs alone are not proof of deletion. Recent-file scans stop at 100,000 paths, 10,000 results or ten seconds and do not traverse symlinks. The service refreshes that metadata hourly; the timeline contains only available, retained observations.

New finding IDs: `login_new_ip`, `login_password_root`, `login_after_bruteforce`, `login_unusual_time`, `login_service_account`, `log_wtmp_truncated`, `log_wtmp_gap`, `log_authlog_truncated`, `log_history_null`, `log_journal_vacuum`, `log_utmp_missing`. A service-account authentication is LOW without a confirmed terminal and HIGH when a session TTY is matched. A successful login after at least ten failures from the same IP within ten minutes is flagged; shared NAT addresses and administrator activity must be considered. Local checks cannot establish trust after kernel compromise: preserve a disk image and analyze it independently.

Accounting layouts follow the [glibc utmp definitions](https://github.com/bminor/glibc/blob/master/bits/utmp.h) and [aarch64 ABI definitions](https://github.com/bminor/glibc/blob/master/sysdeps/aarch64/bits/wordsize.h), checked on 2026-11-16. Linux CI compares a C-generated accounting record against the Go parser and collects a deleted executable from an isolated test process.

### Finding cards, hardening and baseline changes

Process, system and audit cards include an explanation, legitimate causes, verification commands, recommendations, contextual MITRE ATT&CK links and up to eight related events from the latest 2,000 retained records. Process history uses PID plus start time; file history uses the path. ATT&CK mappings and file package ownership do not prove compromise or integrity. Commands are displayed only.

The audit now covers kernel hardening, temporary mounts and sensitive permissions, SUID/SGID and file capabilities, reboot markers, newer installed kernels of the same flavor, local APT metadata age, unattended-upgrades configuration, distribution support windows and saved firewall configuration. `audit --full` waits for the filesystem inventory; a quick audit explicitly reports those checks as unknown. Unknown also covers unsupported syntax and missing sources, not just insufficient privileges. UFW/nftables checks do not inspect effective kernel rules or a provider firewall. Pending security-package counts and netlink rule enumeration remain deferred.

The filesystem worker runs independently every six hours at 2,000 paths/second. Set `SSG_FS_SCAN_INTERVAL`, `SSG_FS_SCAN_RATE`, comma-separated `SSG_FS_SCAN_EXCLUDE` and `SSG_FS_SCAN_MOUNTS` for additional mount roots. It covers the root filesystem and `/dev/shm`, stays on each selected filesystem, does not follow symlinks, and excludes `/proc`, `/sys`, `/dev` outside `/dev/shm`, `/run`, Docker/container storage and network/FUSE mounts. Limits are two million paths, 10,000 privileged files/findings, depth 128 and 30 minutes; limits, cancellation and unreadable sources produce an incomplete report. The first complete inventory is stored in `baseline.json`; newly added privilege bits produce `fs_privilege_new`. Package ownership is a separate observation, not a trusted signature. New finding IDs: `fs_suid_inventory`, `fs_capabilities`, `fs_world_writable_system`, `fs_unowned`, `fs_privilege_new`, `fs_inventory_pending`, `fs_inventory_unavailable`, `new_public_listener`, `ports_baseline_unavailable`.

After each completed filesystem scan, the service automatically refreshes four dependent checks: `fs_world_writable_system`, `fs_unowned`, `fs_suid_inventory` and `fs_capabilities`. This also works in local TUI mode. Refresh uses the collected inventory without starting another scan or rereading unrelated settings. Scheduled and manual full audits remain available. Runs are serialized, notifications coalesce, and the same report is not processed twice. Incomplete inventory retains `unknown` where no confirmed dangerous finding exists; an observed HIGH/CRITICAL finding remains `fail`.

Web and TUI separately show full-audit time, the collection start time of the inventory used, and completeness within its configured scope. This exposes source age: full-audit time does not imply fresh filesystem data. In the service API, `inventorySource` contains `ready`, `time` and `incomplete`; audit and summary `updatedAt` also changes on partial refresh so TUI invalidates its cache. Older services without these fields remain supported but cannot provide separate source freshness. No external requests or new settings are added.

```sh
serversecuritygo audit --full --format json --output /root/audit.json
serversecuritygo baseline save --name before-upgrade
serversecuritygo baseline list
serversecuritygo diff --from before-upgrade --to now --format json --output /root/diff.json
serversecuritygo baseline accept --ports
```

Snapshots live in `SSG_DATA_DIR/baselines` (directory 700, files 600); named snapshots never overwrite existing files. Saving or comparing to `now` waits for the bounded filesystem inventory. Sections cover local users/groups, public listeners and their executable owners, saved systemd units/services, SUID/SGID, capabilities, default authorized-key fingerprints, loaded module names, selected critical executable hashes and audit statuses. Password hashes, key material, comments and unit contents are not stored. A matching `machine-id` is required; only complete sections with identical scope are compared. Unavailable sections cannot generate removal claims. These are observations taken over time, not an atomic or independently trusted host image.

The service creates `installation` on the first available inventory if the snapshot is missing. The installer only prints the command for manual capture. The service adds weekly snapshots, retaining 12, without deleting manually named snapshots. `/api/changes` and the **Changes** web/TUI panel show installation and seven-day comparisons, refreshed hourly using the latest filesystem inventory (normally up to six hours old). The seven-day view selects the latest available snapshot before its cutoff and shows the actual comparison dates; before sufficient history exists it reports missing data.

A complete initial public-port section establishes expected protocol/address/port/executable tuples. A new tuple produces a HIGH `new_public_listener` and a `listen` event. `baseline accept --ports` replaces only that expectation after operator review; it requires complete socket tables and known executable owners and takes effect in the service within a minute. Unknown owners, including Docker publications without a visible executable, prevent acceptance. It does not change firewall rules or suppress other findings.

The offline support table was checked on 2026-11-18 against [Ubuntu release information](https://ubuntu.com/project/docs/release-team/list-of-releases/) and [Debian releases](https://www.debian.org/releases/). It distinguishes Ubuntu standard support and Debian LTS from separately purchased Pro/ESM/ELTS coverage, which must be verified by the administrator. File capabilities follow the [Linux VFS capability format](https://github.com/torvalds/linux/blob/master/include/uapi/linux/capability.h), including revisions 1–3.

### Change priority and evidence

The system list shows CRITICAL findings first, then unsuppressed `new_public_listener`, `fs_privilege_new` and `ssh_keys_recent`, then other findings by risk. **Change — review first** controls review order without raising severity or proving an attack. Snapshot comparisons prioritize changes to ports, SSH keys, SUID/SGID and capabilities; incomplete or incompatible sections cannot produce these differences.

Web and TUI cards separate observed evidence, risk and consequences, confidence and limitations, and verification commands. `fs_privilege_new` shows before/after privileges; absence from the baseline privileged-file list does not prove that the file itself was absent. Package ownership does not dismiss the warning. `ssh_keys_recent` uses mtime alone and cannot confirm changed keys: compare fingerprints with approved keys and complete compatible snapshots. A new public listener does not prove external reachability.

Confidence describes evidence and limits without attack-probability percentages. Commands are displayed only, with shell-quoted paths. `explain` also includes these explanations. JSON adds `reviewFirst` and `confidence` to finding context, and `reviewFirst` to snapshot changes. Data from an older service lacks the new explanations and markers.

### Allowlist review, learning and additional detectors

Process finding cards offer **This is legitimate** for eligible signals: a JSON fragment constrained to the exact executable, user and finding ID. `"exact": true` prevents `*`, `?` or `[` in a filename from becoming allowlist wildcards. Review the fragment and merge its rule into your existing allowlist yourself; copying it changes nothing. Critical processes, strong signals, informational and already suppressed findings do not produce suggestions. System and audit findings have no automatic allowlist action.

`SSG_LEARNING_HOURS=0` disables learning by default; set 1–168 hours to collect review candidates. A candidate requires at least three observations over five minutes, a process rated at most LOW, and a weak finding (weight at most 10). It must still be eligible in the current scan; escalation to HIGH/CRITICAL or a strong signal removes it. The initial learning window and counts survive restarts in `learning.json`; changing the setting does not restart that window. Learning never lowers a score, accepts a baseline or edits an allowlist. After candidate review, the panel also offers a text-only `baseline save` command to retain a named snapshot of the whole current system; it neither accepts ports nor suppresses detections. The **Learning** panel, `/api/learning` and TUI show candidates and warnings about broad rules. A rule with no matching observed finding for 30 calendar days is flagged for review; downtime counts, so this is not proof that the rule is obsolete. State is limited to 1,000 candidates and 1,000 rule-usage records; invalid state is reported and preserved.

New process/system observations are `bpf_unexpected`, `raw_packet_socket`, `iface_promisc`, `exe_packed`, `exe_static_in_temp` and optional `webshell_pattern`. eBPF data comes only from visible process descriptors and `fdinfo`: it does not enumerate all loaded programs or establish attachment. AF_PACKET tables are joined to visible descriptor owners; no packets are captured. Known packaged tools with root-owned executable files without group/world write permissions lower these signals, but package ownership is not proof of integrity. Promiscuous mode also occurs with bridges and virtualization. Existing independent-category scoring still applies; one strong category alone cannot make a process HIGH.

ELF inspection runs separately at startup and hourly, with limits of 256 unique executables, 32 MiB per file, 64 MiB total and a one-minute work budget. Cached results require the same process generation, path, device/inode, ctime, size and mtime and expire after two hours. New or changed processes awaiting inspection are explicitly incomplete. UPX detection requires consistent ELF architecture, loader/program headers and a checksummed pack header near the end of the file (`upx-header`). A literal `UPX!` or an `UPX` section name alone does not raise risk. Supported pack-header versions are 11–14, with at most 8 KiB of trailing zeros; modified or unsupported layouts may be missed. A match still requires provenance review; entropy alone is INFO. Files are never executed or unpacked. eBPF reads are limited to 128 descriptors per process and 2,048 per scan; AF_PACKET collection to 128 namespaces and 10,000 rows per scan. `advanced_pending`, `advanced_process_pending`, `advanced_unavailable`, `packet_inventory_unavailable` and `promisc_unavailable` describe missing coverage.

`SSG_WEBSHELL_ENABLED=false` is the default. When enabled, the worker runs only if nginx, Apache/httpd or PHP-FPM is observed. It reads static `root`/`DocumentRoot` paths under local server configurations and `/var/www`, then inspects `.php`, `.jsp` and `.aspx` modified within `SSG_WEBSHELL_DAYS` (default 7, range 1–365). Bounds: 32 roots, 100,000 paths, 1 MiB per content file, 16 MiB of content and 1,000 findings; configuration discovery is capped at 256 files of 256 KiB. Symlinks are not followed, variable roots are unsupported and reported incomplete, and container-private paths may be invisible. Findings contain pattern IDs, not source content or extracted secrets. Matches are INFO/MEDIUM review leads, including legitimate administration code; links to `web_spawns_shell` provide context, not proof that the file caused execution.

### SARIF and installation diagnostics

```sh
serversecuritygo scan --full --format sarif --output /root/scan.sarif --min-risk INFO
serversecuritygo audit --full --format sarif --output /root/audit.sarif
serversecuritygo triage --full --format sarif --output /root/triage.sarif
serversecuritygo explain exe_memfd
serversecuritygo explain kern_aslr --format json
serversecuritygo doctor --format json --output /root/doctor.json
```

SARIF 2.1.0 is a local export for `scan`, `audit` and `triage`, with rule IDs, levels, escaped file URIs, ATT&CK IDs in `properties.attack`, explicit suppressions and incomplete-run status. Audit pass, informational, unknown and not-applicable results remain distinct. Existing exit-code and risk-filter rules still apply. The application neither uploads the report nor connects to integrations. Output files use mode 600.

`explain` reads the bundled rule/check catalogue without scanning the host. Placeholders `{N}` in reference text are values supplied by a concrete finding. `doctor` reads installation paths and permissions, the main systemd unit, a sample of up to 32 other processes, auth.log availability, kernel release and dpkg metadata. It executes no commands and changes no permissions. It cannot prove service readiness, loaded unit/drop-in correctness, access to every process or CVE patch status; its recommendations explain the follow-up checks. An image configured through `SSG_HOST_ROOT` never silently uses the workstation's default `/proc`. Process search in web and TUI includes finding IDs, users, containers and local/remote ports.

### Grouped filesystem findings

The System section groups repeated `fs_unowned` findings by directory and UID/GID. This finding means that a UID or GID was not found in the local `/etc/passwd` and `/etc/group` files; it does not describe package ownership or prove compromise. Group directories use at most the first three components of the parent path: `/usr/local/include/node/a.h`, for example, belongs to `/usr/local/include`. Different risk levels and suppression states remain separate.

Repeated MEDIUM and LOW findings with the same rule, risk, suppression and review priority can also share a row. HIGH, CRITICAL and incomplete findings remain separate. Rule groups carry `rule`. Use `indices` to retrieve the original records.

In the web panel, select a group title to open its original findings; the button above the table returns to groups. In the TUI, Enter opens the file list, then Enter opens a selected file's details; Left or Esc from the file list returns to groups. `/` searches every original path, finding ID, risk level and evidence, including UID/GID. `y` copies the group directory or selected file path; `Y` copies the group's findings or an individual finding as JSON, subject to the terminal's clipboard capacity. Data refreshes preserve the selected group while it exists.

Grouping only changes presentation: original findings, history, risk ratings and CLI reports remain intact. `GET /api/system` still returns the complete `findings` array; the additional `groups` array contains `key` (opaque identifier), `rule` (when grouped by rule), `directory`, `owner` and `indices`, which are zero-based indices into `findings` in that same response. The TUI also builds groups when connected to older services; the web panel falls back to the ordinary list when `groups` is absent.

### Refreshing large reports

System findings, audit, UFW and snapshot comparisons support conditional GET using `ETag` / `If-None-Match`. An unchanged report returns `304` without a body; web and TUI reuse the parsed data. Caches exist only in memory and HTTP responses retain `Cache-Control: no-store`. The server retains one latest version of five representations (full/summary system reports, audit, UFW, changes), capped at 8 MiB of JSON each; larger responses bypass server storage. The immutable source structures are also retained until replacement. Changed evidence, warnings, audit state or source completeness updates the response even when full-audit time stays unchanged.

Web requests `/api/system?summary=1` for risk, titles, IDs and paths. The **Details** button fetches a finding's evidence, recommendations and commands from `/api/system/detail?index=N&revision=REVISION`, using values from the list response. If that report has changed, the server returns `409` and asks the user to refresh the list. Full `/api/system` remains available for TUI and other clients. TUI fetches it in full initially and then uses conditional requests; process cards still load when selected. Older services without ETags or the summary representation fall back to full transfers.

`/api/status` is fetched on every refresh. `304` means only that a report is unchanged, not that scanning is fresh: stale data, incomplete sources and connection errors stay visible. Web skips rebuilding an unchanged table during automatic refresh but updates the summary; filters, sorting and language changes still redraw it. Dynamic processes, events and metrics are outside this cache.
