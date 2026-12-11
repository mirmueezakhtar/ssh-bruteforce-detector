# ssh-bruteforce-detector

![tests](https://github.com/mirmueezakhtar/ssh-bruteforce-detector/actions/workflows/tests.yml/badge.svg)

A command line tool that reads your SSH logs and tells you which IPs are trying to brute-force your server, and whether any of them actually got in.

If you've ever looked at `/var/log/auth.log` on a VPS, you know it's full of bots trying `root`, `admin`, `ubuntu` all day. This tool sums that up in one table. It can also watch the log live and alert you the moment an IP crosses the limit.

I started it while working with Wazuh in a semester project. I wanted to understand what a brute-force rule actually does, so I wrote my own, and then kept adding things until it was useful on my own server.

No dependencies, just Python 3.10+.

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/ssh-bruteforce-detector.git
```

Or clone and run it without installing:

```bash
git clone https://github.com/mirmueezakhtar/ssh-bruteforce-detector.git
cd ssh-bruteforce-detector
PYTHONPATH=src python3 -m ssh_bruteforce_detector sample_logs/auth.log --year 2026
```

## Usage

Scan the system log. It finds `/var/log/auth.log` (Ubuntu/Debian) or `/var/log/secure` (RHEL/Fedora) by itself:

```bash
sudo ssh-bruteforce-detector
```

Try it on the sample log in this repo:

```bash
ssh-bruteforce-detector sample_logs/auth.log --year 2026 --block ufw
```

```
Rule: 5+ failed logins within 60s

LEVEL     IP                                        FAILS  BURST  USERS TRIED
------------------------------------------------------------------------------------------
CRITICAL  103.75.190.12                                 7      7  deploy
HIGH      185.220.101.34                               27     27  admin, guest, oracle, pi +5 more
MEDIUM    2001:db8:85a3::8a2e:370:7334                  6      6  admin, git, root, ubuntu

[!] 103.75.190.12 logged in as deploy after 7 failed attempts. Check those accounts.

Block commands (ufw):
  ufw deny from 103.75.190.12 to any port 22
  ufw deny from 185.220.101.34 to any port 22
  ufw deny from 2001:db8:85a3::8a2e:370:7334 to any port 22
```

Watch live (like `tail -f`):

```bash
sudo ssh-bruteforce-detector -f /var/log/auth.log --block iptables
```

```
Watching /var/log/auth.log (Ctrl+C to stop)...
[03:23:12] MEDIUM: 45.9.9.9 - 5 fails in 60s
          iptables -A INPUT -s 45.9.9.9 -p tcp --dport 22 -j DROP
[03:23:14] CRITICAL: 45.9.9.9 - 6 fails in 60s, then LOGGED IN as root
```

It handles log rotation, so it keeps working after logrotate swaps the file at midnight.

More examples:

```bash
# old rotated logs too (.gz works)
sudo ssh-bruteforce-detector /var/log/auth.log /var/log/auth.log.1 /var/log/auth.log.2.gz

# systems that only have journald
journalctl -u ssh -o short-iso --since today | ssh-bruteforce-detector -

# stricter rule: 3 fails in 5 minutes, ignore my office network
ssh-bruteforce-detector auth.log -t 3 -w 300 --whitelist 192.168.1.0/24

# JSON for scripts / ELK, CSV for Excel
ssh-bruteforce-detector auth.log --format json > report.json
ssh-bruteforce-detector auth.log --format csv > report.csv
```

Use it in cron: `--exit-code` returns 1 if anything was flagged.

```bash
ssh-bruteforce-detector /var/log/auth.log --exit-code || mail -s "ssh attack" me@example.com < /dev/null
```

## Options

| option | default | what it does |
|---|---|---|
| `-t, --threshold` | 5 | failed logins needed to flag an IP |
| `-w, --window` | 60 | time window in seconds |
| `-f, --follow` | off | watch the file and alert live |
| `--format` | table | `table`, `json` or `csv` |
| `--whitelist` | none | IP or CIDR to never flag (can repeat) |
| `--block` | none | print `iptables`, `ufw` or `nft` block commands |
| `--year` | this year | syslog lines don't include the year |
| `--exit-code` | off | exit 1 if something was flagged |

It only prints firewall commands and never runs them. I didn't want a tool that can lock you out of your own server because of one wrong whitelist.

## Levels

- **CRITICAL**: the IP failed and then logged in successfully. Either the password was guessed, or it's you and you typed it wrong a lot. Check it either way.
- **HIGH**: burst is 3x the threshold or more (an obvious bot)
- **MEDIUM**: crossed the threshold

## How it works

**Parsing.** Regex on sshd lines: `Failed password`, `Invalid user`, `Connection closed by authenticating user ... [preauth]` (the newer OpenSSH key-only setups log this), and `Accepted`. It supports both the old `Dec 11 02:14:07` timestamps and the newer `2026-12-11T02:14:07+05:00` format, and IPv4 and IPv6.

**Duplicates.** One attempt on a wrong username usually writes two lines (`Invalid user bob` and then `Failed password for invalid user bob`). If the same IP and user show up from different patterns within 2 seconds, it's counted once. Without this, the sample log showed 51 fails for an IP that actually tried 27 times.

**Sliding window.** Each IP keeps a queue of recent fail times. A new fail is added to the back, and anything older than `window` seconds is popped from the front. The queue length is the current burst, and the biggest burst seen is what gets compared to the threshold. That's O(1) per line, so it's fine on big logs and in live mode.

A bot trying once every 4 minutes won't trigger a 60s rule. The sample log has one of those (`61.177.172.90`). Run with `-w 3600` and it shows up. Real attackers do this on purpose to get past simple rules like fail2ban's defaults.

## Project layout

```
src/ssh_bruteforce_detector/
    parser.py     log line -> Event
    detector.py   per-IP state, sliding window, levels
    report.py     table / json / csv / firewall commands
    cli.py        arguments, file reading, follow mode
tests/            pytest tests
sample_logs/      fake auth.log for trying it out
```

## Run the tests

```bash
pip install -e . pytest
pytest
```

## Limitations

- It doesn't block anything by itself (on purpose, see above). For automatic blocking use fail2ban. This is more for seeing what's going on.
- Syslog timestamps have no year, so logs that cross New Year need `--year` set right.
- Only sshd. No web server or FTP logs.

## Things I want to add

- [ ] GeoIP country column (offline database)
- [ ] Telegram / webhook alert in follow mode
- [ ] Detect password spraying (many IPs, same username)

## License

MIT
