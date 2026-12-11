# Changelog

## 1.0.0 (2026-12-12)

First proper release.

- `ssh-bruteforce-detector` command, installable with pip
- detects failed passwords, invalid users and preauth disconnects
- CRITICAL level when an IP fails and then logs in
- sliding time window with `--threshold` and `--window`
- live mode (`--follow`) that survives log rotation
- reads `.gz` rotated logs and stdin (journalctl)
- IPv4 and IPv6, classic and ISO timestamps
- table, JSON and CSV output
- `--whitelist` for trusted IPs/networks
- prints iptables, ufw or nft block commands (never runs them)
- `--exit-code` for cron and scripts
