# ssh-bruteforce-detector

A small Python script that reads a Linux `auth.log` and finds IPs that are trying to brute-force SSH.

I made this while working with Wazuh for my semester project. Wazuh already has rules for this, but I wanted to understand what those rules are actually doing underneath, so I wrote a simple version myself.

## What it does

- Parses `Failed password` and `Accepted` lines from sshd logs
- Counts failed logins per IP
- Uses a sliding time window to check how many fails happened close together (so a slow attacker and a fast one are treated differently)
- Gives each IP a level:
  - **CRITICAL**: the IP failed many times and then logged in successfully (probably a guessed password)
  - **HIGH**: very fast burst (3x the threshold or more)
  - **MEDIUM**: crossed the threshold
- Prints `iptables` rules you could use to block the IPs

No external libraries needed, only the Python standard library.

## How to run

```bash
python detector.py sample_logs/auth.log --year 2026
```

Options:

| flag | default | meaning |
|------|---------|---------|
| `--threshold` | 5 | number of fails needed to flag an IP |
| `--window` | 60 | time window in seconds |
| `--year` | current year | auth.log doesn't store the year, so you pass it |

On a real Linux machine you can run it on the real log (needs sudo):

```bash
sudo python3 detector.py /var/log/auth.log
```

## Example output

```
Rule: 5+ failed logins within 60s

LEVEL    IP                FAILS  BURST  USERS TRIED
----------------------------------------------------------------------
CRITICAL 103.75.190.12         7      7  deploy
HIGH     185.220.101.34       27     27  admin, guest, oracle, pi ...

[!] 103.75.190.12 got in as 'deploy' after 7 failed tries. Check this account now.
```

The sample log also has a "slow" attacker (`61.177.172.90`) who tries once every 4 minutes. With a 60s window it is not flagged. With `--window 3600` it shows up as MEDIUM. This is why attackers sometimes go slow: it gets past simple threshold rules.

## How the sliding window works

Sort all fail timestamps for one IP. Keep two pointers, `start` and `end`. Move `end` forward one by one, and if the gap between `times[end]` and `times[start]` is bigger than the window, move `start` forward. The biggest `end - start + 1` you see is the biggest burst. It's O(n) after sorting.

## The sample log

`sample_logs/auth.log` is a fake log I generated. The IPs are just examples, so don't block them for real based on this file.

## Things I want to add

- [ ] Read logs live (like `tail -f`) instead of only once
- [ ] Output JSON so it can go into ELK/Kibana
- [ ] Look up the country of each IP
