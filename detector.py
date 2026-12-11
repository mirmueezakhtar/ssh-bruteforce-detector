"""
ssh-bruteforce-detector

Reads a Linux auth.log file and finds IPs that look like they are
brute-forcing SSH (lots of failed logins in a short time).

Usage:
    python detector.py sample_logs/auth.log
    python detector.py sample_logs/auth.log --threshold 5 --window 60
"""

import argparse
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# Example lines we care about:
# Dec 11 02:14:07 server sshd[1234]: Failed password for root from 45.13.2.9 port 51122 ssh2
# Dec 11 02:14:09 server sshd[1234]: Failed password for invalid user admin from 45.13.2.9 port 51130 ssh2
# Dec 11 02:20:01 server sshd[1290]: Accepted password for mueez from 10.0.0.5 port 50022 ssh2
FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
ACCEPTED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Accepted \w+ for "
    r"(?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_time(ts, year):
    # auth.log has no year in it, so we pass one in
    return datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")


def read_log(path, year):
    failed = defaultdict(list)   # ip -> list of (time, user)
    accepted = defaultdict(list) # ip -> list of (time, user)

    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = FAILED_RE.search(line)
            if m:
                failed[m["ip"]].append((parse_time(m["ts"], year), m["user"]))
                continue
            m = ACCEPTED_RE.search(line)
            if m:
                accepted[m["ip"]].append((parse_time(m["ts"], year), m["user"]))
    return failed, accepted


def max_in_window(times, window):
    """Sliding window: biggest number of attempts inside any `window` period."""
    times = sorted(times)
    best, start = 0, 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(failed, accepted, threshold, window_sec):
    window = timedelta(seconds=window_sec)
    results = []
    for ip, attempts in failed.items():
        times = [t for t, _ in attempts]
        burst = max_in_window(times, window)
        if burst < threshold:
            continue

        users = sorted({u for _, u in attempts})
        last_fail = max(times)
        # if the same IP logged in successfully after failing, that's the scary case
        success_after = [u for t, u in accepted.get(ip, []) if t >= min(times)]

        if success_after:
            level = "CRITICAL"
        elif burst >= threshold * 3:
            level = "HIGH"
        else:
            level = "MEDIUM"

        results.append({
            "ip": ip,
            "total": len(attempts),
            "burst": burst,
            "users": users,
            "first": min(times),
            "last": last_fail,
            "level": level,
            "success_as": success_after,
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    results.sort(key=lambda r: (order[r["level"]], -r["total"]))
    return results


def print_report(results, threshold, window_sec):
    print(f"\nRule: {threshold}+ failed logins within {window_sec}s\n")
    if not results:
        print("No suspicious IPs found.")
        return

    print(f"{'LEVEL':<9}{'IP':<17}{'FAILS':>6}{'BURST':>7}  USERS TRIED")
    print("-" * 70)
    for r in results:
        users = ", ".join(r["users"][:4]) + (" ..." if len(r["users"]) > 4 else "")
        print(f"{r['level']:<9}{r['ip']:<17}{r['total']:>6}{r['burst']:>7}  {users}")

    for r in results:
        if r["success_as"]:
            print(f"\n[!] {r['ip']} got in as '{r['success_as'][0]}' after "
                  f"{r['total']} failed tries. Check this account now.")

    print("\nSuggested block list (iptables):")
    for r in results:
        print(f"  iptables -A INPUT -s {r['ip']} -p tcp --dport 22 -j DROP")


def main():
    ap = argparse.ArgumentParser(description="Detect SSH brute force in auth.log")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5, help="fails needed to flag an IP")
    ap.add_argument("--window", type=int, default=60, help="time window in seconds")
    ap.add_argument("--year", type=int, default=datetime.now().year)
    args = ap.parse_args()

    try:
        failed, accepted = read_log(args.logfile, args.year)
    except FileNotFoundError:
        sys.exit(f"File not found: {args.logfile}")

    results = analyze(failed, accepted, args.threshold, args.window)
    print_report(results, args.threshold, args.window)


if __name__ == "__main__":
    main()
