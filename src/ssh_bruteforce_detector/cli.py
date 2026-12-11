import argparse
import gzip
import os
import sys
import time
from datetime import datetime

from . import __version__
from .detector import Detector
from .parser import parse_line
from .report import as_csv, as_json, as_table, block_command


def open_log(path):
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def default_logfile():
    # Debian/Ubuntu use auth.log, RHEL/Fedora/CentOS use secure
    for p in ("/var/log/auth.log", "/var/log/secure"):
        if os.path.exists(p):
            return p
    return None


def scan(paths, det, year):
    # rotated files (auth.log.1, auth.log.2.gz) are older, so collect
    # everything first and feed in time order
    events = []
    for path in paths:
        with open_log(path) as f:
            for line in f:
                ev = parse_line(line, year)
                if ev:
                    events.append(ev)
    events.sort(key=lambda e: e.time)
    for ev in events:
        det.feed(ev)
    return len(events)


def follow(path, det, year, block_tool, out=sys.stdout):
    """Like tail -f. Prints an alert the moment an IP crosses the threshold."""
    print(f"Watching {path} (Ctrl+C to stop)...", file=out, flush=True)
    f = open(path, encoding="utf-8", errors="replace")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    try:
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                # log rotation: file was replaced, reopen it
                try:
                    if os.stat(path).st_ino != inode:
                        f.close()
                        f = open(path, encoding="utf-8", errors="replace")
                        inode = os.fstat(f.fileno()).st_ino
                except FileNotFoundError:
                    pass
                continue
            ev = parse_line(line, year)
            if not ev:
                continue
            hit = det.feed(ev)
            if hit:
                lvl = hit.level(det.threshold)
                now = datetime.now().strftime("%H:%M:%S")
                msg = f"[{now}] {lvl}: {hit.ip} - {hit.max_burst} fails in {det.window.seconds}s"
                if hit.success_users:
                    msg += f", then LOGGED IN as {', '.join(hit.success_users)}"
                print(msg, file=out, flush=True)
                if block_tool:
                    print(f"          {block_command(hit.ip, block_tool)}", file=out, flush=True)
    except KeyboardInterrupt:
        print("\nStopped.", file=out)
    finally:
        f.close()


def build_parser():
    p = argparse.ArgumentParser(
        prog="ssh-bruteforce-detector",
        description="Find SSH brute-force attempts in auth.log / secure / journalctl output.",
    )
    p.add_argument("logfiles", nargs="*",
                   help="log files to read (.gz is fine, '-' for stdin). "
                        "default: /var/log/auth.log or /var/log/secure")
    p.add_argument("-t", "--threshold", type=int, default=5, help="failed logins needed to flag an IP (default 5)")
    p.add_argument("-w", "--window", type=int, default=60, help="time window in seconds (default 60)")
    p.add_argument("-f", "--follow", action="store_true", help="keep watching the log and alert live")
    p.add_argument("--format", choices=["table", "json", "csv"], default="table")
    p.add_argument("--whitelist", action="append", default=[], metavar="IP_OR_CIDR",
                   help="never flag these, e.g. --whitelist 10.0.0.0/8 (can repeat)")
    p.add_argument("--block", choices=["iptables", "ufw", "nft"],
                   help="also print firewall commands to block flagged IPs")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year for syslog timestamps, they don't include one")
    p.add_argument("--exit-code", action="store_true",
                   help="exit with 1 if any IP is flagged (useful in cron/scripts)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    det = Detector(args.threshold, args.window, args.whitelist)

    paths = args.logfiles
    if not paths:
        default = default_logfile()
        if not default:
            sys.exit("No log file given and /var/log/auth.log or /var/log/secure not found.\n"
                     "On journald-only systems try:  journalctl -u ssh -o short-iso | ssh-bruteforce-detector -")
        paths = [default]

    if args.follow:
        if len(paths) != 1 or paths[0] == "-" or paths[0].endswith(".gz"):
            sys.exit("--follow needs exactly one plain log file")
        follow(paths[0], det, args.year, args.block)
        return 0

    try:
        scan(paths, det, args.year)
    except FileNotFoundError as e:
        sys.exit(f"File not found: {e.filename}")
    except PermissionError as e:
        sys.exit(f"Permission denied: {e.filename} (try running with sudo)")

    results = det.results()
    if args.format == "json":
        print(as_json(results, args.threshold))
    elif args.format == "csv":
        print(as_csv(results, args.threshold))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print(as_table(results, args.threshold, args.window, args.block, color))

    return 1 if (args.exit_code and results) else 0


if __name__ == "__main__":
    sys.exit(main())
