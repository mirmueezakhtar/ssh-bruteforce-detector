"""Print results as a table, JSON or CSV, plus firewall commands."""

import csv
import io
import json


def block_command(ip, tool):
    v6 = ":" in ip
    if tool == "ufw":
        return f"ufw deny from {ip} to any port 22"
    if tool == "nft":
        fam = "ip6" if v6 else "ip"
        return f"nft add rule inet filter input {fam} saddr {ip} tcp dport 22 drop"
    cmd = "ip6tables" if v6 else "iptables"
    return f"{cmd} -A INPUT -s {ip} -p tcp --dport 22 -j DROP"


def as_table(results, threshold, window, block_tool=None, color=False):
    def paint(text, level):
        if not color:
            return text
        code = {"CRITICAL": "1;31", "HIGH": "31", "MEDIUM": "33"}[level]
        return f"\033[{code}m{text}\033[0m"

    out = [f"Rule: {threshold}+ failed logins within {window}s", ""]
    if not results:
        out.append("No suspicious IPs found.")
        return "\n".join(out)

    out.append(f"{'LEVEL':<9} {'IP':<40} {'FAILS':>6} {'BURST':>6}  USERS TRIED")
    out.append("-" * 90)
    for s in results:
        lvl = s.level(threshold)
        users = sorted(s.users)
        shown = ", ".join(users[:4]) + (f" +{len(users) - 4} more" if len(users) > 4 else "")
        out.append(f"{paint(f'{lvl:<9}', lvl)} {s.ip:<40} {s.fails:>6} {s.max_burst:>6}  {shown}")

    crit = [s for s in results if s.success_users]
    if crit:
        out.append("")
        for s in crit:
            out.append(paint(f"[!] {s.ip} logged in as {', '.join(s.success_users)} "
                             f"after {s.fails} failed attempts. Check those accounts.", "CRITICAL"))

    if block_tool:
        out += ["", f"Block commands ({block_tool}):"]
        out += [f"  {block_command(s.ip, block_tool)}" for s in results]
    return "\n".join(out)


def as_json(results, threshold):
    return json.dumps([s.to_dict(threshold) for s in results], indent=2)


def as_csv(results, threshold):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "level", "failed_attempts", "max_burst", "users_tried",
                "first_seen", "last_seen", "logged_in_as"])
    for s in results:
        d = s.to_dict(threshold)
        w.writerow([d["ip"], d["level"], d["failed_attempts"], d["max_burst"],
                    " ".join(d["users_tried"]), d["first_seen"], d["last_seen"],
                    " ".join(d["logged_in_as"])])
    return buf.getvalue().rstrip("\n")

