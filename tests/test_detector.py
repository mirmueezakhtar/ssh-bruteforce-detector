import json
import os
from datetime import datetime, timedelta

from ssh_bruteforce_detector import Detector, parse_line
from ssh_bruteforce_detector.cli import main

HERE = os.path.dirname(__file__)
SAMPLE = os.path.join(HERE, "..", "sample_logs", "auth.log")


def line(ts, msg):
    return f"{ts} server sshd[1001]: {msg}"


# ---------- parser ----------

def test_parse_failed_password():
    ev = parse_line(line("Dec 11 02:14:07", "Failed password for root from 1.2.3.4 port 5 ssh2"), 2026)
    assert ev.kind == "fail" and ev.user == "root" and ev.ip == "1.2.3.4"
    assert ev.time == datetime(2026, 12, 11, 2, 14, 7)


def test_parse_invalid_user_and_single_digit_day():
    ev = parse_line(line("Dec  3 09:00:00", "Failed password for invalid user admin from 1.2.3.4 port 5 ssh2"), 2026)
    assert ev.user == "admin" and ev.time.day == 3


def test_parse_iso_timestamp_and_ipv6():
    ev = parse_line(line("2026-12-11T02:14:07.123456+05:00", "Failed password for root from 2001:db8::1 port 5 ssh2"), 2026)
    assert ev.ip == "2001:db8::1" and ev.time.hour == 2


def test_parse_accepted_and_preauth():
    ok = parse_line(line("Dec 11 02:14:07", "Accepted publickey for mueez from 10.0.0.5 port 5 ssh2"), 2026)
    assert ok.kind == "success" and ok.user == "mueez"
    pre = parse_line(line("Dec 11 02:14:07", "Connection closed by authenticating user git 9.9.9.9 port 5 [preauth]"), 2026)
    assert pre.kind == "fail" and pre.ip == "9.9.9.9"


def test_ignores_other_lines():
    assert parse_line("Dec 11 02:14:07 server CRON[1]: session opened for user root", 2026) is None
    assert parse_line("", 2026) is None


# ---------- detector ----------

def fails(det, ip, n, gap_sec, start=datetime(2026, 1, 1), user="root"):
    for i in range(n):
        t = start + timedelta(seconds=i * gap_sec)
        det.feed(parse_line(line(t.strftime("%b %d %H:%M:%S"), f"Failed password for {user} from {ip} port 1 ssh2"), 2026))


def test_fast_attack_flagged_slow_not():
    det = Detector(threshold=5, window=60)
    fails(det, "1.1.1.1", 6, gap_sec=2)
    fails(det, "2.2.2.2", 6, gap_sec=120)
    flagged = [s.ip for s in det.results()]
    assert flagged == ["1.1.1.1"]


def test_bigger_window_catches_slow_attack():
    det = Detector(threshold=5, window=3600)
    fails(det, "2.2.2.2", 6, gap_sec=120)
    assert det.results()[0].ip == "2.2.2.2"


def test_success_after_fails_is_critical():
    det = Detector(threshold=3, window=60)
    fails(det, "5.5.5.5", 3, gap_sec=1, user="deploy")
    det.feed(parse_line(line("Jan 01 00:00:10", "Accepted password for deploy from 5.5.5.5 port 1 ssh2"), 2026))
    assert det.results()[0].level(3) == "CRITICAL"


def test_normal_login_is_not_flagged():
    det = Detector()
    det.feed(parse_line(line("Jan 01 00:00:10", "Accepted publickey for mueez from 10.0.0.5 port 1 ssh2"), 2026))
    assert det.results() == []


def test_whitelist():
    det = Detector(threshold=2, whitelist=["10.0.0.0/8"])
    fails(det, "10.1.2.3", 10, gap_sec=1)
    assert det.results() == []


def test_duplicate_lines_counted_once():
    det = Detector(threshold=1)
    det.feed(parse_line(line("Jan 01 00:00:01", "Invalid user bob from 7.7.7.7 port 1"), 2026))
    det.feed(parse_line(line("Jan 01 00:00:01", "Failed password for invalid user bob from 7.7.7.7 port 1 ssh2"), 2026))
    assert det.stats["7.7.7.7"].fails == 1


# ---------- cli ----------

def test_cli_json_on_sample(capsys):
    code = main([SAMPLE, "--year", "2026", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    levels = {d["ip"]: d["level"] for d in data}
    assert levels["103.75.190.12"] == "CRITICAL"
    assert levels["185.220.101.34"] == "HIGH"
    assert "61.177.172.90" not in levels   # slow attacker, under the 60s rule


def test_cli_exit_code(capsys):
    assert main([SAMPLE, "--year", "2026", "--exit-code"]) == 1
    capsys.readouterr()


def test_cli_reads_gzip(tmp_path, capsys):
    import gzip
    gz = tmp_path / "auth.log.2.gz"
    with open(SAMPLE, "rb") as src, gzip.open(gz, "wb") as dst:
        dst.write(src.read())
    main([str(gz), "--year", "2026", "--format", "csv"])
    assert "185.220.101.34" in capsys.readouterr().out
