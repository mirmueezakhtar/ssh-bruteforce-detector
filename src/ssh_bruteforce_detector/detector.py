"""Keep per-IP state and decide who looks like a brute forcer."""

import ipaddress
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

LEVELS = ("CRITICAL", "HIGH", "MEDIUM")


@dataclass
class IPStats:
    ip: str
    fails: int = 0
    users: set = field(default_factory=set)
    first_seen: datetime = None
    last_seen: datetime = None
    max_burst: int = 0
    success_users: list = field(default_factory=list)
    window_times: deque = field(default_factory=deque)
    last_event: tuple = None   # (user, time, rule) for dedupe
    alerted: bool = False

    def level(self, threshold):
        if self.max_burst < threshold:
            return None
        if self.success_users:
            return "CRITICAL"
        if self.max_burst >= threshold * 3:
            return "HIGH"
        return "MEDIUM"

    def to_dict(self, threshold):
        return {
            "ip": self.ip,
            "level": self.level(threshold),
            "failed_attempts": self.fails,
            "max_burst": self.max_burst,
            "users_tried": sorted(self.users),
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "logged_in_as": self.success_users,
        }


class Detector:
    def __init__(self, threshold=5, window=60, whitelist=()):
        self.threshold = threshold
        self.window = timedelta(seconds=window)
        self.whitelist = [ipaddress.ip_network(w, strict=False) for w in whitelist]
        self.stats = {}

    def is_whitelisted(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.whitelist)

    def feed(self, ev):
        """Add one event. Returns the IPStats if this event made the IP cross
        the threshold for the first time (so follow mode can alert), else None."""
        if self.is_whitelisted(ev.ip):
            return None
        st = self.stats.setdefault(ev.ip, IPStats(ev.ip))

        if ev.kind == "success":
            # only scary if they failed before getting in
            if st.fails and ev.user not in st.success_users:
                st.success_users.append(ev.user)
                if st.level(self.threshold) == "CRITICAL":
                    return st
            return None

        # same attempt logged twice by different sshd messages -> count once
        if st.last_event:
            u, t, r = st.last_event
            if u == ev.user and r != ev.rule and abs((ev.time - t).total_seconds()) <= 2:
                st.last_event = (ev.user, ev.time, ev.rule)
                return None
        st.last_event = (ev.user, ev.time, ev.rule)

        st.fails += 1
        st.users.add(ev.user)
        st.first_seen = min(st.first_seen or ev.time, ev.time)
        st.last_seen = max(st.last_seen or ev.time, ev.time)

        # sliding window. logs are almost always in order, so a deque works.
        st.window_times.append(ev.time)
        while st.window_times and ev.time - st.window_times[0] > self.window:
            st.window_times.popleft()
        st.max_burst = max(st.max_burst, len(st.window_times))

        if not st.alerted and st.max_burst >= self.threshold:
            st.alerted = True
            return st
        return None

    def results(self):
        """Flagged IPs, worst first."""
        flagged = [s for s in self.stats.values() if s.level(self.threshold)]
        flagged.sort(key=lambda s: (LEVELS.index(s.level(self.threshold)), -s.fails))
        return flagged
