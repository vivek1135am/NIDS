"""Live capture -> connection records -> NSL-KDD style features (headers only).

The values are APPROXIMATIONS of the KDD'99 definitions. Features that need payload or host
logs are not produced, and the live model is trained without them (nothing is zero-filled).
"""
import threading
import time
from collections import deque

import pandas as pd

LIVE_FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "urgent",
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]

FIN, SYN, RST, ACK, URG = 0x01, 0x02, 0x04, 0x10, 0x20
SERROR = {"S0", "S1", "S2", "S3"}

# 443 maps to "http": in KDDTrain+ every "http_443" record is an attack, so using that name
# would flag all normal HTTPS traffic.
TCP_SERVICES = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 43: "whois", 53: "domain",
    79: "finger", 80: "http", 110: "pop_3", 111: "sunrpc", 113: "auth", 119: "nntp",
    139: "netbios_ssn", 143: "imap4", 179: "bgp", 389: "ldap", 443: "http", 445: "microsoft_ds",
    513: "login", 514: "shell", 515: "printer", 993: "imap4", 995: "pop_3", 8001: "http_8001",
    8080: "http",
}
UDP_SERVICES = {53: "domain_u", 69: "tftp_u", 123: "ntp_u"}
ICMP_SERVICES = {8: "eco_i", 0: "ecr_i", 5: "red_i", 13: "tim_i"}


def service_name(proto, dport, icmp_type=None, icmp_code=None):
    if proto == "icmp":
        if icmp_type == 3:
            return "urp_i" if icmp_code == 3 else "urh_i"
        return ICMP_SERVICES.get(icmp_type, "oth_i")
    table = TCP_SERVICES if proto == "tcp" else UDP_SERVICES
    if dport in table:
        return table[dport]
    return "private" if dport < 1024 or dport >= 49152 else "other"


class Connection:
    def __init__(self, ts, proto, src, sport, dst, dport, service):
        self.start = self.last = ts
        self.proto, self.src, self.sport, self.dst, self.dport = proto, src, sport, dst, dport
        self.service = service
        self.src_bytes = self.dst_bytes = self.urgent = 0
        self.synack = self.rej = self.orig_fin = self.resp_fin = False
        self.orig_rst = self.resp_rst = self.replied = False

    def flag(self):
        if self.proto != "tcp":
            return "SF"
        if not self.synack:
            if self.rej:
                return "REJ"
            if self.orig_rst:
                return "RSTOS0"
            return "SH" if self.orig_fin else "S0"
        if self.orig_rst:
            return "RSTO"
        if self.resp_rst:
            return "RSTR"
        if self.orig_fin and self.resp_fin:
            return "SF"
        if self.orig_fin:
            return "S2"
        return "S3" if self.resp_fin else "S1"


def _share(items, test):
    return round(sum(map(test, items)) / len(items), 2) if items else 0.0


class FlowTracker:
    """Pure logic: feed packets, collect finished connections. No capture dependency."""

    TIMEOUT = {"s0": 5.0, "tcp": 30.0, "udp": 10.0, "icmp": 2.0}
    MAX_AGE = 60.0      # report long-running connections after this long

    def __init__(self):
        self.open = {}
        self.recent = deque()              # (time, record) for the 2 second window
        self.hosts = deque(maxlen=255)     # last connections for host-based features
        self.done = []
        self.partial = 0                   # TCP packets of connections that began before capture

    def packet(self, ts, proto, src, dst, sport=0, dport=0, payload=0, flags=0,
               icmp_type=None, icmp_code=None):
        if proto == "icmp":
            key = (proto, *sorted((src, dst)))
        else:
            key = (proto, *sorted(((src, sport), (dst, dport))))
        c = self.open.get(key)
        if c is None:
            if proto == "tcp" and not (flags & SYN and not flags & ACK):
                self.partial += 1          # no opening SYN: features would be wrong, so skip
                return
            c = Connection(ts, proto, src, sport, dst, dport,
                           service_name(proto, dport, icmp_type, icmp_code))
            self.open[key] = c
        orig = (src, sport) == (c.src, c.sport) if proto != "icmp" else src == c.src
        c.last = ts
        if orig:
            c.src_bytes += payload
        else:
            c.dst_bytes += payload
            c.replied = True
        if proto != "tcp":
            return
        c.urgent += bool(flags & URG)
        if flags & SYN and flags & ACK and not orig:
            c.synack = True
        if flags & FIN:
            c.orig_fin, c.resp_fin = c.orig_fin or orig, c.resp_fin or not orig
        if flags & RST:
            if orig:
                c.orig_rst = True
            elif c.synack:
                c.resp_rst = True
            else:
                c.rej = True
        if flags & RST or (c.orig_fin and c.resp_fin):
            self._finish(key)

    def expire(self, now, everything=False):
        for key, c in list(self.open.items()):
            kind = "s0" if c.proto == "tcp" and not c.synack else c.proto
            if everything or now - c.last > self.TIMEOUT[kind] or now - c.start > self.MAX_AGE:
                self._finish(key)

    def drain(self):
        done, self.done = self.done, []
        return done

    def _finish(self, key):
        c = self.open.pop(key)
        r = {"time": c.start, "source": c.src, "source_port": c.sport,
             "destination": c.dst, "destination_port": c.dport,
             "duration": int(c.last - c.start), "protocol_type": c.proto, "service": c.service,
             "flag": c.flag(), "src_bytes": c.src_bytes, "dst_bytes": c.dst_bytes,
             "land": int(c.src == c.dst and c.sport == c.dport and c.proto == "tcp"),
             "urgent": c.urgent}
        while self.recent and c.start - self.recent[0][0] > 2.0:
            self.recent.popleft()
        window = [x for t, x in self.recent if abs(c.start - t) <= 2.0] + [r]
        serr = lambda x: x["flag"] in SERROR
        rerr = lambda x: x["flag"] == "REJ"

        host = [x for x in window if x["destination"] == c.dst]
        srv = [x for x in window if x["service"] == c.service]
        r.update(count=min(len(host), 511), srv_count=min(len(srv), 511),
                 serror_rate=_share(host, serr), srv_serror_rate=_share(srv, serr),
                 rerror_rate=_share(host, rerr), srv_rerror_rate=_share(srv, rerr),
                 same_srv_rate=_share(host, lambda x: x["service"] == c.service),
                 diff_srv_rate=_share(host, lambda x: x["service"] != c.service),
                 srv_diff_host_rate=_share(srv, lambda x: x["destination"] != c.dst))

        history = list(self.hosts)[-254:] + [r]
        dh = [x for x in history if x["destination"] == c.dst]
        dhs = [x for x in dh if x["service"] == c.service]
        same_service = [x for x in history if x["service"] == c.service]
        r.update(dst_host_count=len(dh), dst_host_srv_count=len(dhs),
                 dst_host_same_srv_rate=_share(dh, lambda x: x["service"] == c.service),
                 dst_host_diff_srv_rate=_share(dh, lambda x: x["service"] != c.service),
                 dst_host_same_src_port_rate=_share(dh, lambda x: x["source_port"] == c.sport),
                 dst_host_srv_diff_host_rate=_share(same_service, lambda x: x["destination"] != c.dst),
                 dst_host_serror_rate=_share(dh, serr), dst_host_srv_serror_rate=_share(dhs, serr),
                 dst_host_rerror_rate=_share(dh, rerr), dst_host_srv_rerror_rate=_share(dhs, rerr))
        self.recent.append((c.start, r))
        self.hosts.append(r)
        self.done.append(r)


def parse_packet(pkt):
    """scapy packet -> FlowTracker.packet() arguments, or None. Payload content is never kept."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if ip.frag or ip.flags.MF:
        return None
    total = (ip.len or len(ip)) - ip.ihl * 4
    base = dict(ts=float(pkt.time), src=ip.src, dst=ip.dst)
    if TCP in ip:
        t = ip[TCP]
        return dict(base, proto="tcp", sport=t.sport, dport=t.dport,
                    payload=max(total - t.dataofs * 4, 0), flags=int(t.flags))
    if UDP in ip:
        u = ip[UDP]
        return dict(base, proto="udp", sport=u.sport, dport=u.dport, payload=max(total - 8, 0))
    if ICMP in ip:
        i = ip[ICMP]
        return dict(base, proto="icmp", payload=max(total - 8, 0), icmp_type=i.type, icmp_code=i.code)
    return None


def interfaces():
    """{friendly label: scapy interface name}, default interface first."""
    from scapy.all import conf, get_working_ifaces
    out = {}
    for i in sorted(get_working_ifaces(), key=lambda i: i.name != getattr(conf.iface, "name", None)):
        out[f"{i.description or i.name} ({i.ip or 'no IPv4'})"] = i.name
    return out


class Monitor:
    """Background capture. Thread safe."""

    def __init__(self):
        self.lock = threading.Lock()
        self.sniffer = None
        self._reset()

    def _reset(self):
        self.tracker = FlowTracker()
        self.packets = 0
        self.history = pd.DataFrame()     # classified connections, newest last

    def _on_packet(self, pkt):
        args = parse_packet(pkt)
        if args:
            with self.lock:
                self.packets += 1
                self.tracker.packet(**args)

    @property
    def running(self):
        return bool(self.sniffer and self.sniffer.running)

    def start(self, iface):
        from scapy.all import AsyncSniffer
        if self.running:
            return
        with self.lock:
            self._reset()
        ready = threading.Event()
        sniffer = AsyncSniffer(iface=iface, prn=self._on_packet, store=False,
                               started_callback=ready.set)
        sniffer.start()
        for _ in range(50):
            if ready.wait(0.1) or not sniffer.thread.is_alive():
                break
        if not ready.is_set():
            error = getattr(sniffer, "exception", None)
            raise RuntimeError(error or "Capture did not start. Check Npcap and permissions.")
        self.sniffer = sniffer

    def stop(self):
        if self.running:
            self.sniffer.stop()
        self.sniffer = None
        with self.lock:
            self.tracker.expire(time.time(), everything=True)

    def classify(self, model):
        """Predict connections finished since the last call and append them to history."""
        with self.lock:
            self.tracker.expire(time.time())
            new = self.tracker.drain()
        if not new:
            return 0
        df = pd.DataFrame(new)
        labels, score = model.predict(df)
        df["verdict"], df["attack_score"] = labels, score
        df["time"] = [time.strftime("%H:%M:%S", time.localtime(t)) for t in df["time"]]
        with self.lock:
            self.history = pd.concat([self.history, df], ignore_index=True).tail(5000)
        return len(df)
