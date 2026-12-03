from utils import config as C
from utils.live import ACK, FIN, LIVE_FEATURES, RST, SYN, FlowTracker, service_name


def tcp(t, ts, flags, back=False, payload=0, sport=50000, dport=80):
    a, b = ("10.0.0.1", sport), ("10.0.0.2", dport)
    if back:
        a, b = b, a
    t.packet(ts, "tcp", a[0], b[0], a[1], b[1], payload, flags)


def test_normal_connection():
    t = FlowTracker()
    tcp(t, 0, SYN); tcp(t, .1, SYN | ACK, True); tcp(t, .2, ACK, payload=100)
    tcp(t, .3, ACK, True, payload=900); tcp(t, .4, FIN | ACK); tcp(t, .5, FIN | ACK, True)
    tcp(t, .6, ACK)                                   # trailing ACK must not make a new record
    (r,) = t.drain()
    assert (r["flag"], r["src_bytes"], r["dst_bytes"], r["service"]) == ("SF", 100, 900, "http")
    assert set(LIVE_FEATURES) <= set(r) and set(LIVE_FEATURES) <= set(C.FEATURES) and not t.open


def test_rejected_scan_and_unanswered_syn():
    t = FlowTracker()
    for i, port in enumerate(range(100, 120)):
        tcp(t, i / 100, SYN, sport=40000 + i, dport=port)
        tcp(t, i / 100, RST | ACK, True, sport=40000 + i, dport=port)
    last = t.drain()[-1]
    assert last["flag"] == "REJ" and last["count"] == 20 and last["rerror_rate"] == 1.0
    tcp(t, 1, SYN)
    t.expire(10)
    assert t.drain()[0]["flag"] == "S0"


def test_service_names():
    assert service_name("tcp", 443) == "http" and service_name("udp", 53) == "domain_u"
    assert service_name("icmp", 0, 8, 0) == "eco_i"
