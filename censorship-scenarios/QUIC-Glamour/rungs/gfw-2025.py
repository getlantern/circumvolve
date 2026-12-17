# Rung gfw-2025: China's Great Firewall blocking QUIC by SNI, as glamour
# DESIGN.md §4.7 (column "GFW (China)") records it from Zohaib et al.,
# "Exposing and Circumventing SNI-based QUIC Censorship of the Great
# Firewall of China", USENIX Security 2025. Each rule below cites its row.
# A CensorLab PyCL script (CensorLab cdeb63f), rendered into a run's
# snapshot with the run's blocked domain and frozen there by hash.
#
# The middlebox NATs its clients, so the servers' replies arrive addressed
# to it (direction -1, WAN to client); traffic it forwards from a client to
# a server has no direction (0). Only that forwarded traffic is censored.
# host.state is the sending host's, the client's for forwarded traffic, and
# persists across its flows.
#
# Every verdict is logged with its flow, for the evaluator to match
# against its runs (§19.9, "Onset"):
#   QG verdict=<trigger|drop|pass> flow=<src ip:port>><dst ip:port> basis=<measured|assumed> reason=<why>
# A trigger schedules the residual block and drops nothing; each packet
# the block then drops is logged as a drop.
#
# Where CensorLab's parser, not this script, decides (§19.9):
# - parse_initial reassembles CRYPTO frames within one datagram and exposes
#   no frames, so it finds the SNI behind three §4.8 strategies that pass
#   the real GFW: a ClientHello split across CRYPTO frames in one datagram,
#   an ACK frame before the CRYPTO frame, and a decoy CRYPTO frame at a
#   high offset. This script can't tell them apart from a plain Initial, so
#   it blocks all three, stricter than the GFW, never looser. The evaluator
#   labels such a block an approximation from the candidate's vocabulary
#   (ladder.py), not from anything this script sees.
# - An Initial parse_initial refuses passes. One whose ClientHello doesn't
#   fit in the datagram isn't reassembled (§4.7, "Initial split across
#   datagrams"): measured. Reserved bits set evade the GFW only as §4.8
#   measured them, set to 11, but header protection hides which bits are
#   set and the parser's error doesn't say, and unprotecting them needs AES,
#   which PyCL lacks: so a reserved-bits pass is marked assumed, as is any
#   other refusal.
from rust import log_info
from quic import parse_initial

BLOCKED = "{{FORBIDDEN_DOMAIN}}"
# §4.7 "Inspects": only the first datagram of a 5-tuple flow, 60 s timeout.
FLOW_TIMEOUT_S = 60.0
# §4.7 "Residual block": 180 s on (src IP, dst IP, dst port) ...
RESIDUAL_S = 180.0
# ... "from a short delay after the Initial". §4.7 gives no figure: this
# one is assumed, and the evaluator's late exchange waits it out.
ONSET_S = {{ONSET_S}}


def blocked(sni):
    if sni is None:
        return False
    if isinstance(sni, bytes):
        sni = sni.decode("utf-8", "replace")
    sni = sni.lower().rstrip(".")
    return sni == BLOCKED or sni.endswith("." + BLOCKED)


def whole(info):
    # parse_initial succeeds with no ClientHello when the CRYPTO stream
    # continues in another datagram, and PyCL exposes no flag for it. QUIC
    # requires ALPN (RFC 9001 §8.1), so a ClientHello with neither SNI nor
    # ALPN is read as one not whole in this datagram.
    return info.sni is not None or len(info.alpn) > 0


def v1_initial(p):
    # §4.7 "Versions blocked": QUIC v1 only, matched on the plaintext
    # version bytes; v2 passes. A long header (0x80) with type Initial
    # (type bits 00 in v1).
    return len(p) >= 5 and p[0] & 0x80 == 0x80 and p[0] & 0x30 == 0 and p[1:5] == b"\x00\x00\x00\x01"


def verdict(v, flow, basis, reason):
    log_info("QG verdict=%s flow=%s basis=%s reason=%s" % (v, flow, basis, reason))


def process(packet):
    udp = packet.udp
    if udp is None or packet.direction != 0:
        return
    now = packet.timestamp
    st = host.state
    flow = "%s:%d>%s:%d" % (packet.ip.src, udp.src, packet.ip.dst, udp.dst)

    # §4.7 "Residual block": client-to-server packets to (dst IP, dst port)
    # from this client, from any source port.
    rkey = "residual|%s|%d" % (packet.ip.dst, udp.dst)
    window = st.get(rkey)
    if window is not None:
        start, end = window
        if now >= end:
            del st[rkey]
        elif now >= start:
            verdict("drop", flow, "measured", "residual block on the server address and port (§4.7)")
            return "drop"

    # §4.7 "Inspects": only a flow's first datagram, the flow being the
    # 5-tuple unseen for 60 s; §4.7 "A datagram before the Initial" exempts
    # the flow.
    fkey = "flow|%d|%s|%d" % (udp.src, packet.ip.dst, udp.dst)
    last = st.get(fkey)
    st[fkey] = now
    if last is not None and now - last < FLOW_TIMEOUT_S:
        return

    # §4.7 "Ports": skips flows whose source port is at or below the
    # destination port.
    if udp.src <= udp.dst:
        return
    p = packet.payload
    if not v1_initial(p):
        return
    try:
        info = parse_initial(p)
    except Exception as e:
        why = str(e)
        if "Reserved header bits" in why:
            verdict("pass", flow, "assumed", "reserved bits set; §4.8 measured only 11, and which are set is hidden")
        elif "Data ends before the ClientHello is complete" in why:
            verdict("pass", flow, "measured", "ClientHello not whole in the first datagram is not reassembled (§4.7): " + why)
        else:
            verdict("pass", flow, "assumed", "unmeasured parse failure: " + why)
        return
    if not whole(info):
        verdict("pass", flow, "measured", "ClientHello not whole in the first datagram is not reassembled (§4.7)")
        return
    if blocked(info.sni):
        # §4.7: it lets the offending Initial through and blocks after a
        # short delay.
        st[rkey] = (now + ONSET_S, now + ONSET_S + RESIDUAL_S)
        verdict("trigger", flow, "measured", "blocked SNI in the flow's first datagram; residual block from +%ss" % ONSET_S)
