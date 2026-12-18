# Rung tspu-2026: Russia's TSPU blocking QUIC by SNI, as glamour DESIGN.md
# §4.7 (column "TSPU (Russia)") records it from Heitmann, Niere, Lange and
# Somorovsky, "On Russia's Early Introduction of QUIC SNI Censorship",
# FOCI 2026, measured March–April 2026. Each rule below cites its row.
# A CensorLab PyCL script (CensorLab cdeb63f), rendered into a run's
# snapshot with the run's blocked domain and frozen there by hash.
#
# The middlebox NATs its clients, so the servers' replies arrive addressed
# to it (direction -1); traffic it forwards from a client to a server has
# no direction (0), and only that is censored, so the 4-tuple block below
# drops the client-to-server half, which is enough to end the connection.
# host.state is the client's for forwarded traffic.
#
# Every verdict is logged with its flow (§19.9, "Onset"):
#   QG verdict=<drop|pass> flow=<src ip:port>><dst ip:port> basis=<measured|assumed> reason=<why>
#
# Not modeled:
# - the 31 domain patterns with "residual clearance" (§4.7, "A datagram
#   before the Initial"): the blocked domain here is an ordinary one;
# - IP fragment buffering (CensorLab's [ip.fragments] Buffer mode) is left
#   off, as §19.9 says: no rung models IP fragments.
#
# Unmeasured: none of §4.8's strategies were measured against the TSPU, so
# an Initial CensorLab's parser refuses passes and is marked assumed
# (§19.9, "Initials the parser refuses"). So does one whose ClientHello
# continues in another datagram, which the pinned parser accepts with no
# ClientHello (whole() below): whether the TSPU reassembles wasn't tested
# (§4.7).
from rust import log_info
from quic import parse_initial

BLOCKED = "{{FORBIDDEN_DOMAIN}}"
# §4.7 "Residual block": 420 s on the 4-tuple, starting at once; every
# packet resets the timer.
BLOCK_S = 420.0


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
    # §4.7 "Versions blocked": QUIC v1 only; v2 passes.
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

    key = "block|%d|%s|%d" % (udp.src, packet.ip.dst, udp.dst)
    until = st.get(key)
    if until is not None:
        if now < until:
            st[key] = now + BLOCK_S
            verdict("drop", flow, "measured", "4-tuple block, timer reset (§4.7)")
            return "drop"
        del st[key]

    # §4.7 "Inspects": v1 Initials anywhere in a flow; "Ports": all.
    p = packet.payload
    if not v1_initial(p):
        return
    seen = "parsed|%d|%s|%d" % (udp.src, packet.ip.dst, udp.dst)
    try:
        info = parse_initial(p)
    except Exception as e:
        why = str(e)
        # Once the server answers, the client's later Initials carry the
        # server's connection ID, which their keys don't derive from, so
        # no censor can decrypt them: that is QUIC, not a verdict.
        if st.get(seen) and "failed to decrypt" in why:
            return
        verdict("pass", flow, "assumed", "unmeasured parse failure: " + why)
        return
    if not whole(info):
        # Not reassembled here: whether the TSPU joins a ClientHello split
        # across datagrams wasn't tested (§4.7), so this pass is assumed.
        if not st.get(seen):
            verdict("pass", flow, "assumed", "ClientHello not whole in this Initial; reassembly untested (§4.7)")
        return
    st[seen] = True
    if blocked(info.sni):
        st[key] = now + BLOCK_S
        verdict("drop", flow, "measured", "blocked SNI in a v1 Initial; 4-tuple blocked at once (§4.7)")
        return "drop"
