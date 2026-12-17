"""The mechanism-family table behind the `family` feature dimension.

Each family lists glamour vocab entries (the names `glamour check --json`
reports in `uses`). A spec's family is the index of the most specific family
any of its entries belongs to: the last in this table. The order runs from
changes a stock QUIC server never notices to those only a glamour server's
normalizer undoes, so a spec that adds a decoy to a split is a decoy spec.

The table is fixed for a search: MAP-Elites bins the family dimension by
these indices with bounds [0, len(FAMILIES)], never by the range seen. Add
new families at the end, before `unknown`, and only between searches.
"""

FAMILIES = [
    ("unshaped", []),
    ("datagram_flow", [
        "quic.datagram", "periodic_ms", "flow_start", "client_hello", "every_packets",
        "after_idle_ms", "nth", "p", "duplicate", "drop", "delay", "choose", "defs",
    ]),
    ("inject", [
        "inject", "random", "hex", "quic_invalid_initial", "dns_query",
        "stun_binding_request", "utp_syn",
    ]),
    ("inject_template", ["template"]),
    ("initial_layout", ["quic.initial", "carries", "insert", "ping", "reorder", "pad", "encode"]),
    ("initial_split", ["split", "tls.sni.middle"]),
    ("engine_tamper", ["tamper", "header.reserved_bits"]),
    ("engine_ack", ["ack", "before_crypto", "after_crypto"]),
    ("engine_decoy", ["crypto"]),
    ("low_decoy", ["low_decoy_offset"]),
    ("other_layer", [
        "dns.query", "question", "opt", "question.name", "header.dns",
        "tls.client_hello", "segment", "tls.sni.start", "tls.extensions.start",
    ]),
    ("unknown", []),
]

NUM_FAMILIES = len(FAMILIES)
UNKNOWN = NUM_FAMILIES - 1

FAMILY_OF = {entry: i for i, (_, entries) in enumerate(FAMILIES) for entry in entries}


def family_of(uses):
    """The family index of a spec's `uses`, and the entries the table lacks.

    An entry the table doesn't know (a vocab entry newer than the table)
    puts the spec in `unknown`, so it is never binned with a known family.
    """
    unknown = sorted(u for u in uses if u not in FAMILY_OF)
    if unknown:
        return UNKNOWN, unknown
    return max((FAMILY_OF[u] for u in uses), default=0), []


def family_name(index):
    return FAMILIES[index][0]
