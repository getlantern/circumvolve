#!/usr/bin/env python3
"""Writes the scenario bases (scenarios/*.json) and their seeds
(seeds/<scenario>/*.json), glamour DESIGN.md §19.2.

- rules-only: the bare spec. Seeds: the empty spec (the unshaped
  baseline), the builtins whose prelude or initial rules alone express,
  written as rules (glamour's builtin_rules_test.go), and the CircumVolve
  strategies of §4.8 that rules alone express.
- A strategy or builtin needing more than rules gets its own base, so it is
  never seeded in a form that misrepresents it: the dual ClientHello needs
  transport.tls.sni none and a key for its low decoy, the fake punycode
  needs transport.tls.sni and no rules, and each framing builtin needs its
  framing.

Run it again after a builtin changes; it reads the builtins from a glamour
checkout.
"""

import argparse
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from glamour_spec import format_candidate  # noqa: E402

DG = {"unit": "quic.datagram", "dir": "out"}
INI = {"unit": "quic.initial", "dir": "out"}
INI_CH = {"unit": "quic.initial", "dir": "out", "where": {"carries": "client_hello"}}


def on(base, **where):
    o = dict(base)
    if where:
        o["where"] = where
    return o


# The builtins' prelude and initial as rules: glamour's builtinRules.
BUILTIN_RULES = {
    "pre-initial-junk": [
        {"on": on(DG, flow_start=True), "do": [
            {"inject": {"count": 1, "size": {"uniform": [8, 64]}, "content": {"random": {}}, "set": [{"byte": 0, "or": 128}]}}]},
    ],
    "quicprelude-default": [
        {"on": on(DG, client_hello=True), "do": [
            {"inject": {"count": 1, "size": "match_next", "size_fallback": 1280,
                        "content": {"quic_invalid_initial": {"version": "reserved_random", "dcid_len": 8, "scid_len": 8}}}}]},
    ],
    "h3-tagged": [
        {"on": on(DG, flow_start=True), "do": [
            {"inject": {"count": 1, "size": {"uniform": [24, 48]}, "content": {"template": [
                {"name": "pform", "bits": 2, "kind": "const", "value": 3},
                {"name": "prand", "bits": 6, "kind": "random"},
                {"name": "pjunk", "bytes": 3, "kind": "random"},
                {"name": "pts", "bytes": 4, "kind": "timestamp", "unit": "s", "epoch": "unix"},
                {"name": "ptag", "bytes": 8, "kind": "tag"}]}}}]},
    ],
    "webrtc-dtls": [
        {"on": on(DG, flow_start=True), "do": [
            {"inject": {"count": {"uniform": [1, 2]}, "gap_ms": {"uniform": [5, 30]}, "content": {"stun_binding_request": {}}}}]},
        {"on": {"periodic_ms": {"uniform": [15000, 25000]}, "while_active_ms": 60000}, "do": [
            {"inject": {"count": 1, "content": {"stun_binding_request": {}}}}]},
    ],
    "initial-split": [
        {"on": INI, "do": [
            {"split": {"field": "crypto", "pieces": {"uniform": [2, 4]}, "at": ["tls.sni.middle"]}},
            {"reorder": {"field": "crypto", "order": "shuffle"}},
            {"insert": {"frame": "ping", "count": {"uniform": [0, 2]}, "at": "random"}}]},
    ],
    "initial-decoy": [
        {"on": INI, "do": [
            {"insert": {"frame": "ack", "largest": {"uniform": [65536, 16777215]}, "ranges": {"uniform": [0, 2]}, "at": "start"}},
            {"insert": {"frame": "crypto", "offset": {"uniform": [8192, 12288]}, "size": {"uniform": [1, 8]}, "fill": "zero", "at": "before_crypto"}}]},
    ],
}

# §4.8's strategies that rules alone express.
CIRCUMVOLVE_RULES = {
    "cv-reserved-bits": [{"on": INI_CH, "do": [{"tamper": {"field": "header.reserved_bits", "value": 3}}]}],
    "cv-crypto-split": [{"on": INI_CH, "do": [{"split": {"field": "crypto", "pieces": 2, "at": ["tls.sni.middle"]}}]}],
    "cv-ack-before-crypto": [{"on": INI_CH, "do": [
        {"insert": {"frame": "ack", "largest": {"uniform": [65536, 16777215]}, "at": "before_crypto"}}]}],
    "cv-decoy-high-offset": [{"on": INI_CH, "do": [
        {"insert": {"frame": "crypto", "offset": {"uniform": [8192, 12288]}, "size": {"uniform": [16, 64]}, "fill": "random"}}]}],
}

FRAMING_BUILTINS = ["gecko-compat", "h3-tagged", "salamander-compat", "utp-bt", "webrtc-dtls"]
DROP_FROM_BUILTIN = ("name", "prelude", "initial", "rules", "defs", "expect", "test")


def scenarios(glamour_specs: str, domain: str) -> dict:
    """Each scenario's base and seeds, the first seed its initial program."""
    out = {
        "rules-only": ({"shaping": 1}, [("empty", [])]
                       + [(f"builtin-{n}", BUILTIN_RULES[n]) for n in
                          ("pre-initial-junk", "quicprelude-default", "initial-split", "initial-decoy")]
                       + list(CIRCUMVOLVE_RULES.items())),
        # The real ClientHello carries no SNI; a decoy holding one sits just
        # past it, which needs the low-decoy level and its key.
        "dual-client-hello": (
            {"shaping": 1, "key": {"kdf": "hkdf-sha256", "info": "dual-client-hello"}, "transport": {"tls": {"sni": "none"}}},
            [("cv-dual-client-hello", [{"on": INI_CH, "do": [
                {"insert": {"frame": "crypto", "offset": {"uniform": [0, 16]}, "client_hello": {"sni": domain}}}]}])],
        ),
        "punycode-hex": ({"shaping": 1, "transport": {"tls": {"sni": "punycode_hex"}}}, [("cv-punycode-hex", [])]),
        "punycode-keyword": ({"shaping": 1, "transport": {"tls": {"sni": "punycode_keyword"}}}, [("cv-punycode-keyword", [])]),
    }
    for n in FRAMING_BUILTINS:
        with open(os.path.join(glamour_specs, n + ".json"), encoding="utf-8") as f:
            b = json.load(f)
        base = {k: v for k, v in b.items() if k not in DROP_FROM_BUILTIN}
        out[f"framing-{n}"] = (base, [(f"builtin-{n}", BUILTIN_RULES.get(n, []))])
    return out


def write(dest: str, glamour_specs: str, domain: str) -> None:
    sdir, seeds = os.path.join(dest, "scenarios"), os.path.join(dest, "seeds")
    # Load everything first: a failed load leaves the old outputs as they are.
    all_scenarios = scenarios(glamour_specs, domain)
    shutil.rmtree(sdir, ignore_errors=True)
    shutil.rmtree(seeds, ignore_errors=True)
    os.makedirs(sdir)
    for name, (base, seed_list) in all_scenarios.items():
        with open(os.path.join(sdir, name + ".json"), "w", encoding="utf-8") as f:
            json.dump(base, f, indent=2)
            f.write("\n")
        d = os.path.join(seeds, name)
        os.makedirs(d)
        for i, (seed, rules) in enumerate(seed_list):
            with open(os.path.join(d, f"{i:02d}-{seed}.json"), "w", encoding="utf-8") as f:
                f.write(format_candidate(base, rules, name=seed))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--glamour", default=os.path.join(HERE, "..", "..", "..", "glamour"), help="glamour checkout")
    ap.add_argument("--forbidden-domain", default="blocked.example", help="the dual ClientHello decoy's SNI")
    a = ap.parse_args()
    write(HERE, os.path.join(a.glamour, "specs"), a.forbidden_domain)
