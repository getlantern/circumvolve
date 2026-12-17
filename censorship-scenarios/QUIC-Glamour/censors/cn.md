## The censor: China's Great Firewall (GFW), QUIC SNI blocking

From glamour DESIGN.md §4.7 (Zohaib et al., USENIX Security 2025):

- **Inspects** only the first datagram of a UDP 5-tuple flow (60 s flow timeout): it decrypts the QUIC v1 Initial and reads the SNI.
- **A datagram before the Initial** exempts the flow.
- **Versions blocked:** QUIC v1 only (it matches the plaintext version bytes); v2 passes.
- **Ports:** it skips flows whose source port is at or below the destination port.
- **Residual block:** 180 s on (source IP, destination IP, destination port), from a short delay after the Initial.
- **An Initial split across datagrams or CRYPTO frames** is not reassembled (SNI slicing evades it).
- **Blocklist:** its own, roughly 60% of the DNS list's size; it includes the Hysteria project domain and users' custom Hysteria domains.
- **Active probing of QUIC endpoints:** none reported.

It lets the offending packet through and drops later ones, so a spec must carry the whole transfer, not just the first Initial.
