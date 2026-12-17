## The censor: Russia's TSPU, QUIC SNI blocking

From glamour DESIGN.md §4.7 (Heitmann, Niere, Lange and Somorovsky, FOCI 2026; measured March–April 2026):

- **Inspects** QUIC v1 Initials anywhere in a flow, decrypting them: an Initial after other datagrams is still blocked for most domains.
- **A datagram before the Initial** does not exempt the flow for most domains; only 31 domain patterns show this "residual clearance".
- **Versions blocked:** QUIC v1 only; v2 passes.
- **Ports:** all destination ports.
- **Residual block:** 420 s on the 4-tuple, starting at once; every packet resets the timer.
- **An Initial split across datagrams or CRYPTO frames:** not tested directly.
- **Blocklist:** the same as Russia's TLS blocklist.
- **Active probing of QUIC endpoints:** none reported.

None of CircumVolve's evolved strategies were measured against it.
