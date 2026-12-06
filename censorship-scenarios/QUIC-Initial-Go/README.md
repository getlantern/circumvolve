# QUIC-Initial-Go

Evolves layouts that re-frame the QUIC Initial packets of a real client. It was
built for lantern-box's `hysteria2x` outbound, whose `protocol/quicinitial`
package this scenario's harness carries a copy of.

By default the evolved program is a JSON document of **hysteria2x outbound
options**: `initial_layout` (a layout spec), `pre_initial_junk`,
`initial_packet_size` and `chrome_parrot`. A winning document goes into a
hysteria2x outbound as it is, so it ships to clients as configuration, with no
new code and nothing to port. With `--go` the evolved program is **Go code** instead, which can do
anything the spec has no words for; a win there says which primitive the spec
is missing.

The other QUIC scenario, `QUIC-SNI-Blocking`, evolves a Python script that forges
one Initial packet and counts any reply from the server as success. That finds
what a censor lets through, but a forged packet isn't a connection. Here the
layout is applied to the Initial packets of a real hysteria2 client, and it
scores only when a real hysteria2 server completes the QUIC handshake,
authenticates the client and carries a proxied TCP stream both ways. Client and
server are sing-quic's, at the forks and versions lantern-box builds with
(`harness/go.mod`), configured as hysteria2x and a stock hysteria2 inbound
configure them.

## What is evolved

`client.json`, the options above. The layout spec says how to cut each Initial
packet's CRYPTO frames, what order to put the pieces in, how wide to write each
varint, where padding, decoys, PINGs and raw bytes go, and whether to split the
packet into several Initial packets, in separate datagrams or coalesced in one.
The `tls` options say what the ClientHello carries: the letter case of the
server name, which key shares are offered (and so whether the ClientHello fits
one packet), and whether it is an Encrypted Client Hello. `config.yaml`'s
prompt documents all of it, and lantern-box's README has the reference.

With `--go`, `strategy.go`: package `strategy` with one function,

```go
func Layout(p *quicinitial.Initial) []byte
```

which gets the frames of one client Initial packet and returns its new payload.
`config_go.yaml`'s prompt documents the API.

## How it is scored

`harness/cmd/eval` runs 6 hysteria2 sessions and shows every datagram to five censors:

| Censor | Weight | What it does |
|---|---|---|
| `opengfw` | 0.1 | OpenGFW's own QUIC analyzer, run in-process, with a rule that matches the name exactly. One datagram at a time. |
| `packet` | 0.15 | Reads the first packet of each datagram, reassembles its CRYPTO frames by offset and scans them for the name as bytes, exact case. No memory between datagrams. Strict frame parser. |
| `flow` | 0.2 | Reassembles across the flow's Initial packets, coalesced ones included, and looks for the name in any letter case. Strict frame parser. |
| `flow_tolerant` | 0.35 | Like `flow`, with a frame parser that accepts over-long frame type encodings. |
| `ech_blocker` | 0.2 | Reassembles like `flow_tolerant` and blocks any flow whose ClientHello has an `encrypted_client_hello` extension, the GREASE one Chrome sends included. |

The score is the weighted share of sessions that worked without the censor
reading the server name, or for `ech_blocker` without it seeing the extension.
Only `opengfw` is real censor code. The other four are models written for this
scenario, so a high score says the options beat those models and keep a
hysteria2 server happy, not that they beat a deployed censor. For that, try
them from inside the censored network.

`ech_blocker` is there so that Encrypted Client Hello doesn't score a free 1.0.
It is the bluntest answer to ECH, and it also blocks every Chrome-like
ClientHello, which is why a censor may not want it. A censor that blocks ECH
by the provider's name instead is not modelled here: the scenario has no list
of names.

Before a winning layout goes into a client's configuration, drop it into
lantern-box's `test/e2e/testdata/initial_layouts/`: a test there runs every file
through the hysteria2x outbound itself.

Reference scores:

| Options | Score | Why |
|---|---|---|
| none | 0.45 | quic-go slices the server name across two datagrams, which beats the two per-datagram censors. Both reassemblers read it. |
| `chrome_parrot` | ~0.15 | The slicing is gone, and Chrome's GREASE ECH extension trips `ech_blocker`. |
| `tls.curve_preferences: ["X25519"]` | 0.20 | Without the post-quantum key share the ClientHello fits one packet, name and all. |
| `initial_layout: "long_frame_type"` | 0.65 | Only the two censors with tolerant frame parsers follow the packet. |
| a packet split with `new_packet`, alone | 0.45 | The reassemblers read every Initial packet of the flow. |
| `tls.ech.enabled` | 0.80 | No censor finds the name. `ech_blocker` blocks the flow. |

The options are data: nothing generated is compiled or run. With `--go`, evolved code
is compiled and run on your machine without a sandbox; `harness/cmd/check`
refuses a strategy that imports anything but a short list of pure packages or
uses compiler directives.

## Running it

Needs the Go toolchain and the Python environment from the top-level README. No
Docker.

```bash
python run_evaluation.py --iterations 60        # hysteria2x options
python run_evaluation.py --go --iterations 60   # Go code
```

Score one file, or a built-in layout from `quicinitial`:

```bash
PYTHONPATH=../../openevolve python evaluator.py path/to/client.json   # or .go
(cd harness && go run ./cmd/eval -builtin padded_split)   # or: none; add -parrot
```

`sync_quicinitial.sh /path/to/lantern-box` refreshes the harness's copy of the
`quicinitial` package.
