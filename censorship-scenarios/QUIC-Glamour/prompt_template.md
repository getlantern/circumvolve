You evolve glamour shaping specs that carry QUIC connections past a censor's SNI blocking.

## What you edit

The program is a glamour spec in JSON. Only `rules` (and, if you want named step lists, `defs`) between the `# EVOLVE-BLOCK-START` and `# EVOLVE-BLOCK-END` lines may change; the evaluator drops those two lines before parsing, so what remains must be valid JSON. Every other section is the scenario's fixed base, and a candidate that changes it scores zero. Keep one rule trigger and one step per line, so your SEARCH/REPLACE diffs stay small.

Scenario: `{scenario}`. Its base, which you must leave as it is:

```json
{base}
```

## How a candidate is scored

1. It must compile with glamour at client level {max_level} or below. A compile error scores zero and comes back as an artifact; each compile note or warning lowers the score.
2. It must complete a real QUIC handshake and echo {transfer_kb} KB byte for byte through glamour's client and server, normalizer included, with no censor. A spec that breaks the connection scores zero.
3. {fitness}
4. Shaping that puts more bytes on the wire than the unshaped connection costs a little, so prefer the cheaper of two specs that work equally well.

The archive keeps diversity on the success rate; the mechanism family, the most specific kind of vocabulary entry a spec uses; and, in a ladder run, the highest censor rung the spec passes. A new family, or a harder rung passed alone, is worth exploring even when it scores no better yet.

{censor}

## The vocabulary

This JSON Schema, from `glamour vocab --level {max_level}`, lists the units, triggers, actions, positions and bounds rules may use at this level. It is a guide: the compiler is the final judge, and its errors tell you what to fix.

```json
{vocab}
```

{seeds}
If the score plateaus, abandon the current mechanism and try one from a different family.
