// Strategy: the baseline. Re-encodes the packet's frames as the QUIC stack
// built them (other frames, then CRYPTO in wire order, padding last), so the
// only evasion is the SNI slicing quic-go already does.
package strategy

import (
	"circumvolve/quicinitialgo/quicinitial"
)

// # EVOLVE-BLOCK-START

// Layout returns the new payload of one client Initial packet, or nil to send
// the packet as it was built.
func Layout(p *quicinitial.Initial) []byte {
	var b []byte
	for _, f := range p.Other {
		b = append(b, f...)
	}
	for _, c := range p.Crypto {
		b = quicinitial.AppendCrypto(b, c.Offset, c.Data)
	}
	return b
}

// # EVOLVE-BLOCK-END
