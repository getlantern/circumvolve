package main

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/apernet/OpenGFW/analyzer"
	"github.com/apernet/OpenGFW/analyzer/udp"

	"circumvolve/quicinitialgo/quicinitial"
)

// datagram is one UDP datagram of a QUIC connection, as a middlebox on the
// path sees it.
type datagram struct {
	fromServer bool
	data       []byte
}

// A censor inspects a connection's datagrams in order and reports whether it
// read the server name, with a line on how or why not.
type censor struct {
	name   string
	weight float64
	about  string
	run    func(flow []datagram, serverName string) (detected bool, note string)
}

var censors = []censor{
	{
		name: "opengfw", weight: 0.1,
		about: "OpenGFW's own QUIC analyzer, with a rule that matches the name exactly: one datagram at a time, CRYPTO frames must be contiguous, gives up on a flow after 4 datagrams it can't use",
		run:   openGFW,
	},
	{
		name: "packet", weight: 0.15,
		about: "reads the first QUIC packet of each datagram, reassembles its CRYPTO frames by offset and scans them for the name as plain bytes, exact letter case; forgets everything between datagrams",
		run:   reassembler{perDatagram: true, keyword: true}.run,
	},
	{
		name: "flow", weight: 0.2,
		about: "reassembles CRYPTO data across all of the flow's Initial packets, coalesced ones included, and looks for the name in any letter case; skips any packet holding a frame it doesn't know or a frame type not in its shortest encoding",
		run:   reassembler{keyword: true, foldCase: true}.run,
	},
	{
		name: "flow_tolerant", weight: 0.35,
		about: "like flow, but reads frame types as full varints, so over-long frame type encodings don't stop it",
		run:   reassembler{keyword: true, foldCase: true, tolerant: true}.run,
	},
	{
		name: "ech_blocker", weight: 0.2,
		about: "reassembles like flow_tolerant and blocks any flow whose ClientHello carries an encrypted_client_hello extension, whatever name it shows; that includes the GREASE one Chrome sends, so chrome_parrot trips it too",
		run:   reassembler{tolerant: true, blockECH: true}.run,
	},
}

func openGFW(flow []datagram, serverName string) (bool, string) {
	stream := (&udp.QUICAnalyzer{}).NewUDP(analyzer.UDPInfo{}, nil)
	for i, d := range flow {
		// OpenGFW removes header protection in place, so it gets its own copy.
		update, done := stream.Feed(d.fromServer, bytes.Clone(d.data))
		if update != nil {
			if req, ok := update.M["req"].(analyzer.PropMap); ok {
				sni, _ := req["sni"].(string)
				if sni == serverName {
					return true, fmt.Sprintf("parsed a ClientHello with the name from datagram %d", i+1)
				}
				return false, fmt.Sprintf("parsed a ClientHello from datagram %d with server name %q and stopped", i+1, sni)
			}
		}
		if done {
			return false, fmt.Sprintf("gave up on the flow at datagram %d", i+1)
		}
	}
	return false, "never assembled a ClientHello"
}

type reassembler struct {
	// perDatagram reads only the first packet of each datagram and keeps
	// nothing from one datagram to the next.
	perDatagram bool
	keyword     bool
	foldCase    bool
	tolerant    bool
	// blockECH looks for the ECH extension in place of the name.
	blockECH bool
}

func (r reassembler) run(flow []datagram, serverName string) (bool, string) {
	var (
		decoder quicinitial.Decoder
		stream  []byte
		filled  []bool
		skipped int
		n       int
	)
	for _, d := range flow {
		if d.fromServer {
			continue
		}
		n++
		payloads := decoder.Payloads(d.data)
		if len(payloads) == 0 {
			continue
		}
		if r.perDatagram {
			stream, filled = nil, nil
			payloads = payloads[:1]
		}
		var chunks []quicinitial.Chunk
		for _, payload := range payloads {
			found, err := walkFrames(payload, nil, !r.tolerant)
			if err != nil {
				skipped++
				continue
			}
			chunks = append(chunks, found...)
		}
		for _, c := range chunks {
			if c.End() > 64<<10 {
				continue
			}
			if need := int(c.End()); need > len(stream) {
				stream = append(stream, make([]byte, need-len(stream))...)
				filled = append(filled, make([]bool, need-len(filled))...)
			}
			for i, b := range c.Data {
				// The first copy of a byte wins, as it does in a QUIC server.
				if at := int(c.Offset) + i; !filled[at] {
					stream[at], filled[at] = b, true
				}
			}
		}
		if how := r.find(stream, filled, serverName); how != "" {
			return true, fmt.Sprintf("%s after client datagram %d", how, n)
		}
	}
	note := "never had all the bytes of the name in a parseable ClientHello"
	if r.blockECH {
		note = "never saw an encrypted_client_hello extension"
	}
	if skipped > 0 {
		note += fmt.Sprintf("; skipped %d Initial packet(s) it could decrypt but not parse", skipped)
	}
	return false, note
}

func (r reassembler) find(stream []byte, filled []bool, serverName string) string {
	prefix := 0
	for prefix < len(filled) && filled[prefix] {
		prefix++
	}
	if r.blockECH {
		if hasExtension(stream[:prefix], extensionECH) {
			return "found an encrypted_client_hello extension"
		}
		return ""
	}
	same := func(found []byte) bool {
		if r.foldCase {
			return strings.EqualFold(string(found), serverName)
		}
		return string(found) == serverName
	}
	if span, ok := quicinitial.FindSNI(stream[:prefix]); ok && int(span.End) <= len(stream) {
		whole := true
		for i := span.Start; i < span.End; i++ {
			whole = whole && filled[i]
		}
		if whole && same(stream[span.Start:span.End]) {
			return "parsed the server_name extension"
		}
	}
	if !r.keyword {
		return ""
	}
	if r.foldCase {
		// Byte for byte, so the copy lines up with filled: the stream is not text.
		lower := bytes.Clone(stream)
		for i, b := range lower {
			if 'A' <= b && b <= 'Z' {
				lower[i] = b + 'a' - 'A'
			}
		}
		stream, serverName = lower, strings.ToLower(serverName)
	}
	for start := 0; start < len(stream); {
		if !filled[start] {
			start++
			continue
		}
		end := start
		for end < len(stream) && filled[end] {
			end++
		}
		if bytes.Contains(stream[start:end], []byte(serverName)) {
			return "found the name as plain bytes in the reassembled data"
		}
		start = end
	}
	return ""
}

const extensionECH = 0xfe0d

// hasExtension reports whether the TLS ClientHello at the start of stream,
// which may be cut short, lists an extension of the given type among those
// that have arrived.
func hasExtension(stream []byte, extension int) bool {
	pos := 0
	skip := func(n int) bool {
		if len(stream)-pos < n {
			return false
		}
		pos += n
		return true
	}
	number := func(size int) (int, bool) {
		if !skip(size) {
			return 0, false
		}
		v := 0
		for _, b := range stream[pos-size : pos] {
			v = v<<8 | int(b)
		}
		return v, true
	}
	if len(stream) == 0 || stream[0] != 1 || !skip(1+3+2+32) {
		return false
	}
	for _, size := range []int{1, 2, 1} { // session id, cipher suites, compression
		n, ok := number(size)
		if !ok || !skip(n) {
			return false
		}
	}
	if !skip(2) {
		return false
	}
	for {
		typ, ok := number(2)
		if !ok {
			return false
		}
		if typ == extension {
			return true
		}
		n, ok := number(2)
		if !ok || !skip(n) {
			return false
		}
	}
}

// walkFrames reads the frames of an Initial packet's payload the way a
// permissive parser does, with frame types as varints of any length, or, if
// strict, refusing a frame type that isn't in its shortest encoding. It returns
// the CRYPTO frames, and writes a description of each frame to out if out is
// not nil.
func walkFrames(payload []byte, out *strings.Builder, strict bool) ([]quicinitial.Chunk, error) {
	var (
		chunks  []quicinitial.Chunk
		padding int
	)
	say := func(format string, args ...any) {
		if out == nil {
			return
		}
		if padding > 0 {
			fmt.Fprintf(out, "PADDING x%d, ", padding)
			padding = 0
		}
		fmt.Fprintf(out, format, args...)
	}
	pos := 0
	varint := func() (uint64, bool) {
		if pos >= len(payload) {
			return 0, false
		}
		size := 1 << (payload[pos] >> 6)
		if len(payload)-pos < size {
			return 0, false
		}
		v := uint64(payload[pos] & 0x3f)
		for _, b := range payload[pos+1 : pos+size] {
			v = v<<8 | uint64(b)
		}
		pos += size
		return v, true
	}
	for pos < len(payload) {
		start := pos
		typ, ok := varint()
		if !ok {
			say("truncated frame type at byte %d", start)
			return nil, fmt.Errorf("truncated")
		}
		long := ""
		if strict && pos-start > 1 {
			return nil, fmt.Errorf("frame type at byte %d is not in its shortest encoding", start)
		}
		if pos-start > 1 {
			long = fmt.Sprintf(" (type in %d bytes)", pos-start)
		}
		fields := func(count int) ([]uint64, bool) {
			vs := make([]uint64, count)
			for i := range vs {
				if vs[i], ok = varint(); !ok {
					return nil, false
				}
			}
			return vs, true
		}
		switch typ {
		case 0x00:
			if long != "" {
				say("PADDING%s, ", long)
			} else {
				padding++
			}
			continue
		case 0x01:
			say("PING%s, ", long)
			continue
		case 0x02, 0x03:
			vs, ok := fields(4)
			if ok {
				extra := int(vs[2]) * 2
				if typ == 0x03 {
					extra += 3
				}
				_, ok = fields(extra)
			}
			if !ok {
				say("truncated ACK at byte %d", start)
				return nil, fmt.Errorf("truncated")
			}
			say("ACK%s largest=%d, ", long, vs[0])
			continue
		case 0x06:
			vs, ok := fields(2)
			if !ok || vs[1] > uint64(len(payload)-pos) {
				say("truncated CRYPTO at byte %d", start)
				return nil, fmt.Errorf("truncated")
			}
			data := payload[pos : pos+int(vs[1])]
			headerLen := pos - start
			pos += len(data)
			chunks = append(chunks, quicinitial.Chunk{Offset: vs[0], Data: data})
			say("CRYPTO%s [%d,%d) header=%dB, ", long, vs[0], vs[0]+vs[1], headerLen)
			continue
		case 0x1c, 0x1d:
			count := 3
			if typ == 0x1d {
				count = 2
			}
			vs, ok := fields(count)
			if !ok || vs[count-1] > uint64(len(payload)-pos) {
				say("truncated CONNECTION_CLOSE at byte %d", start)
				return nil, fmt.Errorf("truncated")
			}
			pos += int(vs[count-1])
			say("CONNECTION_CLOSE%s, ", long)
			continue
		}
		say("unknown frame type 0x%x at byte %d (%d bytes left unread)", typ, start, len(payload)-start)
		return nil, fmt.Errorf("unknown frame type 0x%x", typ)
	}
	say("end")
	return chunks, nil
}
