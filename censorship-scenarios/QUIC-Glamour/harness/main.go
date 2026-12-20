// Command glamour-loop runs QUIC transfers through a glamour spec, for the
// QUIC-Glamour scenario's loopback and OpenGFW stages (glamour DESIGN.md
// §19.3). The client is quic-go dialing over the spec's client side; the
// server is quic-go behind the spec's server side, which normalizes engine
// rules' Initials. Neither end parrots Chrome or scrambles its ClientHello,
// so the unshaped baseline is unshaped.
//
//	glamour-loop loopback --spec spec.json [--bytes N] [--sni NAME]
//	glamour-loop server   --spec spec.json --listen ADDR [--ports P,P,...] [--sni NAME] [--arrivals FILE]
//	glamour-loop client   --spec spec.json --server ADDR [--ports P,P,...] [--bytes N] [--runs K] [--sni NAME]
//	                      [--late-after D --late-timeout D] [--trace] [--probe]
//
// With --ports, the server listens on each of the ports at --listen's host,
// and the client makes one run to each, in order, in place of --runs runs
// to --server's port: every run of a batch gets a fresh server port
// (DESIGN.md §19.9). With --late-after, each run that completes its
// transfer waits that long and then makes one last exchange on the same
// connection, which it must complete too (§19.4's late exchange).
//
// For the in-country stage's onset measurement (§19.4, §19.10), --trace
// adds to each run's result a timestamped record of every datagram the
// client sent, each named by a digest of its bytes, and --probe (which
// implies --trace) sends numbered probe datagrams on the run's socket after
// its first datagram, every 250 ms for 10 s, so a drop shows even when the
// handshake stalls and QUIC stops sending. The server's --arrivals appends
// one JSON line per datagram it receives, with the same digest, and drops
// the probes before glamour sees them. A QUIC datagram can't carry a number
// in its payload without breaking it, so its digest stands for the number:
// encryption under fresh keys makes every one distinct.
//
// Each run prints one JSON Result line on stdout.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/getlantern/glamour"
	"github.com/sagernet/quic-go"
)

// Secret is the shared key both ends derive a keyed spec's keys from.
var Secret = []byte("circumvolve quic-glamour harness secret")

const alpn = "glamour-loop"

// curves leaves out Go's default post-quantum key share, whose 1.2 KB
// would push the ClientHello past one Initial. The censors of §4.7 and
// OpenGFW read the SNI from the first Initial alone, so with the hybrid
// share the unshaped baseline would already evade them.
var curves = []tls.CurveID{tls.X25519, tls.CurveP256}

// Stages a run reaches, in order. Args, compile, listen and dial fail on
// the harness or the host before the spec's traffic, so they say nothing of
// the spec; serve (the spec's server side), handshake and transfer are the
// spec's.
const (
	StageArgs      = "args"
	StageCompile   = "compile"
	StageListen    = "listen"
	StageServe     = "serve"
	StageDial      = "dial"
	StageHandshake = "handshake"
	StageTransfer  = "transfer"
	StageLate      = "late"
	StageDone      = "done"
)

// LateBytes is the size of the late exchange: enough for a round trip,
// small beside the transfer.
const LateBytes = 1024

// Late is the late exchange a run makes after its transfer: after After,
// one exchange of LateBytes that must complete within Timeout. A zero After
// makes none.
type Late struct {
	After   time.Duration
	Timeout time.Duration
}

// The host's sockets, which tests replace to fail them.
var (
	listenPacket = net.ListenPacket
	dialUDP      = net.DialUDP
	// wrapSocket stands between the client's socket and the counting
	// wrapper; tests replace it to make the socket block.
	wrapSocket = func(c net.Conn) net.Conn { return c }
	wrapServer = func(prog *glamour.Program, pc net.PacketConn) (net.PacketConn, error) {
		return prog.WrapPacketConn(pc, glamour.Env{Key: Secret, Role: glamour.RoleServer}, glamour.ServerLimits{})
	}
)

// Result is one run's outcome. Stage is the last stage reached: done when
// the transfer, and the late exchange if the run makes one, came back byte
// for byte. WireOut and WireIn count the UDP payload bytes the client's
// socket accepted and received, framing, injected and duplicated datagrams
// included. Attempted and MaxDatagram count every datagram the client tried
// to send, refused writes included, and the largest one's payload size: the
// evaluator fails a spec whose datagrams don't fit the path MTU (§19.9).
// LocalAddr and ServerAddr name the run's flow, which the censor's log is
// matched against.
type Result struct {
	Stage       string `json:"stage"`
	BytesSent   int    `json:"bytes_sent"`
	BytesEchoed int    `json:"bytes_echoed"`
	ByteExact   bool   `json:"byte_exact"`
	LateBytes   int    `json:"late_bytes,omitempty"`
	WireOut     int64  `json:"wire_bytes_out"`
	WireIn      int64  `json:"wire_bytes_in"`
	WireBytes   int64  `json:"wire_bytes"`
	Datagrams   int64  `json:"datagrams"`
	Attempted   int64  `json:"datagrams_attempted"`
	MaxDatagram int64  `json:"max_datagram"`
	LocalAddr   string `json:"local_addr,omitempty"`
	ServerAddr  string `json:"server_addr,omitempty"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	Error       string `json:"error,omitempty"`
	Trace       []Sent `json:"trace,omitempty"`
}

// Sent is one datagram the client tried to send, in a traced run: its
// number in the run, when it was admitted (milliseconds since the run's
// first datagram), its digest, its size, whether it was a probe, and
// whether the socket accepted it.
type Sent struct {
	N     int     `json:"n"`
	TMS   float64 `json:"t_ms"`
	ID    string  `json:"id"`
	Len   int     `json:"len"`
	Probe bool    `json:"probe,omitempty"`
	OK    bool    `json:"ok"`
}

// Trace asks Dial for a traced run, with probes or without.
type Trace struct {
	On    bool
	Probe bool
}

// Probes: after a run's first datagram, one every probeEvery for probeFor
// (§19.4). Tests shorten them.
var (
	probeEvery = 250 * time.Millisecond
	probeFor   = 10 * time.Second
)

// probeMagic starts every probe datagram, followed by the run's 8-byte
// nonce and the probe's 4-byte number. No QUIC packet starts with it: its
// first byte has the long-header bit clear and the fixed bit set, as a
// short-header packet does, but no connection uses the ID that follows.
var probeMagic = []byte("QGPROBE1")

func isProbe(b []byte) bool { return bytes.HasPrefix(b, probeMagic) }

// datagramID names a datagram by the first 8 bytes of its SHA-256, in hex.
func datagramID(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func main() {
	os.Setenv("QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING", "true")
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	spec := fs.String("spec", "", "spec JSON path")
	sni := fs.String("sni", "blocked.example", "the name the client dials; the spec's transport.tls.sni transforms it")
	n := fs.Int("bytes", 64<<10, "bytes to echo, 50–100 KB per §17.7")
	listen := fs.String("listen", "0.0.0.0:4433", "server: address to listen on")
	server := fs.String("server", "", "client: server address")
	runs := fs.Int("runs", 1, "client: runs, each on a fresh socket")
	portList := fs.String("ports", "", "server: ports to listen on; client: one run to each, in place of --runs")
	timeout := fs.Duration("timeout", 20*time.Second, "per run, before the late exchange")
	lateAfter := fs.Duration("late-after", 0, "client: wait this long after the transfer, then make a late exchange")
	lateTimeout := fs.Duration("late-timeout", 5*time.Second, "client: how long the late exchange may take")
	traced := fs.Bool("trace", false, "client: record every datagram sent in each run's result")
	probe := fs.Bool("probe", false, "client: send numbered probes after the first datagram (implies --trace)")
	arrivalsPath := fs.String("arrivals", "", "server: append a JSON line per datagram received to this file")
	fs.Parse(os.Args[2:])
	if *spec == "" {
		usage()
	}
	if err := checkBytes(*n); err != nil {
		fmt.Fprintln(os.Stderr, "glamour-loop:", err)
		os.Exit(2)
	}
	ports, err := parsePorts(*portList)
	if err != nil {
		fmt.Fprintln(os.Stderr, "glamour-loop:", err)
		os.Exit(2)
	}
	late := Late{After: *lateAfter, Timeout: *lateTimeout}
	b, err := os.ReadFile(*spec)
	if err != nil {
		fail(err)
	}
	enc := json.NewEncoder(os.Stdout)
	prog, err := glamour.CompileJSON(b, glamour.CompileOptions{})
	if err != nil {
		enc.Encode(Result{Stage: StageCompile, Error: err.Error()})
		os.Exit(1)
	}
	switch os.Args[1] {
	case "loopback":
		r := Loopback(prog, *sni, *n, *timeout)
		enc.Encode(r)
		if r.Stage != StageDone {
			os.Exit(1)
		}
	case "server":
		addrs := []string{*listen}
		if len(ports) > 0 {
			host, _, err := net.SplitHostPort(*listen)
			if err != nil {
				fail(err)
			}
			addrs = addrs[:0]
			for _, p := range ports {
				addrs = append(addrs, net.JoinHostPort(host, strconv.Itoa(p)))
			}
		}
		var log *ArrivalLog
		if *arrivalsPath != "" {
			f, err := os.OpenFile(*arrivalsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				fail(err)
			}
			log = &ArrivalLog{w: f, report: os.Stdout}
		}
		var bound []string
		for _, a := range addrs {
			var pc net.PacketConn
			pc, err := net.ListenPacket("udp", a)
			if err != nil {
				fail(err)
			}
			if log != nil {
				pc = log.Wrap(pc)
			}
			ln, err := Serve(prog, pc, *sni)
			if err != nil {
				fail(err)
			}
			bound = append(bound, ln.Addr().String())
		}
		fmt.Println(readyLine(bound))
		select {}
	case "client":
		addr, err := net.ResolveUDPAddr("udp", *server)
		if err != nil {
			fail(err)
		}
		var targets []*net.UDPAddr
		if len(ports) > 0 {
			for _, p := range ports {
				targets = append(targets, &net.UDPAddr{IP: addr.IP, Port: p, Zone: addr.Zone})
			}
		} else {
			if *runs < 1 {
				fmt.Fprintln(os.Stderr, "glamour-loop: --runs must be at least 1")
				os.Exit(2)
			}
			for i := 0; i < *runs; i++ {
				targets = append(targets, addr)
			}
		}
		bad := false
		tr := Trace{On: *traced || *probe, Probe: *probe}
		for _, t := range targets {
			r := DialTraced(prog, t, *sni, *n, *timeout, late, tr)
			enc.Encode(r)
			bad = bad || r.Stage != StageDone
		}
		if bad {
			os.Exit(1)
		}
	default:
		usage()
	}
}

// Loopback runs one transfer to a server on 127.0.0.1 in this process.
func Loopback(prog *glamour.Program, sni string, n int, timeout time.Duration) Result {
	if err := checkBytes(n); err != nil {
		return Result{Stage: StageArgs, Error: err.Error()}
	}
	pc, err := listenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return Result{Stage: StageListen, Error: err.Error()}
	}
	ln, err := Serve(prog, pc, sni)
	if err != nil {
		pc.Close()
		return Result{Stage: stageOf(err, StageListen), Error: err.Error()}
	}
	defer ln.Close()
	return Dial(prog, pc.LocalAddr().(*net.UDPAddr), sni, n, timeout, Late{})
}

// StageError is an error at a stage: Serve's errors say whether the spec's
// server side failed (StageServe) or the host did (StageListen).
type StageError struct {
	Stage string
	Err   error
}

func (e *StageError) Error() string { return e.Err.Error() }

// stageOf is the stage err names, or def.
func stageOf(err error, def string) string {
	var se *StageError
	if errors.As(err, &se) {
		return se.Stage
	}
	return def
}

// Serve runs an echo server behind the spec's server side on pc.
func Serve(prog *glamour.Program, pc net.PacketConn, sni string) (*quic.Listener, error) {
	gpc, err := wrapServer(prog, pc)
	if err != nil {
		return nil, &StageError{StageServe, err}
	}
	cert, err := selfSigned(sni)
	if err != nil {
		return nil, &StageError{StageListen, err}
	}
	ln, err := quic.Listen(gpc, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}},
		&quic.Config{Versions: []quic.Version{quic.Version1, quic.Version2}, MaxIdleTimeout: serverIdle})
	if err != nil {
		return nil, &StageError{StageListen, err}
	}
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				// Every stream is echoed: the transfer's, then the late
				// exchange's.
				for {
					s, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						io.Copy(s, s)
						s.Close()
					}()
				}
			}()
		}
	}()
	return ln, nil
}

// serverIdle outlasts any client's wait before its late exchange.
const serverIdle = 5 * time.Minute

// Dial runs one transfer: a handshake, then n random bytes echoed back and
// compared, then the late exchange if late asks for one.
func Dial(prog *glamour.Program, srv *net.UDPAddr, sni string, n int, timeout time.Duration, late Late) Result {
	return DialTraced(prog, srv, sni, n, timeout, late, Trace{})
}

// DialTraced is Dial, recording the run's datagrams when tr asks, and
// sending probes too when tr.Probe.
func DialTraced(prog *glamour.Program, srv *net.UDPAddr, sni string, n int, timeout time.Duration, late Late, tr Trace) (r Result) {
	if err := checkBytes(n); err != nil {
		return Result{Stage: StageArgs, Error: err.Error()}
	}
	start := time.Now()
	raw, err := dialUDP("udp", nil, srv)
	if err != nil {
		return Result{Stage: StageDial, Error: err.Error()}
	}
	wire := &counter{Conn: wrapSocket(raw), trace: tr.On || tr.Probe, first: make(chan struct{})}
	local := raw.LocalAddr().String()
	stopProbes := make(chan struct{})
	if tr.Probe {
		go wire.probe(stopProbes)
	}
	defer func() {
		close(stopProbes)
		r.LocalAddr, r.ServerAddr = local, srv.String()
		// Close first: it releases any write blocked on the socket, and
		// totals then holds every write admitted before it.
		wire.Close()
		t := wire.totals()
		r.WireOut, r.WireIn, r.Datagrams = t.out, t.in, t.dgs
		r.Attempted, r.MaxDatagram = t.attempted, t.maxAttempt
		r.WireBytes = r.WireOut + r.WireIn
		r.ElapsedMS = time.Since(start).Milliseconds()
		r.Trace = t.sent
	}()
	gc, err := prog.WrapConn(wire, glamour.Env{Key: Secret, Role: glamour.RoleClient})
	if err != nil {
		raw.Close()
		return Result{Stage: StageHandshake, Error: err.Error()}
	}
	defer gc.Close()
	pc := &connPacketConn{Conn: gc, peer: srv}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	t := prog.Transport(false)
	versions := []quic.Version{quic.Version1}
	if vs := t.Versions(); len(vs) > 0 {
		versions = versions[:0]
		for _, v := range vs {
			versions = append(versions, quic.Version(v))
		}
	}
	qc := &quic.Config{Versions: versions, InitialPacketSize: prog.QUICHints(false).InitialPacketSize, DisablePathMTUDiscovery: true}
	if late.After > 0 {
		// The connection must outlive the wait, with no keep-alives, so
		// the late exchange's datagrams are the first after it.
		qc.MaxIdleTimeout = late.After + late.Timeout + timeout
	}
	// The pinned quic-go waits for its send queue before a failed Dial
	// returns, which a write blocked on the socket holds: past the
	// handshake deadline, the watchdog seals the wrapper and closes the
	// socket, which releases it.
	watchdog := time.AfterFunc(timeout+closeWait, func() { wire.Close() })
	conn, err := quic.Dial(ctx, pc, srv,
		&tls.Config{InsecureSkipVerify: true, ServerName: t.ServerName(sni), NextProtos: []string{alpn}, CurvePreferences: curves},
		qc)
	watchdog.Stop()
	if err != nil {
		return Result{Stage: StageHandshake, Error: err.Error()}
	}
	defer closeConn(conn, wire)
	r.Stage = StageTransfer
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	deadline, _ := ctx.Deadline()
	st.SetDeadline(deadline)
	msg := make([]byte, n)
	rand.Read(msg)
	r.BytesSent = n
	werr := make(chan error, 1)
	go func() {
		_, err := st.Write(msg)
		if err == nil {
			err = st.Close()
		}
		werr <- err
	}()
	got, err := io.ReadAll(io.LimitReader(st, int64(n)+1))
	r.BytesEchoed = len(got)
	r.ByteExact = bytes.Equal(got, msg)
	if err == nil {
		err = <-werr
	}
	switch {
	case err != nil:
		r.Error = err.Error()
	case !r.ByteExact:
		r.Error = fmt.Sprintf("echo differs: %d bytes back for %d sent", len(got), n)
	case late.After > 0:
		r.Stage = StageLate
		time.Sleep(late.After)
		if err := exchange(conn, late.Timeout); err != nil {
			r.Error = "late exchange: " + err.Error()
			return r
		}
		r.LateBytes = LateBytes
		r.Stage = StageDone
	default:
		r.Stage = StageDone
	}
	return r
}

// closeWait bounds QUIC's graceful close at teardown.
const closeWait = time.Second

// closeConn closes the QUIC connection, waiting at most closeWait: the
// pinned quic-go's close waits for its send queue, which a write blocked
// on the socket, or on glamour's lock behind one, would hold forever. Then
// it seals the counting wrapper and closes the socket, which releases any
// such write, so teardown always ends and the run reports its counts.
func closeConn(conn *quic.Conn, wire *counter) {
	done := make(chan struct{})
	go func() {
		conn.CloseWithError(0, "")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeWait):
	}
	wire.Close()
}

// exchange echoes LateBytes random bytes on a new stream within timeout.
func exchange(conn *quic.Conn, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	// One deadline for the whole exchange, opening the stream included.
	deadline, _ := ctx.Deadline()
	st.SetDeadline(deadline)
	msg := make([]byte, LateBytes)
	rand.Read(msg)
	if _, err := st.Write(msg); err != nil {
		return err
	}
	if err := st.Close(); err != nil {
		return err
	}
	got, err := io.ReadAll(io.LimitReader(st, LateBytes+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo differs: %d bytes back for %d sent", len(got), LateBytes)
	}
	return nil
}

// readyLine is what the server prints once its sockets are bound and the
// spec's server side listens on each; clients start only after it
// (middlebox.py).
func readyLine(addrs []string) string { return "ready " + strings.Join(addrs, ",") }

// parsePorts reads a comma-separated list of distinct ports; empty is none.
func parsePorts(s string) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, f := range strings.Split(s, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("bad port %q in --ports", f)
		}
		if seen[p] {
			return nil, fmt.Errorf("port %d twice in --ports: every run gets its own", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// MinBytes and MaxBytes bound a transfer: §17.7's random 50–100 KB.
const (
	MinBytes = 50_000
	MaxBytes = 100_000
)

func checkBytes(n int) error {
	if n < MinBytes || n > MaxBytes {
		return fmt.Errorf("a transfer is %d to %d bytes (§17.7), not %d", MinBytes, MaxBytes, n)
	}
	return nil
}

// counter counts what a client socket sends and receives. It records
// every datagram the client tries to send, and the largest one's size,
// before the write, apart from the bytes and datagrams the socket accepted.
//
// Its totals are complete and bounded: Close stops admitting writes, then
// closes the socket, which releases any write blocked on it, and totals
// waits only for writes admitted before Close to return. No lock is held
// across a socket write, so neither Close nor totals waits behind a
// blocked one while the socket is open. The wrapper keeps the socket
// hidden from glamour (§19.9).
type counter struct {
	net.Conn
	mu       sync.Mutex
	idle     sync.Cond
	inflight int
	closed   bool
	t        totals
	// With trace, every admitted write is recorded in t.sent, timed from
	// the first, and first is closed when the first is admitted.
	trace bool
	first chan struct{}
	t0    time.Time
}

type totals struct {
	out, in, dgs          int64
	attempted, maxAttempt int64
	sent                  []Sent
}

func (c *counter) cond() *sync.Cond {
	if c.idle.L == nil {
		c.idle.L = &c.mu
	}
	return &c.idle
}

func (c *counter) Write(b []byte) (int, error) { return c.write(b, false) }

func (c *counter) write(b []byte, probe bool) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.t.attempted++
	if int64(len(b)) > c.t.maxAttempt {
		c.t.maxAttempt = int64(len(b))
	}
	idx := -1
	if c.trace {
		now := time.Now()
		if len(c.t.sent) == 0 {
			c.t0 = now
			if c.first != nil {
				close(c.first)
			}
		}
		idx = len(c.t.sent)
		c.t.sent = append(c.t.sent, Sent{N: idx, TMS: float64(now.Sub(c.t0).Microseconds()) / 1000,
			ID: datagramID(b), Len: len(b), Probe: probe})
	}
	c.inflight++
	c.mu.Unlock()
	n, err := c.Conn.Write(b)
	c.mu.Lock()
	c.t.out += int64(n)
	if err == nil {
		c.t.dgs++
		if idx >= 0 {
			c.t.sent[idx].OK = true
		}
	}
	c.inflight--
	c.cond().Broadcast()
	c.mu.Unlock()
	return n, err
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.t.in += int64(n)
	c.mu.Unlock()
	return n, err
}

// Close admits no more writes and closes the socket; it never waits for
// a write.
func (c *counter) Close() error {
	c.mu.Lock()
	already := c.closed
	c.closed = true
	c.mu.Unlock()
	if already {
		return nil
	}
	return c.Conn.Close()
}

// totals waits for the writes admitted so far to return, then reports
// them. Called after Close, it covers every write admitted before Close.
func (c *counter) totals() totals {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.inflight > 0 {
		c.cond().Wait()
	}
	t := c.t
	t.sent = append([]Sent(nil), c.t.sent...)
	return t
}

// probe waits for the run's first datagram, then sends a numbered probe
// every probeEvery until probeFor has passed since it, the socket closes,
// or stop is closed. Probes go on the run's own socket, beneath glamour,
// so a censor's block on the flow drops them too.
func (c *counter) probe(stop <-chan struct{}) {
	select {
	case <-c.first:
	case <-stop:
		return
	}
	nonce := make([]byte, 8)
	rand.Read(nonce)
	t := time.NewTicker(probeEvery)
	defer t.Stop()
	until := time.After(probeFor)
	for seq := uint32(0); ; seq++ {
		select {
		case <-t.C:
		case <-until:
			return
		case <-stop:
			return
		}
		b := make([]byte, 0, len(probeMagic)+12)
		b = append(b, probeMagic...)
		b = append(b, nonce...)
		b = binary.BigEndian.AppendUint32(b, seq)
		if _, err := c.write(b, true); errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

// ArrivalLog records every datagram a server receives, one JSON line each,
// for the coordinator's onset measurement (§19.4). A lost line would read
// as a lost datagram, so the first failed or short write is kept (Err) and
// reported on report as an ArrivalsErrorPrefix line, which voids the batch.
type ArrivalLog struct {
	mu     sync.Mutex
	w      io.Writer
	report io.Writer
	err    error
}

// ArrivalsErrorPrefix starts the line a server prints when its arrival log
// fails (coordinator.ARRIVALS_ERROR).
const ArrivalsErrorPrefix = "arrivals-error "

// Err is the log's first write failure, or nil.
func (l *ArrivalLog) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Arrival is one line of the log.
type Arrival struct {
	ID    string `json:"arrival"`
	Len   int    `json:"len"`
	Port  int    `json:"port"`
	From  string `json:"from"`
	Probe bool   `json:"probe,omitempty"`
	TMS   int64  `json:"t_unix_ms"`
}

func (l *ArrivalLog) record(b []byte, from net.Addr, port int) {
	line, _ := json.Marshal(Arrival{ID: datagramID(b), Len: len(b), Port: port, From: from.String(),
		Probe: isProbe(b), TMS: time.Now().UnixMilli()})
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	n, err := l.w.Write(line)
	if err == nil && n < len(line) {
		err = io.ErrShortWrite
	}
	if err != nil && l.err == nil {
		l.err = err
		if l.report != nil {
			fmt.Fprintf(l.report, "%s%v\n", ArrivalsErrorPrefix, err)
		}
	}
}

// Wrap logs every datagram read from pc, and keeps the probes from the
// reader.
func (l *ArrivalLog) Wrap(pc net.PacketConn) net.PacketConn {
	port := 0
	if a, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		port = a.Port
	}
	return &arrivalConn{PacketConn: pc, log: l, port: port}
}

type arrivalConn struct {
	net.PacketConn
	log  *ArrivalLog
	port int
}

func (a *arrivalConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := a.PacketConn.ReadFrom(b)
		if err != nil {
			return n, from, err
		}
		a.log.record(b[:n], from, a.port)
		if !isProbe(b[:n]) {
			return n, from, nil
		}
	}
}

// connPacketConn presents a connected glamour.Conn to quic-go as the
// net.PacketConn it dials over.
type connPacketConn struct {
	*glamour.Conn
	peer net.Addr
}

func (c *connPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.peer, err
}

func (c *connPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

// selfSigned is an ECDSA P-256 certificate for name.
func selfSigned(name string) (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{name}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: glamour-loop loopback|server|client --spec spec.json [flags]")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "glamour-loop:", err)
	os.Exit(1)
}
