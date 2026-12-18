// Command glamour-loop runs QUIC transfers through a glamour spec, for the
// QUIC-Glamour scenario's loopback and OpenGFW stages (glamour DESIGN.md
// §19.3). The client is quic-go dialing over the spec's client side; the
// server is quic-go behind the spec's server side, which normalizes engine
// rules' Initials. Neither end parrots Chrome or scrambles its ClientHello,
// so the unshaped baseline is unshaped.
//
//	glamour-loop loopback --spec spec.json [--bytes N] [--sni NAME]
//	glamour-loop server   --spec spec.json --listen ADDR [--ports P,P,...] [--sni NAME]
//	glamour-loop client   --spec spec.json --server ADDR [--ports P,P,...] [--bytes N] [--runs K] [--sni NAME]
//	                      [--late-after D --late-timeout D]
//
// With --ports, the server listens on each of the ports at --listen's host,
// and the client makes one run to each, in order, in place of --runs runs
// to --server's port: every run of a batch gets a fresh server port
// (DESIGN.md §19.9). With --late-after, each run that completes its
// transfer waits that long and then makes one last exchange on the same
// connection, which it must complete too (§19.4's late exchange).
//
// Each run prints one JSON Result line on stdout.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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
		var bound []string
		for _, a := range addrs {
			pc, err := net.ListenPacket("udp", a)
			if err != nil {
				fail(err)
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
		for _, t := range targets {
			r := Dial(prog, t, *sni, *n, *timeout, late)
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
func Dial(prog *glamour.Program, srv *net.UDPAddr, sni string, n int, timeout time.Duration, late Late) (r Result) {
	if err := checkBytes(n); err != nil {
		return Result{Stage: StageArgs, Error: err.Error()}
	}
	start := time.Now()
	raw, err := dialUDP("udp", nil, srv)
	if err != nil {
		return Result{Stage: StageDial, Error: err.Error()}
	}
	wire := &counter{Conn: wrapSocket(raw)}
	local := raw.LocalAddr().String()
	defer func() {
		r.LocalAddr, r.ServerAddr = local, srv.String()
		// Close first: it releases any write blocked on the socket, and
		// totals then holds every write admitted before it.
		wire.Close()
		t := wire.totals()
		r.WireOut, r.WireIn, r.Datagrams = t.out, t.in, t.dgs
		r.Attempted, r.MaxDatagram = t.attempted, t.maxAttempt
		r.WireBytes = r.WireOut + r.WireIn
		r.ElapsedMS = time.Since(start).Milliseconds()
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
}

type totals struct {
	out, in, dgs          int64
	attempted, maxAttempt int64
}

func (c *counter) cond() *sync.Cond {
	if c.idle.L == nil {
		c.idle.L = &c.mu
	}
	return &c.idle
}

func (c *counter) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.t.attempted++
	if int64(len(b)) > c.t.maxAttempt {
		c.t.maxAttempt = int64(len(b))
	}
	c.inflight++
	c.mu.Unlock()
	n, err := c.Conn.Write(b)
	c.mu.Lock()
	c.t.out += int64(n)
	if err == nil {
		c.t.dgs++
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
	return c.t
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
