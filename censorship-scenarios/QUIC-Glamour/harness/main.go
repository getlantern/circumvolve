// Command glamour-loop runs QUIC transfers through a glamour spec, for the
// QUIC-Glamour scenario's loopback and OpenGFW stages (glamour DESIGN.md
// §19.3). The client is quic-go dialing over the spec's client side; the
// server is quic-go behind the spec's server side, which normalizes engine
// rules' Initials. Neither end parrots Chrome or scrambles its ClientHello,
// so the unshaped baseline is unshaped.
//
//	glamour-loop loopback --spec spec.json [--bytes N] [--sni NAME]
//	glamour-loop server   --spec spec.json --listen ADDR [--sni NAME]
//	glamour-loop client   --spec spec.json --server ADDR [--bytes N] [--runs K] [--sni NAME]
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
	StageDone      = "done"
)

// The host's sockets, which tests replace to fail them.
var (
	listenPacket = net.ListenPacket
	dialUDP      = net.DialUDP
	wrapServer   = func(prog *glamour.Program, pc net.PacketConn) (net.PacketConn, error) {
		return prog.WrapPacketConn(pc, glamour.Env{Key: Secret, Role: glamour.RoleServer}, glamour.ServerLimits{})
	}
)

// Result is one run's outcome. Stage is the last stage reached: done when
// the transfer came back byte for byte. WireOut and WireIn count the UDP
// payload bytes the client's socket sent and received, framing, injected
// and duplicated datagrams included.
type Result struct {
	Stage       string `json:"stage"`
	BytesSent   int    `json:"bytes_sent"`
	BytesEchoed int    `json:"bytes_echoed"`
	ByteExact   bool   `json:"byte_exact"`
	WireOut     int64  `json:"wire_bytes_out"`
	WireIn      int64  `json:"wire_bytes_in"`
	WireBytes   int64  `json:"wire_bytes"`
	Datagrams   int64  `json:"datagrams"`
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
	timeout := fs.Duration("timeout", 20*time.Second, "per run")
	fs.Parse(os.Args[2:])
	if *spec == "" {
		usage()
	}
	if err := checkBytes(*n); err != nil {
		fmt.Fprintln(os.Stderr, "glamour-loop:", err)
		os.Exit(2)
	}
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
		pc, err := net.ListenPacket("udp", *listen)
		if err != nil {
			fail(err)
		}
		ln, err := Serve(prog, pc, *sni)
		if err != nil {
			fail(err)
		}
		fmt.Println(readyLine(ln.Addr()))
		select {}
	case "client":
		addr, err := net.ResolveUDPAddr("udp", *server)
		if err != nil {
			fail(err)
		}
		bad := false
		for i := 0; i < *runs; i++ {
			r := Dial(prog, addr, *sni, *n, *timeout)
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
	return Dial(prog, pc.LocalAddr().(*net.UDPAddr), sni, n, timeout)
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
		&quic.Config{Versions: []quic.Version{quic.Version1, quic.Version2}})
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
				s, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				io.Copy(s, s)
				s.Close()
			}()
		}
	}()
	return ln, nil
}

// Dial runs one transfer: a handshake, then n random bytes echoed back and
// compared.
func Dial(prog *glamour.Program, srv *net.UDPAddr, sni string, n int, timeout time.Duration) (r Result) {
	if err := checkBytes(n); err != nil {
		return Result{Stage: StageArgs, Error: err.Error()}
	}
	start := time.Now()
	raw, err := dialUDP("udp", nil, srv)
	if err != nil {
		return Result{Stage: StageDial, Error: err.Error()}
	}
	wire := &counter{Conn: raw}
	defer func() {
		r.WireOut, r.WireIn, r.Datagrams = wire.totals()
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
	conn, err := quic.Dial(ctx, pc, srv,
		&tls.Config{InsecureSkipVerify: true, ServerName: t.ServerName(sni), NextProtos: []string{alpn}, CurvePreferences: curves},
		&quic.Config{Versions: versions, InitialPacketSize: prog.QUICHints(false).InitialPacketSize, DisablePathMTUDiscovery: true})
	if err != nil {
		return Result{Stage: StageHandshake, Error: err.Error()}
	}
	defer conn.CloseWithError(0, "")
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
	default:
		r.Stage = StageDone
	}
	return r
}

// readyLine is what the server prints once its socket is bound and the
// spec's server side is listening; clients start only after it (opengfw.py).
func readyLine(addr net.Addr) string { return "ready " + addr.String() }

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

// counter counts the UDP payload bytes a client socket sends and receives,
// and the datagrams it sent. A write and its count happen under mu, which
// totals takes too, so a total read after Close includes any write a timer
// had already begun.
type counter struct {
	net.Conn
	mu           sync.Mutex
	out, in, dgs int64
}

func (c *counter) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, err := c.Conn.Write(b)
	c.out += int64(n)
	if err == nil {
		c.dgs++
	}
	return n, err
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.in += int64(n)
	c.mu.Unlock()
	return n, err
}

func (c *counter) totals() (out, in, dgs int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out, c.in, c.dgs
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
