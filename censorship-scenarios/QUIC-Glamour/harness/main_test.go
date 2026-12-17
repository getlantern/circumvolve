package main

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getlantern/glamour"
)

// fakeConn is a net.Conn whose writes fail with err, or block until
// release is closed.
type fakeConn struct {
	net.Conn
	err     error
	started chan struct{}
	release chan struct{}
}

func (f *fakeConn) Write(b []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	if f.release != nil {
		close(f.started)
		<-f.release
	}
	return len(b), nil
}

// A datagram is counted only when its write succeeds.
func TestCounterCountsSentDatagrams(t *testing.T) {
	c := &counter{Conn: &fakeConn{err: errors.New("no route")}}
	c.Write(make([]byte, 100))
	if out, _, dgs := c.totals(); out != 0 || dgs != 0 {
		t.Fatalf("a failed write counted: %d bytes, %d datagrams", out, dgs)
	}
	c = &counter{Conn: &fakeConn{}}
	c.Write(make([]byte, 100))
	if out, _, dgs := c.totals(); out != 100 || dgs != 1 {
		t.Fatalf("%d bytes, %d datagrams", out, dgs)
	}
}

// Totals read while a write is under way, as after Close with a timer
// still sending, wait for it and include it.
func TestCounterTotalsWaitForAWriteInProgress(t *testing.T) {
	f := &fakeConn{started: make(chan struct{}), release: make(chan struct{})}
	c := &counter{Conn: f}
	go c.Write(make([]byte, 100))
	<-f.started
	got := make(chan int64, 1)
	go func() {
		out, _, _ := c.totals()
		got <- out
	}()
	select {
	case out := <-got:
		t.Fatalf("totals returned %d during a write", out)
	case <-time.After(100 * time.Millisecond):
	}
	close(f.release)
	if out := <-got; out != 100 {
		t.Fatalf("totals %d, want the write's 100", out)
	}
}

// Each failure reports the stage that tells the evaluator whose it is: the
// host's sockets fail at listen and dial, the spec's server side at serve.
func TestSetupStages(t *testing.T) {
	p := compile(t, `{"shaping":1}`)
	boom := errors.New("boom")

	listen := listenPacket
	listenPacket = func(string, string) (net.PacketConn, error) { return nil, boom }
	r := Loopback(p, "blocked.example", MinBytes, time.Second)
	listenPacket = listen
	if r.Stage != StageListen || r.Error != "boom" {
		t.Fatalf("listen: %+v", r)
	}

	dial := dialUDP
	dialUDP = func(string, *net.UDPAddr, *net.UDPAddr) (*net.UDPConn, error) { return nil, boom }
	r = Loopback(p, "blocked.example", MinBytes, time.Second)
	dialUDP = dial
	if r.Stage != StageDial || r.Error != "boom" {
		t.Fatalf("dial: %+v", r)
	}

	wrap := wrapServer
	wrapServer = func(*glamour.Program, net.PacketConn) (net.PacketConn, error) { return nil, boom }
	r = Loopback(p, "blocked.example", MinBytes, time.Second)
	wrapServer = wrap
	if r.Stage != StageServe || r.Error != "boom" {
		t.Fatalf("serve: %+v", r)
	}

	if r = Loopback(p, "blocked.example", MinBytes, 10*time.Second); r.Stage != StageDone {
		t.Fatalf("restored: %+v", r)
	}
}

func compile(t *testing.T, js string) *glamour.Program {
	t.Helper()
	p, err := glamour.CompileJSON([]byte(js), glamour.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func builtin(t *testing.T, name string) *glamour.Program {
	t.Helper()
	p, err := glamour.Builtin(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMain(m *testing.M) {
	if os.Getenv("GLAMOUR_LOOP_CHILD") == "1" {
		// Run as glamour-loop itself, with this process's own arguments,
		// for tests of the command.
		main()
		os.Exit(0)
	}
	os.Setenv("QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING", "true")
	os.Exit(m.Run())
}

// The server prints its ready line on stdout only once it listens: a
// client dialing the printed address completes a transfer.
func TestServerReadyLine(t *testing.T) {
	// A path with a space, passed as one argument.
	dir := filepath.Join(t.TempDir(), "with space")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	spec := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(spec, []byte(`{"shaping":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "server", "--spec", spec, "--listen", "127.0.0.1:0")
	cmd.Env = append(os.Environ(), "GLAMOUR_LOOP_CHILD=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	lines := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(out).ReadString('\n')
		lines <- line
	}()
	var line string
	select {
	case line = <-lines:
	case <-time.After(10 * time.Second):
		t.Fatal("no ready line on stdout")
	}
	addr, ok := strings.CutPrefix(strings.TrimSpace(line), "ready ")
	if !ok {
		t.Fatalf("first line %q", line)
	}
	udp, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if r := Dial(compile(t, `{"shaping":1}`), udp, "blocked.example", MinBytes, 10*time.Second); r.Stage != StageDone {
		t.Fatalf("%+v", r)
	}
}

// The empty spec and specs of every kind transfer byte for byte, and the
// wire counts cover at least the payload both ways.
func TestLoopbackTransfers(t *testing.T) {
	specs := map[string]*glamour.Program{
		"empty":         compile(t, `{"shaping":1}`),
		"initial-split": builtin(t, "initial-split"),
		"initial-decoy": builtin(t, "initial-decoy"),
		"salamander":    builtin(t, "salamander-compat"),
		"h3-tagged":     builtin(t, "h3-tagged"),
		"engine rules": compile(t, `{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[
			{"tamper":{"field":"header.reserved_bits","value":3}},{"insert":{"frame":"ack","largest":70000}}]}]}`),
		"dual client hello": compile(t, `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"dual"},"transport":{"tls":{"sni":"none"}},
			"rules":[{"on":{"unit":"quic.initial","dir":"out","where":{"carries":"client_hello"}},
			"do":[{"insert":{"frame":"crypto","offset":{"uniform":[0,64]},"client_hello":{"sni":"blocked.example"}}}]}]}`),
	}
	for name, p := range specs {
		for i := 0; i < 3; i++ {
			r := Loopback(p, "blocked.example", 50<<10, 10*time.Second)
			if r.Stage != StageDone || !r.ByteExact || r.BytesEchoed != 50<<10 || r.Error != "" {
				t.Fatalf("%s: %+v", name, r)
			}
			if r.WireOut < 50<<10 || r.WireIn < 50<<10 || r.WireBytes != r.WireOut+r.WireIn || r.Datagrams == 0 {
				t.Fatalf("%s: wire counts %+v", name, r)
			}
		}
	}
}

// A spec that drops every datagram never completes a handshake, and one
// whose server can't read its framing fails too.
func TestLoopbackFailures(t *testing.T) {
	drop := compile(t, `{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{}}]}]}`)
	r := Loopback(drop, "blocked.example", 50<<10, 2*time.Second)
	if r.Stage != StageHandshake || r.Error == "" || r.ByteExact || r.WireOut != 0 {
		t.Fatalf("drop: %+v", r)
	}

	// The handshake completes, then every datagram after the first few is
	// dropped, so the transfer stalls.
	late := compile(t, `{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":[6,100000]}},"do":[{"drop":{}}]}]}`)
	r = Loopback(late, "blocked.example", 50<<10, 2*time.Second)
	if r.Stage != StageTransfer || r.Error == "" || r.ByteExact {
		t.Fatalf("late drop: %+v", r)
	}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Serve(builtin(t, "salamander-compat"), pc, "blocked.example")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r = Dial(compile(t, `{"shaping":1}`), pc.LocalAddr().(*net.UDPAddr), "blocked.example", 50<<10, 2*time.Second)
	if r.Stage != StageHandshake || r.WireOut == 0 {
		t.Fatalf("mismatched spec: %+v", r)
	}
}

// Shaping costs wire bytes: a spec padding every Initial and injecting
// datagrams sends more than the empty spec for the same transfer.
func TestLoopbackWireBytes(t *testing.T) {
	sum := func(p *glamour.Program) int64 {
		var n int64
		for i := 0; i < 3; i++ {
			r := Loopback(p, "blocked.example", 64<<10, 10*time.Second)
			if r.Stage != StageDone {
				t.Fatal(r)
			}
			n += r.WireOut
		}
		return n
	}
	empty := sum(compile(t, `{"shaping":1}`))
	heavy := sum(compile(t, `{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"every_packets":2}},
		"do":[{"inject":{"count":2,"size":1000,"content":{"random":{}}}}]}]}`))
	if heavy < empty+20000 {
		t.Fatalf("injected datagrams didn't count: %d vs %d", heavy, empty)
	}
}

// A transfer is 50–100 KB (§17.7): an empty or tiny one would pass byte
// for byte while proving nothing, and a larger one is out of contract.
func TestTransferSize(t *testing.T) {
	p := compile(t, `{"shaping":1}`)
	for _, n := range []int{0, 1, MinBytes - 1, MaxBytes + 1} {
		r := Loopback(p, "blocked.example", n, 2*time.Second)
		if r.Stage != StageArgs || r.ByteExact || r.Error == "" {
			t.Fatalf("%d bytes: %+v", n, r)
		}
	}
	for _, n := range []int{MinBytes, MaxBytes} {
		if r := Loopback(p, "blocked.example", n, 10*time.Second); r.Stage != StageDone || r.BytesEchoed != n {
			t.Fatalf("%d bytes: %+v", n, r)
		}
	}
}
