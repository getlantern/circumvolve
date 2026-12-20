package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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

// A datagram is counted as sent only when its write succeeds, and as
// attempted either way, with the largest attempted size kept apart.
func TestCounterCountsSentDatagrams(t *testing.T) {
	c := &counter{Conn: &fakeConn{err: errors.New("message too long")}}
	c.Write(make([]byte, 1600))
	if got := c.totals(); got.out != 0 || got.dgs != 0 || got.attempted != 1 || got.maxAttempt != 1600 {
		t.Fatalf("a refused write: %+v", got)
	}
	c = &counter{Conn: &fakeConn{}}
	c.Write(make([]byte, 100))
	c.Write(make([]byte, 40))
	if got := c.totals(); got.out != 140 || got.dgs != 2 || got.attempted != 2 || got.maxAttempt != 100 {
		t.Fatalf("%+v", got)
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
		got <- c.totals().out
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

// blockingConn is a socket whose writes block until it is closed, as a
// write on a full socket buffer does.
type blockingConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
	closed  chan struct{}
}

func (b *blockingConn) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.closed
	return 0, net.ErrClosed
}

func (b *blockingConn) Close() error {
	close(b.closed)
	return nil
}

// Teardown never waits behind a write blocked on the socket: Close
// returns at once and releases it, and the totals then include the
// blocked write's attempt. A write after Close isn't admitted or counted.
func TestCounterCloseReleasesABlockedWrite(t *testing.T) {
	b := &blockingConn{started: make(chan struct{}), closed: make(chan struct{})}
	c := &counter{Conn: b}
	go c.Write(make([]byte, 1400))
	<-b.started
	done := make(chan totals, 1)
	go func() {
		c.Close()
		done <- c.totals()
	}()
	select {
	case got := <-done:
		if got.attempted != 1 || got.maxAttempt != 1400 || got.dgs != 0 {
			t.Fatalf("%+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close and totals waited behind a blocked write")
	}
	if _, err := c.Write(make([]byte, 2000)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a write after Close: %v", err)
	}
	if got := c.totals(); got.attempted != 1 || got.maxAttempt != 1400 {
		t.Fatalf("a write after Close counted: %+v", got)
	}
}

// Every datagram a spec injects reaches the wrapper's attempted counts:
// a 1,900-byte injected datagram is the largest, though loopback accepts it.
func TestLoopbackRecordsTheLargestDatagram(t *testing.T) {
	big := compile(t, `{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true}},
		"do":[{"inject":{"count":1,"size":1900,"content":{"random":{}}}}]}]}`)
	r := Loopback(big, "blocked.example", MinBytes, 10*time.Second)
	if r.Stage != StageDone || r.MaxDatagram != 1900 || r.Attempted < r.Datagrams || r.Datagrams == 0 {
		t.Fatalf("%+v", r)
	}
	r = Loopback(compile(t, `{"shaping":1}`), "blocked.example", MinBytes, 10*time.Second)
	if r.Stage != StageDone || r.MaxDatagram > 1472 || r.MaxDatagram == 0 {
		t.Fatalf("empty spec: %+v", r)
	}
}

// The late exchange runs after its wait, on the same connection, and a
// run passes only once it completes; a server that stops answering after
// the transfer fails the run at the late stage.
func TestLateExchange(t *testing.T) {
	p := compile(t, `{"shaping":1}`)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Serve(p, pc, "blocked.example")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := pc.LocalAddr().(*net.UDPAddr)
	r := Dial(p, srv, "blocked.example", MinBytes, 10*time.Second, Late{After: 300 * time.Millisecond, Timeout: 2 * time.Second})
	if r.Stage != StageDone || r.LateBytes != LateBytes || r.ElapsedMS < 300 {
		t.Fatalf("%+v", r)
	}
	if r.LocalAddr == "" || r.ServerAddr != srv.String() {
		t.Fatalf("flow %q > %q", r.LocalAddr, r.ServerAddr)
	}

	// A proxy that forwards until told to stop, then drops everything, as
	// a censor's delayed residual block does.
	stop := make(chan struct{})
	proxy := dropAfter(t, srv, stop)
	go func() {
		time.Sleep(200 * time.Millisecond)
		close(stop)
	}()
	r = Dial(p, proxy, "blocked.example", MinBytes, 10*time.Second, Late{After: 500 * time.Millisecond, Timeout: time.Second})
	if r.Stage != StageLate || r.Error == "" || !r.ByteExact {
		t.Fatalf("blocked after the transfer: %+v", r)
	}
}

// dropAfter relays datagrams between one client and srv until stop is
// closed, then drops them all.
func dropAfter(t *testing.T, srv *net.UDPAddr, stop chan struct{}) *net.UDPAddr {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp4", nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	var mu sync.Mutex
	var client *net.UDPAddr
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			client = from
			mu.Unlock()
			if !stopped() {
				back.Write(buf[:n])
			}
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			c := client
			mu.Unlock()
			if c != nil && !stopped() {
				front.WriteToUDP(buf[:n], c)
			}
		}
	}()
	return front.LocalAddr().(*net.UDPAddr)
}

// The server listens on every port of --ports and names them all in its
// ready line; the client makes one run to each, in order.
func TestPortsFlag(t *testing.T) {
	if _, err := parsePorts("20001,20001"); err == nil {
		t.Fatal("a repeated port was accepted")
	}
	for _, bad := range []string{"0", "65536", "x", "1,,2"} {
		if _, err := parsePorts(bad); err == nil {
			t.Fatalf("%q was accepted", bad)
		}
	}
	if got, err := parsePorts("20001, 20002"); err != nil || len(got) != 2 || got[1] != 20002 {
		t.Fatalf("%v %v", got, err)
	}
	dir := t.TempDir()
	spec := filepath.Join(dir, "spec.json")
	os.WriteFile(spec, []byte(`{"shaping":1}`), 0o600)
	// The ports are free when chosen, but another process may take one
	// before the server binds it: then the server exits, and the test
	// tries fresh ports.
	var ports []int
	var list string
	for attempt := 0; ; attempt++ {
		ports = freePorts(t, 2)
		list = strconv.Itoa(ports[0]) + "," + strconv.Itoa(ports[1])
		srv := exec.Command(os.Args[0], "server", "--spec", spec, "--listen", "127.0.0.1:0", "--ports", list)
		srv.Env = append(os.Environ(), "GLAMOUR_LOOP_CHILD=1")
		out, _ := srv.StdoutPipe()
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Process.Kill()
		line, _ := bufio.NewReader(out).ReadString('\n')
		want := "ready 127.0.0.1:" + strconv.Itoa(ports[0]) + ",127.0.0.1:" + strconv.Itoa(ports[1])
		if strings.TrimSpace(line) == want {
			break
		}
		if line != "" || attempt == 4 {
			t.Fatalf("ready line %q, want %q", line, want)
		}
	}
	cl := exec.Command(os.Args[0], "client", "--spec", spec, "--server", "127.0.0.1:1", "--ports", list,
		"--runs", "5", "--late-after", "100ms", "--late-timeout", "2s")
	cl.Env = append(os.Environ(), "GLAMOUR_LOOP_CHILD=1")
	got, err := cl.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, got)
	}
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d results, want one per port: %s", len(lines), got)
	}
	for i, l := range lines {
		var r Result
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatal(err)
		}
		if r.Stage != StageDone || r.LateBytes != LateBytes || r.ServerAddr != "127.0.0.1:"+strconv.Itoa(ports[i]) {
			t.Fatalf("run %d: %+v", i, r)
		}
	}
}

func freePorts(t *testing.T, n int) []int {
	t.Helper()
	var out []int
	var held []net.PacketConn
	for len(out) < n {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, pc)
		out = append(out, pc.LocalAddr().(*net.UDPAddr).Port)
	}
	for _, pc := range held {
		pc.Close()
	}
	return out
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
	if r := Dial(compile(t, `{"shaping":1}`), udp, "blocked.example", MinBytes, 10*time.Second, Late{}); r.Stage != StageDone {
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
	r = Dial(compile(t, `{"shaping":1}`), pc.LocalAddr().(*net.UDPAddr), "blocked.example", 50<<10, 2*time.Second, Late{})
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

// stallingSocket passes writes until stall is closed, then blocks every
// write until the socket is closed, as a full socket buffer does.
type stallingSocket struct {
	net.Conn
	stall   chan struct{}
	closed  chan struct{}
	once    sync.Once
	blocked chan struct{}
	bOnce   sync.Once
}

func (s *stallingSocket) Write(b []byte) (int, error) {
	select {
	case <-s.stall:
		s.bOnce.Do(func() { close(s.blocked) })
		<-s.closed
		return 0, net.ErrClosed
	default:
		return s.Conn.Write(b)
	}
}

func (s *stallingSocket) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

// A run whose socket blocks once its transfer is done still ends, and
// reports its result and counts: teardown closes the socket rather than
// waiting behind the blocked write, and QUIC's close is bounded.
func TestTeardownDoesntWaitOnABlockedSocket(t *testing.T) {
	p := compile(t, `{"shaping":1}`)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Serve(p, pc, "blocked.example")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sock := &stallingSocket{stall: make(chan struct{}), closed: make(chan struct{}), blocked: make(chan struct{})}
	wrap := wrapSocket
	wrapSocket = func(c net.Conn) net.Conn { sock.Conn = c; return sock }
	defer func() { wrapSocket = wrap }()
	// The socket stalls during the late exchange's wait.
	go func() {
		time.Sleep(time.Second)
		close(sock.stall)
	}()
	done := make(chan Result, 1)
	go func() {
		done <- Dial(p, pc.LocalAddr().(*net.UDPAddr), "blocked.example", MinBytes, 5*time.Second,
			Late{After: 1500 * time.Millisecond, Timeout: time.Second})
	}()
	select {
	case r := <-done:
		if r.Stage != StageLate || !r.ByteExact || r.Attempted <= r.Datagrams || r.Datagrams == 0 {
			t.Fatalf("%+v", r)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("teardown hung behind a write blocked on the socket")
	}
}

// A run whose very first write blocks on the socket still ends at its
// handshake deadline and reports its result and counts: the dial's
// watchdog seals the wrapper and closes the socket.
func TestADialBlockedOnItsFirstWriteEnds(t *testing.T) {
	p := compile(t, `{"shaping":1}`)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	sock := &stallingSocket{stall: make(chan struct{}), closed: make(chan struct{}), blocked: make(chan struct{})}
	close(sock.stall)
	wrap := wrapSocket
	wrapSocket = func(c net.Conn) net.Conn { sock.Conn = c; return sock }
	defer func() { wrapSocket = wrap }()
	done := make(chan Result, 1)
	go func() {
		done <- Dial(p, pc.LocalAddr().(*net.UDPAddr), "blocked.example", MinBytes, time.Second, Late{})
	}()
	select {
	case r := <-done:
		if r.Stage != StageHandshake || r.Attempted < 1 || r.Datagrams != 0 || r.Error == "" {
			t.Fatalf("%+v", r)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the dial hung behind its first write")
	}
}

// With --ports, the client makes one run per port whatever --runs says;
// without, --runs must be at least 1.
func TestClientRunsFlag(t *testing.T) {
	spec := filepath.Join(t.TempDir(), "spec.json")
	os.WriteFile(spec, []byte(`{"shaping":1}`), 0o600)
	cl := exec.Command(os.Args[0], "client", "--spec", spec, "--server", "127.0.0.1:1", "--runs", "-1")
	cl.Env = append(os.Environ(), "GLAMOUR_LOOP_CHILD=1")
	out, err := cl.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(string(out), "--runs") {
		t.Fatalf("%v: %s", err, out)
	}
	ports := freePorts(t, 2)
	cl = exec.Command(os.Args[0], "client", "--spec", spec, "--server", "127.0.0.1:1", "--runs", "-1",
		"--ports", strconv.Itoa(ports[0])+","+strconv.Itoa(ports[1]), "--timeout", "300ms")
	cl.Env = append(os.Environ(), "GLAMOUR_LOOP_CHILD=1")
	got, _ := cl.Output()
	if n := len(strings.Split(strings.TrimSpace(string(got)), "\n")); n != 2 {
		t.Fatalf("%d results for 2 ports: %s", n, got)
	}
}

// syncBuffer is an io.Writer safe for the server's concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b = append(s.b, p...)
	return len(p), nil
}

func (s *syncBuffer) arrivals(t *testing.T) []Arrival {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Arrival
	for _, l := range strings.Split(strings.TrimSpace(string(s.b)), "\n") {
		if l == "" {
			continue
		}
		var a Arrival
		if err := json.Unmarshal([]byte(l), &a); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		out = append(out, a)
	}
	return out
}

func shortProbes(t *testing.T, every, total time.Duration) {
	t.Helper()
	oe, of := probeEvery, probeFor
	probeEvery, probeFor = every, total
	t.Cleanup(func() { probeEvery, probeFor = oe, of })
}

func tracedServer(t *testing.T, p *glamour.Program) (*net.UDPAddr, *syncBuffer) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	buf := &syncBuffer{}
	ln, err := Serve(p, (&ArrivalLog{w: buf}).Wrap(pc), "blocked.example")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return pc.LocalAddr().(*net.UDPAddr), buf
}

// A traced run names every datagram it sent by the digest the server's
// arrival log names it by; probes are numbered in the trace, logged at the
// server and kept from QUIC, so the transfer still completes.
func TestTraceMatchesArrivals(t *testing.T) {
	shortProbes(t, 20*time.Millisecond, 300*time.Millisecond)
	p := compile(t, `{"shaping":1}`)
	srv, buf := tracedServer(t, p)
	r := DialTraced(p, srv, "blocked.example", MinBytes, 10*time.Second,
		Late{After: 400 * time.Millisecond, Timeout: 2 * time.Second}, Trace{On: true, Probe: true})
	if r.Stage != StageDone {
		t.Fatalf("%+v", r)
	}
	if int64(len(r.Trace)) != r.Attempted || r.Trace[0].TMS != 0 {
		t.Fatalf("%d traced of %d attempted, first at %v", len(r.Trace), r.Attempted, r.Trace[0].TMS)
	}
	// The server logs a datagram when its read loop reads it, in its own
	// goroutine, so the last probes can still be unread when the client
	// returns: wait, bounded, until every datagram sent has been logged.
	arrived := map[string]Arrival{}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		for _, a := range buf.arrivals(t) {
			arrived[a.ID] = a
		}
		missing := false
		for _, s := range r.Trace {
			if _, ok := arrived[s.ID]; s.OK && !ok {
				missing = true
				break
			}
		}
		if !missing || time.Now().After(deadline) {
			break
		}
	}
	probes := 0
	for i, s := range r.Trace {
		if s.N != i || (i > 0 && s.TMS < r.Trace[i-1].TMS) {
			t.Fatalf("entry %d out of order: %+v", i, s)
		}
		a, ok := arrived[s.ID]
		if s.OK && !ok {
			t.Fatalf("datagram %d (%s) never arrived", i, s.ID)
		}
		if s.Probe {
			probes++
			if !a.Probe || s.Len != len(probeMagic)+12 {
				t.Fatalf("probe %d: %+v / %+v", i, s, a)
			}
		}
	}
	if probes < 5 || probes > 20 {
		t.Fatalf("%d probes in 300 ms at one per 20 ms", probes)
	}

	// Untraced runs carry no trace and send no probes.
	if r := Dial(p, srv, "blocked.example", MinBytes, 10*time.Second, Late{}); r.Stage != StageDone || r.Trace != nil {
		t.Fatalf("%+v", r)
	}
}

// Behind a path that starts dropping everything, the probes keep going
// after the handshake stalls, so the trace ends in datagrams that never
// arrived, starting near when the drop began.
func TestProbesShowWhenADropBegins(t *testing.T) {
	shortProbes(t, 25*time.Millisecond, 1500*time.Millisecond)
	p := compile(t, `{"shaping":1}`)
	srv, buf := tracedServer(t, p)
	stop := make(chan struct{})
	proxy := dropAfter(t, srv, stop)
	go func() {
		time.Sleep(300 * time.Millisecond)
		close(stop)
	}()
	r := DialTraced(p, proxy, "blocked.example", MinBytes, 3*time.Second,
		Late{After: 600 * time.Millisecond, Timeout: 500 * time.Millisecond}, Trace{Probe: true})
	if r.Stage == StageDone {
		t.Fatalf("passed a path that drops everything: %+v", r)
	}
	arrived := map[string]bool{}
	for _, a := range buf.arrivals(t) {
		arrived[a.ID] = true
	}
	onset := -1
	for i := len(r.Trace) - 1; i >= 0 && !arrived[r.Trace[i].ID]; i-- {
		onset = i
	}
	if onset <= 0 {
		t.Fatalf("no lost suffix after a delivered prefix (onset %d of %d)", onset, len(r.Trace))
	}
	if at := r.Trace[onset].TMS; at < 200 || at > 600 {
		t.Fatalf("loss begins at %v ms, want about 300", at)
	}
	if n := len(r.Trace) - onset; n < 10 {
		t.Fatalf("only %d datagrams after the drop began", n)
	}
}

// The command's flags: --probe on the client traces each run, and
// --arrivals on the server appends to the file.
func TestTraceFlags(t *testing.T) {
	dir := t.TempDir()
	spec := filepath.Join(dir, "spec.json")
	log := filepath.Join(dir, "arrivals.jsonl")
	os.WriteFile(spec, []byte(`{"shaping":1}`), 0o600)
	srv := exec.Command(os.Args[0], "server", "--spec", spec, "--listen", "127.0.0.1:0", "--arrivals", log)
	srv.Env = append(os.Environ(), "GLAMOUR_LOOP_CHILD=1")
	out, _ := srv.StdoutPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	line, _ := bufio.NewReader(out).ReadString('\n')
	addr, ok := strings.CutPrefix(strings.TrimSpace(line), "ready ")
	if !ok {
		t.Fatalf("ready line %q", line)
	}
	cl := exec.Command(os.Args[0], "client", "--spec", spec, "--server", addr, "--probe")
	cl.Env = append(os.Environ(), "GLAMOUR_LOOP_CHILD=1")
	got, err := cl.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, got)
	}
	var r Result
	if err := json.Unmarshal(got, &r); err != nil || r.Stage != StageDone || len(r.Trace) == 0 {
		t.Fatalf("%v %+v", err, r)
	}
	b, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(b), `"arrival":"`+r.Trace[0].ID+`"`) {
		t.Fatalf("the first datagram isn't in the arrival log: %v %s", err, b)
	}
}

type failingWriter struct{ short bool }

func (w failingWriter) Write(b []byte) (int, error) {
	if w.short {
		return len(b) - 1, nil
	}
	return 0, errors.New("no space left on device")
}

// A failed or short arrival-log write is kept and reported once, so the
// coordinator voids the batch rather than read the loss as the censor's.
func TestArrivalLogReportsWriteFailures(t *testing.T) {
	for _, short := range []bool{false, true} {
		report := &syncBuffer{}
		l := &ArrivalLog{w: failingWriter{short: short}, report: report}
		from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}
		l.record([]byte("one"), from, 1)
		l.record([]byte("two"), from, 1)
		if l.Err() == nil {
			t.Fatalf("short=%v: no error kept", short)
		}
		if short && !errors.Is(l.Err(), io.ErrShortWrite) {
			t.Fatalf("short write kept as %v", l.Err())
		}
		report.mu.Lock()
		got := string(report.b)
		report.mu.Unlock()
		if strings.Count(got, ArrivalsErrorPrefix) != 1 || !strings.HasPrefix(got, ArrivalsErrorPrefix) {
			t.Fatalf("short=%v: reported %q", short, got)
		}
	}
	ok := &ArrivalLog{w: &syncBuffer{}, report: &syncBuffer{}}
	ok.record([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, 1)
	if ok.Err() != nil {
		t.Fatal(ok.Err())
	}
}
