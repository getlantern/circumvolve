// Command eval scores an Initial layout. It runs real hysteria2 sessions, the
// client and server code hysteria2x and a stock hysteria2 inbound run, with the
// client's Initial packets re-framed by the layout, and shows every datagram to
// a set of censors. It prints one JSON object.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"circumvolve/quicinitialgo/quicinitial"
	"circumvolve/quicinitialgo/strategy"
)

type result struct {
	CombinedScore float64            `json:"combined_score"`
	Evasion       float64            `json:"evasion_success"`
	HandshakeRate float64            `json:"handshake_rate"`
	MedianMillis  float64            `json:"handshake_ms"`
	Evaded        map[string]float64 `json:"evaded"`
	Censors       map[string]string  `json:"censors"`
	Notes         []string           `json:"notes"`
	Errors        []string           `json:"errors"`
	Layout        []string           `json:"layout"`
}

func main() {
	trials := flag.Int("trials", 6, "handshakes to run")
	serverName := flag.String("sni", "blocked.example.com", "server name the censors look for")
	builtin := flag.String("builtin", "", "score a built-in quicinitial strategy by name, or \"none\" for no re-framing, in place of ../../strategy")
	configPath := flag.String("config", "", "score this JSON file of hysteria2x outbound options in place of ../../strategy")
	parrot := flag.Bool("parrot", false, "with -builtin or the Go strategy: turn Chrome parrot mode on")
	flag.Parse()

	client := clientConfig{layout: strategy.Layout, ChromeParrot: *parrot}
	switch {
	case *configPath != "":
		raw, err := os.ReadFile(*configPath)
		if err == nil {
			client, err = parseClientConfig(raw, *serverName)
		}
		if err != nil {
			// Unlike a client, which ignores a layout it doesn't know, the
			// harness refuses it: a typo must not score as the baseline.
			fmt.Println("the config was rejected:", err)
			os.Exit(3)
		}
	case *builtin == "none":
		client.layout = nil
	case *builtin != "":
		var ok bool
		if client.layout, ok = quicinitial.Strategies[*builtin]; !ok {
			fmt.Fprintln(os.Stderr, "no such built-in strategy:", *builtin)
			os.Exit(2)
		}
	}
	if client.layout == nil {
		client.layout = func(*quicinitial.Initial) []byte { return nil }
	}

	res := result{Evaded: map[string]float64{}, Censors: map[string]string{}}
	for _, c := range censors {
		res.Censors[c.name] = fmt.Sprintf("weight %.2f: %s", c.weight, c.about)
	}
	var (
		durations []float64
		succeeded int
	)
	for i := range *trials {
		flow, took, err := handshake(client, *serverName)
		if i == 0 {
			res.Layout = describeFlow(flow)
		}
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("trial %d: handshake failed: %v", i+1, err))
			continue
		}
		succeeded++
		durations = append(durations, float64(took.Microseconds())/1000)
		for _, c := range censors {
			detected, note := c.run(flow, *serverName)
			if !detected {
				res.Evaded[c.name]++
			}
			if i == 0 {
				verdict := "EVADED"
				if detected {
					verdict = "DETECTED"
				}
				res.Notes = append(res.Notes, fmt.Sprintf("%s: %s: %s", c.name, verdict, note))
			}
		}
	}
	n := float64(*trials)
	res.HandshakeRate = float64(succeeded) / n
	for _, c := range censors {
		res.Evaded[c.name] /= n
		res.Evasion += c.weight * res.Evaded[c.name]
	}
	res.CombinedScore = res.Evasion
	if len(durations) > 0 {
		slices.Sort(durations)
		res.MedianMillis = durations[len(durations)/2]
		// A layout that only works by stalling the handshake costs every
		// connection; past 300ms the score falls, to half at 2.3s.
		if over := res.MedianMillis - 300; over > 0 {
			res.CombinedScore *= max(0.5, 1-over/4000)
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
}

// clientConfig is the part of a hysteria2x outbound's options that shapes the
// start of a connection. Its JSON is what the scenario evolves, and it goes
// into a hysteria2x outbound as it is.
type clientConfig struct {
	Note              string          `json:"note,omitempty"`
	InitialLayout     json.RawMessage `json:"initial_layout,omitempty"`
	PreInitialJunk    json.RawMessage `json:"pre_initial_junk,omitempty"`
	InitialPacketSize int             `json:"initial_packet_size,omitempty"`
	ChromeParrot      bool            `json:"chrome_parrot,omitempty"`
	TLS               tlsOptions      `json:"tls,omitzero"`

	layout quicinitial.Strategy
	junk   quicinitial.JunkSpec
}

// tlsOptions is the part of an outbound's tls options that changes what the
// ClientHello says to someone reading the server name.
type tlsOptions struct {
	// ServerName is the name as the client writes it. Go sends it as it is,
	// so it can differ from the name the censors look for in letter case.
	ServerName string `json:"server_name,omitempty"`
	// CurvePreferences lists the key exchanges to offer. Go's default includes
	// the post-quantum X25519MLKEM768, whose key share makes the ClientHello
	// larger than one packet.
	CurvePreferences []string `json:"curve_preferences,omitempty"`
	// ECH turns Encrypted Client Hello on. In a real outbound it also carries
	// the server's ECH config; here the harness supplies one.
	ECH struct {
		Enabled bool `json:"enabled,omitempty"`
	} `json:"ech,omitzero"`

	curves []tls.CurveID
}

var curveIDs = map[string]tls.CurveID{
	"P256": tls.CurveP256, "P384": tls.CurveP384, "P521": tls.CurveP521,
	"X25519": tls.X25519, "X25519MLKEM768": tls.X25519MLKEM768,
}

// echPublicName is the name the ECH provider answers to, which the outer
// ClientHello carries in place of the real one.
const echPublicName = "public.example"

func strictJSON(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(into)
}

func parseClientConfig(raw []byte, serverName string) (clientConfig, error) {
	var c clientConfig
	if err := strictJSON(raw, &c); err != nil {
		return c, err
	}
	if c.TLS.ServerName != "" && !strings.EqualFold(c.TLS.ServerName, serverName) {
		// Any other name is a different connection, not a way to hide this one.
		return c, fmt.Errorf("tls.server_name: must be %q, in any letter case", serverName)
	}
	for _, name := range c.TLS.CurvePreferences {
		id, ok := curveIDs[name]
		if !ok {
			return c, fmt.Errorf("tls.curve_preferences: no curve named %q", name)
		}
		c.TLS.curves = append(c.TLS.curves, id)
	}
	if c.InitialPacketSize != 0 && (c.InitialPacketSize < 1200 || c.InitialPacketSize > 1452) {
		return c, errors.New("initial_packet_size: must be between 1200 and 1452")
	}
	if len(c.InitialLayout) > 0 {
		var (
			name string
			spec quicinitial.Spec
		)
		if json.Unmarshal(c.InitialLayout, &name) == nil {
			var ok bool
			if spec, ok = quicinitial.Named[name]; !ok {
				return c, fmt.Errorf("initial_layout: no built-in layout named %q", name)
			}
		} else if err := strictJSON(c.InitialLayout, &spec); err != nil {
			return c, fmt.Errorf("initial_layout: %w", err)
		}
		var err error
		if c.layout, err = spec.Compile(); err != nil {
			return c, fmt.Errorf("initial_layout: %w", err)
		}
	}
	if len(c.PreInitialJunk) > 0 {
		var enabled bool
		if json.Unmarshal(c.PreInitialJunk, &enabled) == nil {
			if enabled {
				c.junk = quicinitial.DefaultJunk
			}
		} else {
			c.junk = quicinitial.JunkSpec{Count: 1}
			if err := strictJSON(c.PreInitialJunk, &c.junk); err != nil {
				return c, fmt.Errorf("pre_initial_junk: %w", err)
			}
		}
		if err := c.junk.Validate(); err != nil {
			return c, fmt.Errorf("pre_initial_junk: %w", err)
		}
	}
	return c, nil
}

// recorder is the client's UDP socket. It re-frames what the client sends and
// keeps every datagram in both directions, in the order a middlebox sees them.
type recorder struct {
	net.Conn
	rewriter *quicinitial.Rewriter

	mu   sync.Mutex
	flow []datagram
}

func (r *recorder) Write(b []byte) (int, error) {
	for _, out := range r.rewriter.Outgoing(b) {
		r.record(false, out)
		if _, err := r.Conn.Write(out); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (r *recorder) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	if err != nil {
		return n, err
	}
	// The middlebox sees what the server sent. The client gets it with the
	// acknowledgements of split packets put back in its own numbers.
	r.record(true, b[:n])
	if out := r.rewriter.Incoming(b[:n]); len(out) <= len(b) {
		n = copy(b, out)
	}
	return n, nil
}

func (r *recorder) record(fromServer bool, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.flow) < 64 {
		r.flow = append(r.flow, datagram{fromServer: fromServer, data: bytes.Clone(b)})
	}
}

func (r *recorder) snapshot() []datagram {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.flow)
}

// recordingDialer hands the hysteria2 client its UDP socket, the place
// hysteria2x hooks a layout in.
type recordingDialer struct {
	layout quicinitial.Strategy
	junk   quicinitial.JunkSpec
	mu     sync.Mutex
	socket *recorder
}

func (d *recordingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, destination.String())
	if err != nil {
		return nil, err
	}
	rec := &recorder{Conn: conn, rewriter: quicinitial.NewRewriter(d.layout)}
	if err := d.junk.Write(rec); err != nil {
		conn.Close()
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.socket == nil {
		d.socket = rec
	}
	return rec, nil
}

func (d *recordingDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not used")
}

func (d *recordingDialer) flow() []datagram {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.socket == nil {
		return nil
	}
	return d.socket.snapshot()
}

// echoHandler is the hysteria2 server's upstream: it echoes each proxied TCP
// stream, so a trial succeeds only if data crossed the tunnel both ways.
type echoHandler struct{}

func (echoHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		_, err := io.Copy(conn, conn)
		_ = conn.Close()
		if onClose != nil {
			onClose(err)
		}
	}()
}

func (echoHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

// stdTLS presents a crypto/tls config through the interface sing-quic takes.
type stdTLS struct {
	config  *tls.Config
	timeout time.Duration
}

func (c *stdTLS) ServerName() string                  { return c.config.ServerName }
func (c *stdTLS) SetServerName(name string)           { c.config.ServerName = name }
func (c *stdTLS) NextProtos() []string                { return c.config.NextProtos }
func (c *stdTLS) SetNextProtos(protos []string)       { c.config.NextProtos = protos }
func (c *stdTLS) HandshakeTimeout() time.Duration     { return c.timeout }
func (c *stdTLS) SetHandshakeTimeout(d time.Duration) { c.timeout = d }
func (c *stdTLS) STDConfig() (*tls.Config, error)     { return c.config, nil }
func (c *stdTLS) Client(conn net.Conn) (aTLS.Conn, error) {
	return tls.Client(conn, c.config), nil
}
func (c *stdTLS) Server(conn net.Conn) (aTLS.Conn, error) {
	return tls.Server(conn, c.config), nil
}
func (c *stdTLS) Clone() aTLS.Config { return &stdTLS{config: c.config.Clone(), timeout: c.timeout} }
func (c *stdTLS) Start() error       { return nil }
func (c *stdTLS) Close() error       { return nil }

// handshake runs one hysteria2 session, built the way lantern-box's hysteria2x
// outbound and sing-box's hysteria2 inbound build theirs: QUIC handshake,
// hysteria2 authentication over HTTP/3, then a proxied TCP stream that echoes a
// message. It fails unless the server saw the server name the client asked for.
func handshake(config clientConfig, serverName string) ([]datagram, time.Duration, error) {
	const password = "pw"
	serverTLS, clientTLS, err := tlsConfigs(serverName, config.TLS)
	if err != nil {
		return nil, 0, err
	}
	seen := make(chan string, 1)
	serverTLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case seen <- hello.ServerName:
		default:
		}
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	service, err := hysteria2.NewService[int](hysteria2.ServiceOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		TLSConfig: &stdTLS{config: serverTLS},
		Handler:   echoHandler{},
	})
	if err != nil {
		return nil, 0, err
	}
	service.UpdateUsers([]int{1}, []string{password})
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	defer udp.Close()
	if err := service.Start(udp); err != nil {
		return nil, 0, err
	}
	defer service.Close()

	dialer := &recordingDialer{layout: config.layout, junk: config.junk}
	client, err := hysteria2.NewClient(hysteria2.ClientOptions{
		Context:       ctx,
		Dialer:        dialer,
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(udp.LocalAddr()),
		Password:      password,
		TLSConfig:     &stdTLS{config: clientTLS, timeout: 4 * time.Second},
		QUICOptions:   qtls.QUICOptions{InitialPacketSize: config.InitialPacketSize},
		ChromeParrot:  config.ChromeParrot,
	})
	if err != nil {
		return nil, 0, err
	}
	defer client.CloseWithError(nil)

	start := time.Now()
	conn, err := client.DialConn(ctx, M.ParseSocksaddrHostPort("echo.test", 80))
	if err != nil {
		return dialer.flow(), 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	message := []byte("the tunnel carried this")
	if _, err := conn.Write(message); err != nil {
		return dialer.flow(), 0, err
	}
	echoed := make([]byte, len(message))
	if _, err := io.ReadFull(conn, echoed); err != nil {
		return dialer.flow(), 0, err
	}
	took := time.Since(start)
	if !bytes.Equal(echoed, message) {
		return dialer.flow(), 0, errors.New("the echo came back changed")
	}
	select {
	case got := <-seen:
		if !strings.EqualFold(got, serverName) {
			return dialer.flow(), 0, fmt.Errorf("the server saw server name %q", got)
		}
	default:
		return dialer.flow(), 0, errors.New("the server never saw a ClientHello")
	}
	return dialer.flow(), took, nil
}

func tlsConfigs(serverName string, options tlsOptions) (server, client *tls.Config, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	server = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
	}
	client = &tls.Config{RootCAs: pool, ServerName: serverName, NextProtos: []string{"h3"}, CurvePreferences: options.curves}
	if options.ServerName != "" {
		client.ServerName = options.ServerName
	}
	if options.ECH.Enabled {
		echKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		config := echConfig(echKey.PublicKey().Bytes(), echPublicName)
		server.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: echKey.Bytes()}}
		server.MinVersion = tls.VersionTLS13
		client.EncryptedClientHelloConfigList = append([]byte{byte(len(config) >> 8), byte(len(config))}, config...)
		client.MinVersion = tls.VersionTLS13
	}
	return server, client, nil
}

// echConfig encodes an ECHConfig (RFC 9849 §4) for an X25519 key.
func echConfig(publicKey []byte, publicName string) []byte {
	contents := []byte{1}                // config_id
	contents = append(contents, 0, 0x20) // DHKEM(X25519, HKDF-SHA256)
	contents = append(contents, byte(len(publicKey)>>8), byte(len(publicKey)))
	contents = append(contents, publicKey...)
	contents = append(contents, 0, 4, 0, 1, 0, 1) // one suite: HKDF-SHA256, AES-128-GCM
	contents = append(contents, 0, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = append(contents, 0, 0) // no extensions
	out := []byte{0xfe, 0x0d, byte(len(contents) >> 8), byte(len(contents))}
	return append(out, contents...)
}

// describeFlow lists the frames of the client's first Initial packets as they
// went out, for the feedback the next generation reads.
func describeFlow(flow []datagram) []string {
	var (
		decoder quicinitial.Decoder
		out     []string
		n       int
	)
	for i, d := range flow {
		if d.fromServer {
			if len(out) > 0 && !strings.HasPrefix(out[len(out)-1], "(server") {
				out = append(out, "(server datagram)")
			}
			continue
		}
		if n++; n > 5 {
			break
		}
		payloads := decoder.Payloads(d.data)
		if len(payloads) == 0 {
			out = append(out, fmt.Sprintf("datagram %d, client, %d bytes: not an Initial packet", i+1, len(d.data)))
			continue
		}
		for j, payload := range payloads {
			var frames strings.Builder
			_, _ = walkFrames(payload, &frames, false)
			out = append(out, fmt.Sprintf("datagram %d, client, %d bytes, Initial packet %d of %d: %s", i+1, len(d.data), j+1, len(payloads), frames.String()))
		}
	}
	return out
}
