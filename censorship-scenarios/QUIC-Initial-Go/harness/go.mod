module circumvolve/quicinitialgo

go 1.25.0

require (
	github.com/apernet/OpenGFW v0.0.0
	github.com/sagernet/sing v0.9.7-0.20261125120603-879f83111cc3
	github.com/sagernet/sing-quic v0.7.1-0.20260924092235-6a3a24d65b99
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/google/gopacket v1.1.20-0.20220810144506-32ee38206866 // indirect
	github.com/huin/goupnp v1.2.0 // indirect
	github.com/jackpal/go-nat-pmp v1.0.2 // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/koron/go-ssdp v0.0.4 // indirect
	github.com/libp2p/go-nat v1.0.1-0.20250821073202-01afc089f138 // indirect
	github.com/libp2p/go-netroute v0.2.1 // indirect
	github.com/metacubex/utls v1.8.7 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.41.0 // indirect
	github.com/sagernet/quic-go v0.61.0-sing-box-mod.7 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/exp v0.0.0-20250911091902-df9299821621 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
)

// The forks and versions lantern-box builds hysteria2x with.
replace github.com/sagernet/sing => github.com/getlantern/sing v0.9.7-lantern.7

replace github.com/sagernet/sing-quic => github.com/getlantern/sing-quic v0.7.1-lantern

replace github.com/apernet/OpenGFW => github.com/ruaue/OpenGFW v0.3.2
