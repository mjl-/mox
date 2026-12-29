module github.com/mjl-/mox

go 1.26.0

require (
	github.com/mjl-/adns v0.0.0-20260809141028-22f885debe71
	github.com/mjl-/autocert v0.0.0-20260807073006-86291c3fc55e
	github.com/mjl-/flate v0.0.0-20250221133712-6372d09eb978
	github.com/prometheus/client_golang v1.18.0
	github.com/russross/blackfriday/v2 v2.1.0
	go.etcd.io/bbolt v1.3.13
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/text v0.45.0
	rsc.io/qr v0.2.0
	xmjl.nl/bstore v0.0.12
	xmjl.nl/sconf v0.0.10
	xmjl.nl/sherpa v0.7.0
	xmjl.nl/sherpadoc v0.0.19
	xmjl.nl/sherpaprom v0.0.3
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.2.0 // indirect
	github.com/matttproud/golang_protobuf_extensions/v2 v2.0.0 // indirect
	github.com/prometheus/client_model v0.5.0 // indirect
	github.com/prometheus/common v0.45.0 // indirect
	github.com/prometheus/procfs v0.12.0 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	google.golang.org/protobuf v1.31.0 // indirect
	xmjl.nl/sherpats v0.0.7 // indirect
	xmjl.nl/xfmt v0.0.3 // indirect
)

tool (
	xmjl.nl/sherpadoc/cmd/sherpadoc
	xmjl.nl/sherpats/cmd/sherpats
)
