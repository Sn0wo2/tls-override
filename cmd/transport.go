package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/imroc/req/v3"
	utls "github.com/refraction-networking/utls"
)

// uTLSConn adapts *utls.UConn to req's TLS connection interface.
type uTLSConn struct{ *utls.UConn }

func (c *uTLSConn) ConnectionState() tls.ConnectionState {
	s := c.UConn.ConnectionState()

	return tls.ConnectionState{
		Version:                     s.Version,
		HandshakeComplete:           s.HandshakeComplete,
		DidResume:                   s.DidResume,
		CipherSuite:                 s.CipherSuite,
		NegotiatedProtocol:          s.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  true, //nolint:staticcheck
		ServerName:                  s.ServerName,
		PeerCertificates:            s.PeerCertificates,
		VerifiedChains:              s.VerifiedChains,
		SignedCertificateTimestamps: s.SignedCertificateTimestamps,
		OCSPResponse:                s.OCSPResponse,
		TLSUnique:                   s.TLSUnique,
	}
}

func (c *uTLSConn) Handshake() error { return c.UConn.Handshake() }

func (c *uTLSConn) HandshakeContext(ctx context.Context) error {
	return c.UConn.HandshakeContext(ctx)
}

// transportKey uniquely identifies a req transport.
type transportKey struct {
	fpKey    string
	h2       string
	version  httpVersion
	insecure bool
	shuffle  bool
}

type transportCache struct {
	lru *lru.Cache[transportKey, *req.Transport]
}

func newTransportCache() *transportCache {
	cache, err := lru.NewWithEvict[transportKey, *req.Transport](128, func(_ transportKey, t *req.Transport) {
		t.CloseIdleConnections()
	})
	if err != nil {
		panic(err)
	}

	return &transportCache{lru: cache}
}

func (c *transportCache) transport(key transportKey, fp *fingerprint, h2 h2Fingerprint, hasH2 bool) *req.Transport {
	if key.version == httpVersion11 {
		hasH2 = false
		h2 = h2Fingerprint{}
	}

	if !hasH2 {
		h2 = h2Fingerprint{}
	}

	t := newReqTransport(key, fp, h2, hasH2)
	if existing, ok, _ := c.lru.PeekOrAdd(key, t); ok && existing != nil {
		t.CloseIdleConnections()

		return existing
	}

	return t
}

func newReqTransport(key transportKey, fp *fingerprint, h2 h2Fingerprint, hasH2 bool) *req.Transport {
	client := req.C()
	client.SetProxy(nil)
	client.DisableCompression()
	client.DisableAutoDecode()
	client.SetTLSHandshakeTimeout(15 * time.Second)
	client.SetTimeout(0)

	t := client.Transport
	t.SetProxy(nil)

	switch key.version {
	case httpVersion11:
		t.EnableForceHTTP1()
	case httpVersion2:
		t.EnableForceHTTP2()
	case httpVersionAuto:
	}

	if hasH2 {
		t.SetHTTP2SettingsFrame(h2.settings...)
		t.SetHTTP2ConnectionFlow(h2.windowUpdate)
		t.SetHTTP2PriorityFrames(h2.priorities...)

		if h2.hasHeaderPriority {
			t.SetHTTP2HeaderPriority(h2.headerPriority)
		}
	}

	version := key.version
	insecure := key.insecure
	shuffle := key.shuffle

	client.SetTLSHandshake(func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
		conn, err := dialUTLS(ctx, addr, plainConn, fp, version, insecure, shuffle, hasH2)
		if err != nil {
			return nil, nil, err
		}

		state := conn.ConnectionState()

		return conn, &state, nil
	})

	return t
}

func dialUTLS(ctx context.Context, addr string, raw net.Conn, fp *fingerprint, version httpVersion, insecure, shuffle, hasH2 bool) (*uTLSConn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}

	var alpn []string

	switch {
	case version == httpVersion11:
		alpn = []string{"http/1.1"}
	case version == httpVersion2:
		alpn = []string{"h2"}
	case hasH2:
		alpn = []string{"h2", "http/1.1"}
	default:
		alpn = []string{"http/1.1"}
	}

	config := &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure,
		NextProtos:         alpn,
	}

	var conn *utls.UConn
	if fp.helloID != nil {
		conn = utls.UClient(raw, config, *fp.helloID)
	} else {
		conn = utls.UClient(raw, config, utls.HelloCustom)

		spec := fp.spec()
		if spec == nil {
			_ = raw.Close()

			return nil, fmt.Errorf("fingerprint %q has no spec", fp.name)
		}

		// override ALPN
		replaced := false

		for i, e := range spec.Extensions {
			if _, ok := e.(*utls.ALPNExtension); ok {
				spec.Extensions[i] = &utls.ALPNExtension{AlpnProtocols: alpn}
				replaced = true

				break
			}
		}

		if !replaced {
			spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: alpn})
		}

		// SNI: set or prepend
		foundSNI := false

		for _, e := range spec.Extensions {
			if sni, ok := e.(*utls.SNIExtension); ok {
				sni.ServerName = host
				foundSNI = true

				break
			}
		}

		if !foundSNI {
			spec.Extensions = append([]utls.TLSExtension{&utls.SNIExtension{ServerName: host}}, spec.Extensions...)
		}

		if shuffle {
			spec.Extensions = shuffleExtensions(spec.Extensions)
		}

		if err := applyPresetSafe(conn, spec); err != nil {
			_ = raw.Close()

			return nil, err
		}
	}

	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()

		return nil, err
	}

	if version == httpVersion2 && conn.ConnectionState().NegotiatedProtocol != "h2" {
		_ = conn.Close()

		return nil, fmt.Errorf("http2 required but negotiated %q", conn.ConnectionState().NegotiatedProtocol)
	}

	return &uTLSConn{conn}, nil
}

func shuffleExtensions(exts []utls.TLSExtension) []utls.TLSExtension {
	defer func() { _ = recover() }()

	utls.ShuffleChromeTLSExtensions(exts)

	return exts
}

func applyPresetSafe(conn *utls.UConn, spec *utls.ClientHelloSpec) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("apply preset: %v", r)
		}
	}()

	return conn.ApplyPreset(spec)
}

// plainTransport is used for http:// targets.
func plainTransport() http.RoundTripper {
	return &http.Transport{DisableCompression: true}
}
