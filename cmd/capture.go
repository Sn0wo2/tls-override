package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sn0wo2/caelum"
	"github.com/exaring/ja4plus"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type captureState struct {
	hello *tls.ClientHelloInfo
	conn  *captureConn
	rec   *recordingConn
}

type captureConn struct {
	*tls.Conn
	rec      *recordingConn
	state    *captureState
	h2once   sync.Once
	h2data   []byte
	h2mu     sync.Mutex
	h2parsed h2Capture
}

func (c *captureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.h2mu.Lock()
		if len(c.h2data) < 1<<16 {
			appendN := n
			if len(c.h2data)+appendN > 1<<16 {
				appendN = 1<<16 - len(c.h2data)
			}

			c.h2data = append(c.h2data, p[:appendN]...)
		}
		c.h2mu.Unlock()
	}

	return n, err
}

func (c *captureConn) ConnectionState() tls.ConnectionState { return c.Conn.ConnectionState() }

func (c *captureConn) HandshakeContext(ctx context.Context) error {
	return c.Conn.HandshakeContext(ctx)
}

type recordingConn struct {
	net.Conn
	mu    sync.Mutex
	buf   []byte
	owner *captureConn
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if len(c.buf) < 1<<16 {
			c.buf = append(c.buf, p[:n]...)
		}
		c.mu.Unlock()
	}

	return n, err
}

func (c *recordingConn) rawClientHello() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	return extractClientHello(c.buf)
}

func extractClientHello(buf []byte) []byte {
	var hs []byte

	for len(buf) >= 5 {
		if buf[0] != 0x16 {
			break
		}

		recLen := int(buf[3])<<8 | int(buf[4])
		if len(buf) < 5+recLen {
			break
		}

		hs = append(hs, buf[5:5+recLen]...)
		buf = buf[5+recLen:]

		if len(hs) >= 4 {
			msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) >= 4+msgLen {
				msg := hs[:4+msgLen]
				out := make([]byte, 0, 5+len(msg))
				out = append(out, 0x16, 0x03, 0x01, byte(len(msg)>>8&0xff), byte(len(msg)&0xff))
				out = append(out, msg...)

				return out
			}
		}
	}

	return nil
}

func isGREASE16(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func ja3String(h *tls.ClientHelloInfo, version uint16) string {
	var ciphers []string

	for _, c := range h.CipherSuites {
		if isGREASE16(c) {
			continue
		}

		ciphers = append(ciphers, strconv.Itoa(int(c)))
	}

	var exts []string

	for _, e := range h.Extensions {
		if isGREASE16(e) {
			continue
		}

		exts = append(exts, strconv.Itoa(int(e)))
	}

	var curves []string

	for _, c := range h.SupportedCurves {
		if isGREASE16(uint16(c)) {
			continue
		}

		curves = append(curves, strconv.Itoa(int(c)))
	}

	points := make([]string, 0, len(h.SupportedPoints))
	for _, p := range h.SupportedPoints {
		points = append(points, strconv.Itoa(int(p)))
	}

	return strings.Join([]string{
		strconv.Itoa(int(version)),
		strings.Join(ciphers, "-"),
		strings.Join(exts, "-"),
		strings.Join(curves, "-"),
		strings.Join(points, "-"),
	}, ",")
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))

	return hex.EncodeToString(sum[:])
}

type h2Capture struct {
	settings   []http2.Setting
	windowUpd  uint32
	priorities []http2.PriorityFrame
	pseudo     []string
}

func (c *captureConn) parseH2() h2Capture {
	c.h2once.Do(func() {
		c.h2mu.Lock()
		data := append([]byte(nil), c.h2data...)
		c.h2mu.Unlock()
		c.h2parsed = parseH2Frames(data)
	})

	return c.h2parsed
}

func parseH2Frames(data []byte) h2Capture {
	var out h2Capture
	if len(data) < len(http2.ClientPreface) {
		return out
	}

	data = data[len(http2.ClientPreface):]
	fr := http2.NewFramer(nil, bytes.NewReader(data))
	fr.ReadMetaHeaders = hpack.NewDecoder(1<<20, nil)
	seenSettings := false

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}

		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !seenSettings && !f.IsAck() {
				seenSettings = true
				_ = f.ForeachSetting(func(s http2.Setting) error {
					out.settings = append(out.settings, s)

					return nil
				})
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 && out.windowUpd == 0 {
				out.windowUpd = f.Increment
			}
		case *http2.PriorityFrame:
			out.priorities = append(out.priorities, http2.PriorityFrame{StreamID: f.StreamID, PriorityParam: f.PriorityParam})
		case *http2.MetaHeadersFrame:
			if out.pseudo == nil {
				for _, field := range f.Fields {
					if field.IsPseudo() {
						out.pseudo = append(out.pseudo, field.Name)
					} else {
						break
					}
				}

				if f.HasPriority() {
					out.priorities = append(out.priorities, http2.PriorityFrame{StreamID: f.StreamID, PriorityParam: f.Priority})
				}
			}
		}
	}

	return out
}

func (h h2Capture) akamai() string {
	var sb strings.Builder

	parts := make([]string, 0, len(h.settings))
	for _, s := range h.settings {
		parts = append(parts, strconv.Itoa(int(s.ID))+":"+strconv.Itoa(int(s.Val)))
	}

	sb.WriteString(strings.Join(parts, ";"))
	sb.WriteString("|")

	wu := strconv.Itoa(int(h.windowUpd))
	sb.WriteString(wu)
	sb.WriteString("|")

	if len(h.priorities) == 0 {
		sb.WriteString("0")
	} else {
		sort.Slice(h.priorities, func(i, j int) bool { return h.priorities[i].StreamID < h.priorities[j].StreamID })

		pp := make([]string, 0, len(h.priorities))
		for _, p := range h.priorities {
			excl := 0
			if p.Exclusive {
				excl = 1
			}

			pp = append(pp, strings.Join([]string{
				strconv.Itoa(int(p.StreamID)), strconv.Itoa(int(p.StreamDep)),
				strconv.Itoa(excl), strconv.Itoa(int(p.Weight) + 1),
			}, ":"))
		}

		sb.WriteString(strings.Join(pp, ","))
	}

	sb.WriteString("|")

	if len(h.pseudo) == 0 {
		sb.WriteString("m,a,s,p")
	} else {
		short := make([]string, 0, len(h.pseudo))
		for _, p := range h.pseudo {
			switch p {
			case ":method":
				short = append(short, "m")
			case ":authority":
				short = append(short, "a")
			case ":scheme":
				short = append(short, "s")
			case ":path":
				short = append(short, "p")
			}
		}

		sb.WriteString(strings.Join(short, ","))
	}

	return sb.String()
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tls-override-capture"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func runCapture(listen, certFile, keyFile string, reg *registry, token string, logger *log.Logger) error {
	var (
		cert tls.Certificate
		err  error
	)
	if certFile != "" || keyFile != "" {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
	} else {
		cert, err = selfSignedCert()
		if err != nil {
			return err
		}
	}

	base := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if rec, ok := hello.Conn.(*recordingConn); ok && rec.owner != nil {
			rec.owner.state.hello = cloneHello(hello)
		}

		inner := &tls.Config{
			Certificates:           base.Certificates,
			NextProtos:             []string{"h2", "http/1.1"},
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
		}

		return inner, nil
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveCapture(w, r, reg, token)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		TLSConfig:         &tls.Config{NextProtos: []string{"h2", "http/1.1"}},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cc, ok := c.(*captureConn); ok {
				return context.WithValue(ctx, captureCtxKey{}, cc)
			}

			return ctx
		},
	}

	wrapped := &captureListener{Listener: ln, cfg: base}

	if logger != nil {
		_ = caelum.Info("tls-override capture listening", caelum.String("addr", listen))
	}

	return srv.Serve(wrapped)
}

type captureCtxKey struct{}

type captureListener struct {
	net.Listener
	cfg *tls.Config
}

func (l *captureListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	rec := &recordingConn{Conn: raw}
	tlsConn := tls.Server(rec, l.cfg)
	cc := &captureConn{Conn: tlsConn, rec: rec, state: &captureState{rec: rec}}
	cc.state.conn = cc
	rec.owner = cc

	return cc, nil
}

func serveCapture(w http.ResponseWriter, r *http.Request, reg *registry, token string) {
	if token != "" {
		provided := r.Header.Get("Tls-Token")
		if provided == "" {
			provided = r.URL.Query().Get("token")
		}

		if !tokenOK(provided, token) {
			writeError(nil, w, r, http.StatusUnauthorized, "invalid or missing token")

			return
		}
	}

	cc, _ := r.Context().Value(captureCtxKey{}).(*captureConn)

	ja3, ja4, sni, alpn := "", "", "", ""

	var rawHello []byte

	if cc != nil {
		sni = cc.Conn.ConnectionState().ServerName
		alpn = cc.Conn.ConnectionState().NegotiatedProtocol

		rawHello = cc.rec.rawClientHello()
		if hello := captureHello(cc); hello != nil {
			var version uint16 = 0x0303
			if len(rawHello) >= 11 {
				version = uint16(rawHello[9])<<8 | uint16(rawHello[10])
			}

			ja3 = ja3String(hello, version)
			ja4 = ja4plus.JA4(hello)
		}
	}

	h2str := ""
	if alpn == "h2" && cc != nil {
		h2str = cc.parseH2().akamai()
	}

	httpVersion := "HTTP/1.1"
	if r.ProtoMajor == 2 {
		httpVersion = "HTTP/2.0"
	}

	result := map[string]any{
		"ja3":          ja3,
		"ja3_hash":     md5hex(ja3),
		"ja4":          ja4,
		"alpn":         alpn,
		"sni":          sni,
		"http_version": httpVersion,
		"user_agent":   r.Header.Get("User-Agent"),
		"h2":           h2str,
		"akamai":       h2str,
		"akamai_hash":  md5hex(h2str),
		"client_hello": base64.StdEncoding.EncodeToString(rawHello),
		"saved":        "",
	}

	if name := strings.TrimSpace(r.URL.Query().Get("save")); name != "" {
		saved, err := saveCapture(reg, name, rawHello, h2str)
		if err != nil {
			writeError(nil, w, r, http.StatusBadRequest, err.Error())

			return
		}

		result["saved"] = saved
	}

	w.Header().Set("Content-Type", "application/json")

	enc := json.NewEncoder(w)
	if r.URL.Query().Has("pretty") {
		enc.SetIndent("", "  ")
	}

	_ = enc.Encode(result) //nolint:errchkjson // map is built internally
}

func cloneHello(h *tls.ClientHelloInfo) *tls.ClientHelloInfo {
	c := *h
	c.CipherSuites = append([]uint16(nil), h.CipherSuites...)
	c.Extensions = append([]uint16(nil), h.Extensions...)
	c.SupportedCurves = append([]tls.CurveID(nil), h.SupportedCurves...)
	c.SupportedPoints = append([]uint8(nil), h.SupportedPoints...)
	c.SupportedVersions = append([]uint16(nil), h.SupportedVersions...)
	c.SupportedProtos = append([]string(nil), h.SupportedProtos...)

	return &c
}

func captureHello(cc *captureConn) *tls.ClientHelloInfo {
	if cc == nil || cc.state == nil {
		return nil
	}

	return cc.state.hello
}

func saveCapture(reg *registry, name string, rawHello []byte, h2str string) (string, error) {
	name = normalizeName(name)
	if !validFingerprintName(name) {
		return "", fmt.Errorf("invalid fingerprint name %q", name)
	}

	dir := reg.saveDir()
	if dir == "" {
		return "", errors.New("no -fingerprints directory configured")
	}

	if len(rawHello) == 0 {
		return "", errors.New("no client hello captured")
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}

	if err := os.WriteFile(filepath.Join(dir, name+".bin"), rawHello, 0o600); err != nil { //nolint:gosec // name validated [a-z0-9_.]+
		return "", err
	}
	// clear stale .json/.ja3
	_ = os.Remove(filepath.Join(dir, name+".json")) //nolint:gosec // name validated
	_ = os.Remove(filepath.Join(dir, name+".ja3"))  //nolint:gosec // name validated

	h2path := filepath.Join(dir, name+".h2")
	if h2str != "" {
		if err := os.WriteFile(h2path, []byte(h2str), 0o600); err != nil { //nolint:gosec // name validated [a-z0-9_.]+
			return "", err
		}
	} else {
		_ = os.Remove(h2path) //nolint:gosec // name validated
	}

	fp, err := rawFingerprint(rawHello, name, rawHello)
	if err == nil {
		if h2str != "" {
			if h, err := parseH2Fingerprint(h2str); err == nil {
				fp.h2, fp.hasH2 = h, true
			}
		}

		reg.add(name, fp)
	}

	return name, nil
}
