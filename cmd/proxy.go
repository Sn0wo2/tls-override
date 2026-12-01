package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"

	"github.com/imroc/req/v3"
)

// tlsHeaders are stripped before forwarding.
var tlsHeaders = []string{
	"Tls-Override",
	"Tls-Fingerprint",
	"Tls-Http-Version",
	"Tls-Insecure",
	"Tls-H2-Fingerprint",
	"Tls-Shuffle",
	"Tls-Token",
}

const defaultFingerprint = "bun"

func writeError(logger *log.Logger, w http.ResponseWriter, r *http.Request, code int, message string) {
	encoder := json.NewEncoder(w)
	if r.URL.Query().Has("pretty") {
		encoder.SetIndent("", "  ")
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)

	if err := encoder.Encode(struct {
		Msg string `json:"msg"`
	}{Msg: message}); err != nil && logger != nil {
		logger.Printf("write error response: %v", err)
	}
}

func tokenOK(provided, expected string) bool {
	if expected == "" {
		return true
	}

	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func parseInsecure(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, errInvalid("invalid tls-insecure %q (use true or false)", value)
	}
}

func parseShuffle(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, errInvalid("invalid tls-shuffle %q (use true or false)", value)
	}
}

type invalidError struct{ msg string }

func (e *invalidError) Error() string { return e.msg }

func errInvalid(format string, args ...any) error {
	return &invalidError{msg: fmt.Sprintf(format, args...)}
}

func isWebSocket(r *http.Request) bool {
	conn := r.Header.Get("Connection")
	for _, part := range strings.Split(conn, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
			return true
		}
	}

	return false
}

func defaultPort(scheme, port string) bool {
	return (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
}

func hostHeader(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()

	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}

	if port != "" && !defaultPort(u.Scheme, port) {
		return host + ":" + port
	}

	return host
}

func parseTarget(raw string, in *http.Request) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errInvalid("missing tls-override header")
	}

	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	target, err := url.Parse(raw)
	if err != nil {
		return nil, errInvalid("invalid target URL: %v", err)
	}

	target.Scheme = strings.ToLower(target.Scheme)
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, errInvalid("unsupported target scheme %q", target.Scheme)
	}

	if target.Host == "" {
		return nil, errInvalid("target URL has no host")
	}

	target.Fragment = ""

	reqEsc := in.URL.EscapedPath()
	if reqEsc == "" {
		reqEsc = "/"
	}

	baseEsc := target.EscapedPath()

	var joined string

	switch {
	case baseEsc == "" || baseEsc == "/":
		joined = reqEsc
		if joined == "" {
			joined = "/"
		}
	case reqEsc != "" && reqEsc != "/":
		joined = strings.TrimSuffix(baseEsc, "/") + "/" + strings.TrimPrefix(reqEsc, "/")
	default:
		joined = baseEsc
	}

	target.RawPath = ""

	target.Path = joined
	if p, err := url.PathUnescape(joined); err == nil {
		target.Path = p
		if target.EscapedPath() != joined {
			target.RawPath = joined
		}
	}

	if target.RawQuery == "" {
		target.RawQuery = in.URL.RawQuery
	}

	return target, nil
}

func restoreForwarded(out, in *http.Request) {
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		out.Header.Del(h)

		if vals, ok := in.Header[http.CanonicalHeaderKey(h)]; ok {
			out.Header[http.CanonicalHeaderKey(h)] = slices.Clone(vals)
		}
	}
}

func rewriteOriginReferer(out, in *http.Request, target *url.URL, outHost string) {
	if origin := out.Header.Get("Origin"); origin != "" {
		if parsed, err := url.Parse(origin); err == nil && strings.EqualFold(parsed.Host, in.Host) {
			out.Header.Set("Origin", target.Scheme+"://"+outHost)
		}
	}

	if referer := out.Header.Get("Referer"); referer != "" {
		if parsed, err := url.Parse(referer); err == nil && strings.EqualFold(parsed.Host, in.Host) {
			parsed.Scheme = target.Scheme
			parsed.Host = target.Host
			out.Header.Set("Referer", parsed.String())
		}
	}
}

func proxyHandler(reg *registry, cache *transportCache, plain http.RoundTripper, token string, errorLog *log.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !tokenOK(r.Header.Get("Tls-Token"), token) {
			writeError(errorLog, w, r, http.StatusUnauthorized, "invalid or missing tls-token")

			return
		}

		target, err := parseTarget(r.Header.Get("Tls-Override"), r)
		if err != nil {
			writeError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		version, err := parseHTTPVersion(r.Header.Get("Tls-Http-Version"))
		if err != nil {
			writeError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		insecure, err := parseInsecure(r.Header.Get("Tls-Insecure"))
		if err != nil {
			writeError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		shuffle, err := parseShuffle(r.Header.Get("Tls-Shuffle"))
		if err != nil {
			writeError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		websocket := isWebSocket(r)
		if websocket {
			version = httpVersion11
		}

		transport := plain
		useH2 := false

		var h2 h2Fingerprint

		if target.Scheme == "https" {
			fpName := strings.TrimSpace(r.Header.Get("Tls-Fingerprint"))
			if fpName == "" {
				fpName = defaultFingerprint
			}

			fp, err := reg.parseFingerprint(fpName)
			if err != nil {
				writeError(errorLog, w, r, http.StatusBadRequest, err.Error())

				return
			}

			hasH2 := fp.hasH2
			h2 = fp.h2

			if h2Header := strings.TrimSpace(r.Header.Get("Tls-H2-Fingerprint")); h2Header != "" {
				if strings.Contains(h2Header, "|") {
					h2, err = parseH2Fingerprint(h2Header)
					if err != nil {
						writeError(errorLog, w, r, http.StatusBadRequest, fmtInvalidH2(h2Header))

						return
					}

					hasH2 = true
				} else {
					borrowed, ok := reg.get(normalizeName(h2Header))
					if !ok {
						writeError(errorLog, w, r, http.StatusBadRequest, fmtInvalidH2(h2Header))

						return
					}

					h2, hasH2 = borrowed.h2, borrowed.hasH2
				}
			}

			if version == httpVersion11 || websocket {
				hasH2 = false
				h2 = h2Fingerprint{}
			}

			key := transportKey{fpKey: fp.key, h2: h2Key(h2, hasH2, version), version: version, insecure: insecure, shuffle: shuffle}

			transport = cache.transport(key, fp, h2, hasH2)
			useH2 = hasH2
		}

		proxy := &httputil.ReverseProxy{
			Transport:     transport,
			FlushInterval: -1,
			ErrorLog:      errorLog,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				writeError(errorLog, w, r, http.StatusBadGateway, err.Error())
			},
			Rewrite: func(pr *httputil.ProxyRequest) {
				rewriteProxyRequest(pr, target, h2, useH2)
			},
		}
		proxy.ServeHTTP(w, r)
	}
}

func h2Key(h2 h2Fingerprint, hasH2 bool, version httpVersion) string {
	if !hasH2 || version == httpVersion11 {
		return ""
	}

	return h2.String()
}

func fmtInvalidH2(value string) string { return "invalid tls-h2-fingerprint " + quote(value) }

func quote(s string) string {
	b, _ := json.Marshal(s) //nolint:errchkjson // string always marshals

	return string(b)
}

func rewriteProxyRequest(pr *httputil.ProxyRequest, target *url.URL, h2 h2Fingerprint, useH2 bool) {
	out := pr.Out
	out.URL = target
	out.RequestURI = ""
	out.Host = hostHeader(target)
	out.Header.Del("Host")
	out.Header.Del("Content-Length")

	for _, h := range tlsHeaders {
		out.Header.Del(h)
	}

	restoreForwarded(out, pr.In)
	rewriteOriginReferer(out, pr.In, target, out.Host)

	if useH2 {
		order := h2.pseudoOrder
		if len(order) != 4 {
			order = []string{":method", ":authority", ":scheme", ":path"}
		}

		out.Header[req.PseudoHeaderOderKey] = slices.Clone(order)
	} else {
		out.Header.Del(req.PseudoHeaderOderKey)
	}
}
