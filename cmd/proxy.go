package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"tls-override/internal/common"

	"github.com/imroc/req/v3"
)

const defaultFingerprint = "bun"

func parseTarget(raw string, in *http.Request) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("missing tls-override header")
	}

	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	target, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}

	target.Scheme = strings.ToLower(target.Scheme)
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, fmt.Errorf("unsupported target scheme %q", target.Scheme)
	}

	if target.Host == "" {
		return nil, errors.New("target URL has no host")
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

func proxyHandler(reg *registry, cache *transportCache, plain http.RoundTripper, token string, errorLog *log.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !(common.Struct{}).TokenOK(r.Header.Get("Tls-Token"), token) {
			(common.Struct{}).WriteError(errorLog, w, r, http.StatusUnauthorized, "invalid or missing tls-token")

			return
		}

		target, err := parseTarget(r.Header.Get("Tls-Override"), r)
		if err != nil {
			(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		version, err := (common.Struct{}).ParseHTTPVersion(r.Header.Get("Tls-Http-Version"))
		if err != nil {
			(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		insecure, err := (common.Struct{}).ParseBoolHeader("tls-insecure", r.Header.Get("Tls-Insecure"))
		if err != nil {
			(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		shuffle, err := (common.Struct{}).ParseBoolHeader("tls-shuffle", r.Header.Get("Tls-Shuffle"))
		if err != nil {
			(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadRequest, err.Error())

			return
		}

		websocket := (common.Struct{}).IsWebSocket(r)
		if websocket {
			version = common.HTTPVersion11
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
				(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadRequest, err.Error())

				return
			}

			hasH2 := fp.hasH2
			h2 = fp.h2

			if h2Header := strings.TrimSpace(r.Header.Get("Tls-H2-Fingerprint")); h2Header != "" {
				invalidH2 := fmt.Sprintf("invalid tls-h2-fingerprint %q", h2Header)
				if strings.Contains(h2Header, "|") {
					h2, err = parseH2Fingerprint(h2Header)
					if err != nil {
						(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadRequest, invalidH2)

						return
					}

					hasH2 = true
				} else {
					borrowed, ok := reg.get(normalizeName(h2Header))
					if !ok {
						(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadRequest, invalidH2)

						return
					}

					h2, hasH2 = borrowed.h2, borrowed.hasH2
				}
			}

			if version == common.HTTPVersion11 || websocket {
				hasH2 = false
				h2 = h2Fingerprint{}
			}

			h2Key := ""
			if hasH2 && version != common.HTTPVersion11 {
				h2Key = h2.String()
			}

			key := transportKey{fpKey: fp.key, h2: h2Key, version: version, insecure: insecure, shuffle: shuffle}

			transport = cache.transport(key, fp, h2, hasH2)
			useH2 = hasH2
		}

		proxy := &httputil.ReverseProxy{
			Transport:     transport,
			FlushInterval: -1,
			ErrorLog:      errorLog,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				(common.Struct{}).WriteError(errorLog, w, r, http.StatusBadGateway, err.Error())
			},
			Rewrite: func(pr *httputil.ProxyRequest) {
				out := pr.Out
				out.URL = target
				out.RequestURI = ""
				host := target.Hostname()
				port := target.Port()

				if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
					host = "[" + host + "]"
				}

				if port != "" && (target.Scheme != "http" || port != "80") && (target.Scheme != "https" || port != "443") {
					host += ":" + port
				}

				out.Host = host
				out.Header.Del("Host")
				out.Header.Del("Content-Length")

				out.Header.Del("Tls-Override")
				out.Header.Del("Tls-Fingerprint")
				out.Header.Del("Tls-Http-Version")
				out.Header.Del("Tls-Insecure")
				out.Header.Del("Tls-H2-Fingerprint")
				out.Header.Del("Tls-Shuffle")
				out.Header.Del("Tls-Token")

				for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
					canonical := http.CanonicalHeaderKey(header)
					out.Header.Del(canonical)

					if values, ok := pr.In.Header[canonical]; ok {
						out.Header[canonical] = slices.Clone(values)
					}
				}

				if origin := out.Header.Get("Origin"); origin != "" {
					if parsed, err := url.Parse(origin); err == nil && strings.EqualFold(parsed.Host, pr.In.Host) {
						out.Header.Set("Origin", target.Scheme+"://"+out.Host)
					}
				}

				if referer := out.Header.Get("Referer"); referer != "" {
					if parsed, err := url.Parse(referer); err == nil && strings.EqualFold(parsed.Host, pr.In.Host) {
						parsed.Scheme = target.Scheme
						parsed.Host = target.Host
						out.Header.Set("Referer", parsed.String())
					}
				}

				if useH2 {
					order := h2.pseudoOrder
					if len(order) != 4 {
						order = []string{":method", ":authority", ":scheme", ":path"}
					}

					out.Header[req.PseudoHeaderOderKey] = slices.Clone(order)
				} else {
					out.Header.Del(req.PseudoHeaderOderKey)
				}
			},
		}
		proxy.ServeHTTP(w, r)
	}
}
