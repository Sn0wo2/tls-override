package common

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
)

type Struct struct{}

type HTTPVersion uint8

const (
	HTTPVersionAuto HTTPVersion = iota
	HTTPVersion11
	HTTPVersion2
)

func (Struct) ParseHTTPVersion(value string) (HTTPVersion, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		return HTTPVersionAuto, nil
	case "1", "1.1", "http/1.1", "http1", "h1":
		return HTTPVersion11, nil
	case "2", "2.0", "http/2", "http/2.0", "http2", "h2":
		return HTTPVersion2, nil
	default:
		return HTTPVersionAuto, fmt.Errorf("invalid tls-http-version %q (use auto, 1.1, or 2)", value)
	}
}

func (Struct) ParseBoolHeader(name, value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, fmt.Errorf("invalid %s %q (use true or false)", name, value)
	}
}

func (Struct) IsWebSocket(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
			return true
		}
	}

	return false
}

func (Struct) TokenOK(provided, expected string) bool {
	return expected == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (Struct) WriteError(logger *log.Logger, w http.ResponseWriter, r *http.Request, code int, message string) {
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
