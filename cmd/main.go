package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Sn0wo2/caelum"
)

type caelumErrWriter struct{}

func (caelumErrWriter) Write(p []byte) (int, error) {
	_ = caelum.Error(strings.TrimRight(string(p), "\n"))

	return len(p), nil
}

func main() {
	logger, err := caelum.Init(caelum.DefaultConfig())
	if err != nil {
		fmt.Fprintln(os.Stderr, "caelum init:", err)
		os.Exit(1)
	}

	_ = logger

	listen := flag.String("listen", "127.0.0.1:8787", "listen address")
	fingerprints := flag.String("fingerprints", "", "directory of external fingerprint files (overrides built-ins)")
	token := flag.String("token", os.Getenv("TLS_OVERRIDE_TOKEN"), "shared token; requests must send Tls-Token (env TLS_OVERRIDE_TOKEN)")
	capture := flag.String("capture", "", "run TLS fingerprint capture server on this address (e.g. 127.0.0.1:8443)")
	captureCert := flag.String("capture-cert", "", "capture TLS certificate file (PEM)")
	captureKey := flag.String("capture-key", "", "capture TLS private key file (PEM)")

	flag.Parse()

	errorLog := log.New(caelumErrWriter{}, "", 0)

	reg, err := newRegistry(*fingerprints)
	if err != nil {
		_ = caelum.Error("initialize fingerprints", caelum.Err(err))

		os.Exit(1)
	}

	if _, err := reg.parseFingerprint(defaultFingerprint); err != nil {
		_ = caelum.Error("initialize fingerprint", caelum.Err(err))

		os.Exit(1)
	}

	if *capture != "" {
		if err := runCapture(*capture, *captureCert, *captureKey, reg, *token, errorLog); err != nil {
			_ = caelum.Error("capture", caelum.Err(err))

			os.Exit(1)
		}

		return
	}

	cache := newTransportCache()
	plain := plainTransport()
	handler := proxyHandler(reg, cache, plain, *token, errorLog)

	_ = caelum.Info("tls-override listening", caelum.String("url", "http://"+*listen))

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		ErrorLog:          errorLog,
	}
	if err := srv.ListenAndServe(); err != nil {
		_ = caelum.Error("serve", caelum.Err(err))

		os.Exit(1)
	}
}
