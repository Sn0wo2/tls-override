package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Sn0wo2/caelum"
	"github.com/Sn0wo2/ordo"
	"github.com/Sn0wo2/ordo/format/cli"
	"github.com/Sn0wo2/ordo/format/env"
	"github.com/labstack/echo/v5"
	"github.com/veynu/nodus"
)

type appConfig struct {
	Listen       string `cli:"listen"       env:"LISTEN"`
	Fingerprints string `cli:"fingerprints" env:"FINGERPRINTS"`
	Token        string `cli:"token"        env:"TOKEN"`
	Capture      string `cli:"capture"      env:"CAPTURE"`
	CaptureCert  string `cli:"capture-cert" env:"CAPTURE_CERT"`
	CaptureKey   string `cli:"capture-key"  env:"CAPTURE_KEY"`
}

type caelumErrWriter struct{}

func (caelumErrWriter) Write(p []byte) (int, error) {
	_ = caelum.Error(strings.TrimRight(string(p), "\n"))

	return len(p), nil
}

func main() {
	if _, err := caelum.Init(caelum.DefaultConfig()); err != nil {
		fmt.Fprintln(os.Stderr, "caelum init:", err)
		os.Exit(1)
	}

	config, err := (ordo.Loader[appConfig]{
		Defaults: func() appConfig {
			return appConfig{
				Listen: "127.0.0.1:8787",
			}
		},
		Layers: []ordo.Formatter[appConfig]{
			env.New[appConfig]("TLS_OVERRIDE_"),
			cli.New[appConfig]("", os.Args[1:]...),
		},
	}).Load(context.Background())
	if err != nil {
		_ = caelum.Error("load configuration", caelum.Err(err))

		os.Exit(1)
	}

	errorLog := log.New(caelumErrWriter{}, "", 0)
	dependencies := nodus.New()

	reg, err := newRegistry(config.Value.Fingerprints)
	if err != nil {
		_ = caelum.Error("initialize fingerprints", caelum.Err(err))
		_ = dependencies.Close()

		os.Exit(1)
	}

	if _, err := reg.parseFingerprint(defaultFingerprint); err != nil {
		_ = caelum.Error("initialize fingerprint", caelum.Err(err))
		_ = dependencies.Close()

		os.Exit(1)
	}

	if _, err := dependencies.Provide[*registry](reg); err != nil {
		_ = caelum.Error("register fingerprint registry", caelum.Err(err))
		_ = dependencies.Close()

		os.Exit(1)
	}

	if config.Value.Capture != "" {
		if err := runCapture(config.Value.Capture, config.Value.CaptureCert, config.Value.CaptureKey, reg, config.Value.Token, errorLog); err != nil {
			_ = caelum.Error("capture", caelum.Err(err))
			_ = dependencies.Close()

			os.Exit(1)
		}

		_ = dependencies.Close()

		return
	}

	cache := newTransportCache()
	if _, err := dependencies.Provide[*transportCache](cache); err != nil {
		_ = caelum.Error("register transport cache", caelum.Err(err))
		_ = dependencies.Close()

		os.Exit(1)
	}

	reg, err = dependencies.Require[*registry]()
	if err != nil {
		_ = caelum.Error("resolve fingerprint registry", caelum.Err(err))
		_ = dependencies.Close()

		os.Exit(1)
	}

	cache, err = dependencies.Require[*transportCache]()
	if err != nil {
		_ = caelum.Error("resolve transport cache", caelum.Err(err))
		_ = dependencies.Close()

		os.Exit(1)
	}

	server := echo.New()
	handler := echo.WrapHandler(proxyHandler(reg, cache, &http.Transport{DisableCompression: true}, config.Value.Token, errorLog))
	server.Any("/", handler)
	server.Any("/*", handler)

	_ = caelum.Info("tls-override listening", caelum.String("url", "http://"+config.Value.Listen))
	if err := (&http.Server{
		Addr:              config.Value.Listen,
		Handler:           server,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		ErrorLog:          errorLog,
	}).ListenAndServe(); err != nil {
		_ = caelum.Error("serve", caelum.Err(err))
		_ = dependencies.Close()

		os.Exit(1)
	}
}
