package main

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"

	reqhttp2 "github.com/imroc/req/v3/http2"
	utls "github.com/refraction-networking/utls"
)

//go:embed fingerprints
var builtinFingerprints embed.FS

// h2Fingerprint is a parsed Akamai-style HTTP/2 fingerprint (req v3 layout).
type h2Fingerprint struct {
	settings          []reqhttp2.Setting
	windowUpdate      uint32
	priorities        []reqhttp2.PriorityFrame
	pseudoOrder       []string
	headerPriority    reqhttp2.PriorityParam
	hasHeaderPriority bool
}

func (h h2Fingerprint) String() string {
	settings := make([]string, 0, len(h.settings))
	for _, setting := range h.settings {
		settings = append(settings, strconv.FormatUint(uint64(setting.ID), 10)+":"+strconv.FormatUint(uint64(setting.Val), 10))
	}

	priorities := []string{"0"}
	if len(h.priorities) != 0 {
		priorities = make([]string, 0, len(h.priorities))
		for _, priority := range h.priorities {
			exclusive := 0
			if priority.PriorityParam.Exclusive {
				exclusive = 1
			}

			priorities = append(priorities, strings.Join([]string{
				strconv.FormatUint(uint64(priority.StreamID), 10),
				strconv.FormatUint(uint64(priority.PriorityParam.StreamDep), 10),
				strconv.Itoa(exclusive),
				strconv.Itoa(int(priority.PriorityParam.Weight) + 1),
			}, ":"))
		}
	}

	pseudo := "m,a,s,p"

	if len(h.pseudoOrder) != 0 {
		short := make([]string, 0, len(h.pseudoOrder))
		for _, name := range h.pseudoOrder {
			switch name {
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

		pseudo = strings.Join(short, ",")
	}

	base := strings.Join([]string{
		strings.Join(settings, ";"),
		strconv.FormatUint(uint64(h.windowUpdate), 10),
		strings.Join(priorities, ","),
		pseudo,
	}, "|")

	if h.hasHeaderPriority {
		exclusive := 0
		if h.headerPriority.Exclusive {
			exclusive = 1
		}

		headerPriority := strings.Join([]string{
			strconv.Itoa(exclusive),
			strconv.FormatUint(uint64(h.headerPriority.StreamDep), 10),
			strconv.Itoa(int(h.headerPriority.Weight) + 1),
		}, ":")
		if headerPriority != "0:0:1" {
			return base + "|" + headerPriority
		}
	}

	return base
}

func parsePriorityTriple(s string, wantStream bool) (reqhttp2.PriorityParam, uint32, error) {
	parts := strings.Split(s, ":")

	need := 3
	if wantStream {
		need = 4
	}

	if len(parts) != need {
		return reqhttp2.PriorityParam{}, 0, fmt.Errorf("bad priority %q", s)
	}

	nums := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 64)
		if err != nil {
			return reqhttp2.PriorityParam{}, 0, fmt.Errorf("bad priority number %q", p)
		}

		nums[i] = n
	}

	var (
		excl, dep, weight uint64
		streamID          uint32
	)

	if wantStream {
		// id:dep:excl:weight
		if nums[0] > 1<<31-1 {
			return reqhttp2.PriorityParam{}, 0, fmt.Errorf("stream id too large %d", nums[0])
		}

		streamID = uint32(nums[0]) //nolint:gosec // bounds-checked
		dep, excl, weight = nums[1], nums[2], nums[3]
	} else {
		// excl:dep:weight
		excl, dep, weight = nums[0], nums[1], nums[2]
	}

	if excl > 1 {
		return reqhttp2.PriorityParam{}, 0, fmt.Errorf("bad exclusive flag %d", excl)
	}

	if dep > 1<<31-1 {
		return reqhttp2.PriorityParam{}, 0, fmt.Errorf("stream dep too large %d", dep)
	}

	if weight < 1 || weight > 256 {
		return reqhttp2.PriorityParam{}, 0, fmt.Errorf("weight out of range %d", weight)
	}

	return reqhttp2.PriorityParam{StreamDep: uint32(dep), Exclusive: excl == 1, Weight: uint8(weight - 1)}, streamID, nil
}

func parsePriorities(s string) ([]reqhttp2.PriorityFrame, error) {
	s = strings.TrimSpace(s)
	if s == "0" || s == "" {
		return nil, nil
	}

	var (
		frames     []reqhttp2.PriorityFrame
		lastStream uint32
	)

	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}

		param, streamID, err := parsePriorityTriple(item, true)
		if err != nil {
			return nil, err
		}

		if streamID == 0 || streamID%2 == 0 {
			return nil, fmt.Errorf("bad priority stream id %d", streamID)
		}

		if streamID <= lastStream {
			return nil, fmt.Errorf("priority stream ids not increasing %d", streamID)
		}

		if param.StreamDep == streamID {
			return nil, fmt.Errorf("stream %d depends on itself", streamID)
		}

		lastStream = streamID
		frames = append(frames, reqhttp2.PriorityFrame{StreamID: streamID, PriorityParam: param})
	}

	return frames, nil
}

func parseH2Fingerprint(s string) (h2Fingerprint, error) {
	var h h2Fingerprint

	s = strings.TrimSpace(s)

	parts := strings.Split(s, "|")
	if len(parts) < 4 || len(parts) > 5 {
		return h, fmt.Errorf("h2 fingerprint needs 4 or 5 segments %q", s)
	}

	settingsField := strings.TrimSpace(parts[0])
	if settingsField != "" {
		settingsField = strings.ReplaceAll(settingsField, ",", ";")
		for _, item := range strings.Split(settingsField, ";") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}

			kv := strings.SplitN(item, ":", 2)
			if len(kv) != 2 {
				return h, fmt.Errorf("bad h2 setting %q", item)
			}

			id, err := strconv.ParseUint(strings.TrimSpace(kv[0]), 10, 16)
			if err != nil {
				return h, fmt.Errorf("bad h2 setting id %q", kv[0])
			}

			val, err := strconv.ParseUint(strings.TrimSpace(kv[1]), 10, 32)
			if err != nil {
				return h, fmt.Errorf("bad h2 setting value %q", kv[1])
			}

			switch id {
			case 2:
				if val > 1 {
					return h, fmt.Errorf("h2 setting 2 must be 0 or 1, got %d", val)
				}
			case 4:
				if val > 2147483647 {
					return h, fmt.Errorf("h2 setting 4 too large %d", val)
				}
			case 5:
				if val < 16384 || val > 16777215 {
					return h, fmt.Errorf("h2 setting 5 out of range %d", val)
				}
			}

			h.settings = append(h.settings, reqhttp2.Setting{ID: reqhttp2.SettingID(id), Val: uint32(val)})
		}
	}

	wu := strings.TrimSpace(parts[1])
	if wu == "" || wu == "0" || wu == "00" {
		h.windowUpdate = 0
	} else {
		n, err := strconv.ParseUint(wu, 10, 32)
		if err != nil {
			return h, fmt.Errorf("bad h2 window update %q", wu)
		}

		if n > 2147418112 {
			return h, fmt.Errorf("h2 window update too large %d", n)
		}

		h.windowUpdate = uint32(n)
	}

	prios, err := parsePriorities(parts[2])
	if err != nil {
		return h, err
	}

	h.priorities = prios

	order := strings.Split(strings.TrimSpace(parts[3]), ",")
	seen := map[string]bool{}

	for _, p := range order {
		p = strings.TrimSpace(p)

		var full string

		switch p {
		case "m":
			full = ":method"
		case "a":
			full = ":authority"
		case "s":
			full = ":scheme"
		case "p":
			full = ":path"
		default:
			return h, fmt.Errorf("bad pseudo header %q", p)
		}

		if seen[p] {
			return h, fmt.Errorf("duplicate pseudo header %q", p)
		}

		seen[p] = true

		h.pseudoOrder = append(h.pseudoOrder, full)
	}

	if len(seen) != 4 {
		return h, fmt.Errorf("pseudo header order needs m,a,s,p once each %q", parts[3])
	}

	if len(parts) == 5 && strings.TrimSpace(parts[4]) != "" {
		param, _, err := parsePriorityTriple(strings.TrimSpace(parts[4]), false)
		if err != nil {
			return h, err
		}

		h.headerPriority = param
		h.hasHeaderPriority = !param.IsZero()
	}

	return h, nil
}

func mustH2(s string) h2Fingerprint {
	h, err := parseH2Fingerprint(s)
	if err != nil {
		panic(err)
	}

	return h
}

// fingerprint is fully parsed TLS fingerprint data.
type fingerprint struct {
	name    string
	key     string
	helloID *utls.ClientHelloID
	spec    func() *utls.ClientHelloSpec // nil => golang
	h2      h2Fingerprint
	hasH2   bool
}

func sha256Key(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:16])
}

var validName = func(s string) bool {
	if s == "" || s[0] == '.' {
		return false
	}

	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.' {
			continue
		}

		return false
	}

	return true
}

func normalizeName(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "_")
}

// registry holds named fingerprints; external dir overrides built-ins.
type registry struct {
	mu    sync.RWMutex
	items map[string]*fingerprint
	dir   string
}

func newRegistry(dir string) (*registry, error) {
	r := &registry{items: map[string]*fingerprint{}, dir: dir}

	ids := map[string]utls.ClientHelloID{
		"chrome":       utls.HelloChrome_Auto,
		"chrome_auto":  utls.HelloChrome_Auto,
		"chrome120":    utls.HelloChrome_120,
		"chrome133":    utls.HelloChrome_133,
		"firefox":      utls.HelloFirefox_Auto,
		"firefox_auto": utls.HelloFirefox_Auto,
		"safari":       utls.HelloSafari_Auto,
		"safari_auto":  utls.HelloSafari_Auto,
		"ios":          utls.HelloIOS_Auto,
		"ios_auto":     utls.HelloIOS_Auto,
		"android":      utls.HelloAndroid_11_OkHttp,
		"okhttp":       utls.HelloAndroid_11_OkHttp,
		"edge":         utls.HelloEdge_Auto,
		"edge_auto":    utls.HelloEdge_Auto,
		"random":       utls.HelloRandomizedALPN,
		"randomized":   utls.HelloRandomizedALPN,
	}
	for name, id := range ids {
		f := &fingerprint{
			name: name,
			key:  id.Str(),
			spec: func() *utls.ClientHelloSpec {
				s, _ := utls.UTLSIdToSpec(id)

				return &s
			},
		}
		switch name {
		case "chrome", "chrome_auto", "chrome120", "chrome133", "edge", "edge_auto":
			f.h2, f.hasH2 = mustH2("1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p|1:0:256"), true
		case "firefox", "firefox_auto":
			f.h2, f.hasH2 = mustH2("1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101,7:0:0:1,9:7:0:1,11:3:0:1,13:0:0:241|m,p,a,s|0:13:42"), true
		case "safari", "safari_auto":
			f.h2, f.hasH2 = mustH2("4:4194304;3:100|10485760|0|m,s,p,a"), true
		case "ios", "ios_auto":
			f.h2, f.hasH2 = mustH2("4:2097152;3:100|10485760|0|m,s,p,a"), true
		case "android", "okhttp":
			f.h2, f.hasH2 = mustH2("4:16777216|16711681|0|m,p,a,s"), true
		}

		r.register(name, f)
	}

	golangID := utls.HelloGolang
	r.register("golang", &fingerprint{name: "golang", key: golangID.Str(), helloID: &golangID})
	goFP := *r.items["golang"]
	r.register("go", &goFP)

	if err := r.loadFS(builtinFingerprints, "fingerprints", "builtin"); err != nil {
		return nil, err
	}

	if dir != "" {
		if err := r.loadFS(os.DirFS(dir), ".", "fingerprints "+dir); err != nil {
			return nil, err
		}
	}

	return r, nil
}

func (r *registry) register(name string, f *fingerprint) {
	f.name = name
	r.items[name] = f
}

func (r *registry) loadFS(fsys fs.FS, root, layer string) error {
	tls := map[string][]string{}
	h2s := map[string]string{}

	err := fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			return nil
		}

		base := path[len(root):]

		base = strings.TrimPrefix(base, "/")
		if strings.Contains(base, "/") {
			return nil
		}

		fname := base

		ext := ""
		if i := strings.LastIndex(fname, "."); i >= 0 {
			ext = fname[i:]
			fname = fname[:i]
		}

		name := normalizeName(fname)

		switch strings.ToLower(ext) {
		case ".bin", ".json", ".ja3":
			if !validName(name) {
				return fmt.Errorf("invalid fingerprint name %q", name)
			}

			tls[name] = append(tls[name], path)
		case ".h2":
			if !validName(name) {
				return fmt.Errorf("invalid fingerprint name %q", name)
			}

			data, err := fs.ReadFile(fsys, path)
			if err != nil {
				return err
			}

			h2s[name] = string(data)
		}

		return nil
	})
	if err != nil {
		return err
	}

	for name, paths := range tls {
		if len(paths) > 1 {
			return fmt.Errorf("%s: fingerprint %q has multiple TLS files %v", layer, name, paths)
		}

		data, err := fs.ReadFile(fsys, paths[0])
		if err != nil {
			return err
		}

		fp, err := parseFingerprintData(data, name)
		if err != nil {
			return fmt.Errorf("%s: %w", layer, err)
		}

		fp.key = sha256Key(data)

		if h2, ok := h2s[name]; ok {
			h, err := parseH2Fingerprint(strings.TrimSpace(h2))
			if err != nil {
				return fmt.Errorf("%s: fingerprint %q h2: %w", layer, name, err)
			}

			fp.h2, fp.hasH2 = h, true

			delete(h2s, name)
		}

		r.register(name, fp)
	}

	for name := range h2s {
		if _, hasTLS := tls[name]; !hasTLS {
			return fmt.Errorf("%s: fingerprint %q has .h2 but no TLS fingerprint file", layer, name)
		}
	}

	return nil
}

func (r *registry) get(name string) (*fingerprint, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	f, ok := r.items[normalizeName(name)]

	return f, ok
}

func (r *registry) add(name string, fp *fingerprint) {
	r.mu.Lock()
	defer r.mu.Unlock()

	fp.name = name
	r.items[name] = fp
}

// parseFingerprintData parses raw .bin / .json / .ja3 bytes.
func parseFingerprintData(data []byte, name string) (*fingerprint, error) {
	s := strings.TrimSpace(string(data))
	if strings.HasPrefix(s, "{") {
		return parseUTLSJSON([]byte(s), name, data)
	}

	if raw, ok := decodeRawClientHelloString(s); ok {
		return rawFingerprint(raw, name, data)
	}

	if strings.Count(s, ",") == 4 {
		first, _, ok := strings.Cut(s, ",")
		if _, err := strconv.Atoi(first); ok && err == nil {
			return parseJA3(s, name, data)
		}
	}
	// raw binary (.bin)
	if len(data) > 0 && data[0] == 0x16 {
		return rawFingerprint(data, name, data)
	}

	return nil, fmt.Errorf("fingerprint %q: unrecognized format", name)
}

func rawFingerprint(raw []byte, name string, keySrc []byte) (*fingerprint, error) {
	raw = append([]byte(nil), raw...)
	f := &fingerprint{name: name, key: sha256Key(keySrc)}

	f.spec = func() *utls.ClientHelloSpec {
		s, _ := (&utls.Fingerprinter{AllowBluntMimicry: true}).RawClientHello(raw)

		return s
	}
	if err := validateSpec(f.spec()); err != nil {
		return nil, fmt.Errorf("fingerprint %q: %w", name, err)
	}

	return f, nil
}

func parseUTLSJSON(data []byte, name string, keySrc []byte) (*fingerprint, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("fingerprint %q: bad json: %w", name, err)
	}

	for _, req := range []string{"cipher_suites", "compression_methods", "extensions"} {
		if _, ok := probe[req]; !ok {
			return nil, fmt.Errorf("fingerprint %q: missing required key %q", name, req)
		}
	}

	if _, err := (&utls.Fingerprinter{}).UnmarshalJSONClientHello(data); err != nil {
		return nil, fmt.Errorf("fingerprint %q: %w", name, err)
	}

	data = append([]byte(nil), data...)
	f := &fingerprint{name: name, key: sha256Key(keySrc)}

	f.spec = func() *utls.ClientHelloSpec {
		s, _ := (&utls.Fingerprinter{}).UnmarshalJSONClientHello(data)

		return s
	}
	if err := validateSpec(f.spec()); err != nil {
		return nil, fmt.Errorf("fingerprint %q: %w", name, err)
	}

	return f, nil
}

// dry-run validation at parse time.
func validateSpec(spec *utls.ClientHelloSpec) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("invalid fingerprint spec: %v", r)
		}
	}()

	u := utls.UClient(nil, &utls.Config{ServerName: "example.com"}, utls.HelloCustom)
	if err := u.ApplyPreset(spec); err != nil {
		return err
	}

	return u.BuildHandshakeState()
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func decodeRawClientHelloString(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	// hex
	if len(s)%2 == 0 {
		if b, err := hex.DecodeString(s); err == nil && len(b) > 0 && b[0] == 0x16 {
			return b, true
		}
	}

	encs := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
	for _, enc := range encs {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 && b[0] == 0x16 {
			return b, true
		}
	}

	return nil, false
}

func parseUint16List(s string) []uint16 {
	if s == "" {
		return nil
	}

	var out []uint16

	for _, p := range strings.Split(s, "-") {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			continue
		}

		out = append(out, uint16(n))
	}

	return out
}

func parseJA3(s, name string, keySrc []byte) (*fingerprint, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 5 {
		return nil, fmt.Errorf("fingerprint %q: bad JA3 %q", name, s)
	}

	version, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
	if err != nil {
		return nil, fmt.Errorf("fingerprint %q: bad JA3 version %q", name, parts[0])
	}

	var ciphers []uint16

	for _, c := range parseUint16List(parts[1]) {
		if isGREASE(c) {
			continue
		}

		ciphers = append(ciphers, c)
	}

	if len(ciphers) == 0 {
		return nil, fmt.Errorf("fingerprint %q: JA3 has no ciphers", name)
	}

	var curves []utls.CurveID

	for _, c := range parseUint16List(parts[3]) {
		if isGREASE(c) {
			continue
		}

		curves = append(curves, utls.CurveID(c))
	}

	var points []byte
	for _, p := range parseUint16List(parts[4]) {
		points = append(points, byte(p&0xff))
	}

	if len(points) == 0 {
		points = []byte{0}
	}

	var extIDs []uint16

	has43 := false

	for _, e := range parseUint16List(parts[2]) {
		if isGREASE(e) || e == 41 || e == 42 || e == 44 {
			continue
		}

		if e == 43 {
			has43 = true
		}

		extIDs = append(extIDs, e)
	}

	buildExtensions := func() []utls.TLSExtension {
		var extensions []utls.TLSExtension

		for _, id := range extIDs {
			ext := utls.ExtensionFromID(id)
			if ext == nil {
				continue
			}

			switch id {
			case 10:
				if e, ok := ext.(*utls.SupportedCurvesExtension); ok {
					e.Curves = append([]utls.CurveID(nil), curves...)
				}
			case 11:
				if e, ok := ext.(*utls.SupportedPointsExtension); ok {
					e.SupportedPoints = append([]uint8(nil), points...)
				}
			case 13:
				if e, ok := ext.(*utls.SignatureAlgorithmsExtension); ok {
					e.SupportedSignatureAlgorithms = []utls.SignatureScheme{
						utls.ECDSAWithP256AndSHA256, utls.PSSWithSHA256, utls.PKCS1WithSHA256,
						utls.ECDSAWithP384AndSHA384, utls.PSSWithSHA384, utls.PKCS1WithSHA384,
						utls.PSSWithSHA512, utls.PKCS1WithSHA512, utls.PKCS1WithSHA1,
					}
				}
			case 43:
				if e, ok := ext.(*utls.SupportedVersionsExtension); ok {
					e.Versions = []uint16{utls.VersionTLS13, utls.VersionTLS12, utls.VersionTLS11, utls.VersionTLS10}
				}
			case 51:
				if e, ok := ext.(*utls.KeyShareExtension); ok {
					group := utls.X25519
					if len(curves) > 0 {
						group = curves[0]
					}

					e.KeyShares = []utls.KeyShare{{Group: group}}
				}
			}

			extensions = append(extensions, ext)
		}

		return extensions
	}

	build := func() *utls.ClientHelloSpec {
		spec := &utls.ClientHelloSpec{
			TLSVersMax:         uint16(version), //nolint:gosec // bitSize 16
			TLSVersMin:         uint16(version), //nolint:gosec // bitSize 16
			CipherSuites:       append([]uint16(nil), ciphers...),
			CompressionMethods: []uint8{0},
			Extensions:         buildExtensions(),
		}
		if !has43 {
			spec.TLSVersMin = utls.VersionTLS10
			spec.TLSVersMax = uint16(version) //nolint:gosec // bitSize 16
		} else {
			spec.TLSVersMin = utls.VersionTLS12
			spec.TLSVersMax = utls.VersionTLS13
		}

		return spec
	}

	f := &fingerprint{name: name, key: sha256Key(keySrc), spec: build}
	if err := validateSpec(f.spec()); err != nil {
		return nil, fmt.Errorf("fingerprint %q: %w", name, err)
	}

	return f, nil
}

func (r *registry) parseFingerprint(input string) (*fingerprint, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		s = "bun"
	}

	if strings.HasPrefix(s, "{") {
		return parseUTLSJSON([]byte(s), "inline", []byte(s))
	}

	if raw, ok := decodeRawClientHelloString(s); ok {
		return rawFingerprint(raw, "inline", raw)
	}

	if strings.Count(s, ",") == 4 {
		first, _, ok := strings.Cut(s, ",")
		if _, err := strconv.Atoi(first); ok && err == nil {
			return parseJA3(s, "inline", []byte(s))
		}
	}

	name := normalizeName(s)
	if f, ok := r.get(name); ok {
		return f, nil
	}

	return nil, fmt.Errorf("unknown fingerprint %q", s)
}
