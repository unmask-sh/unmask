package moduletrial

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
)

// What a trial asks.  The module reads nginx's structures in some twenty
// places, and every one of them is behind one of these answers: the
// connection (its address, in both forms, its TLS object, its pool, whether
// it is a QUIC stream), the request (its pool, its headers, the module's own
// slots in it), the configuration it hooks into (the phases, the servers and
// their TLS contexts), nginx's variables, its log and its files.  Read at the
// wrong place, an answer is a wrong one, or there is none because the worker
// died.  HTTP/3 is not asked for: what the module reads of its connection is
// what it reads of the others.

const (
	host   = "trial.unmask.test" // the site, and what the passes are bound to
	noName = "192.0.2.1"         // an address in its place: a client that sends no server name
	// addressHeader names the visitor's address: the trial listens on unix
	// sockets, and nginx takes the address from a header as it does behind a
	// load balancer.
	addressHeader = "X-Trial-Address"
	powBits       = 8
	page          = "the page\n"
)

// The visitors' addresses, from the ranges set aside for documentation, and
// the lists that name some of them.
const (
	clean        = "198.51.100.10"
	cleanV6      = "2001:db8:aa:2::5"
	cleanV6Next  = "2001:db8:aa:2::6" // of the same /64
	bannedTuple  = "198.51.100.11"
	bannedIP     = "198.51.100.12"
	bannedLater  = "198.51.100.13"
	bannedNet    = "203.0.113.77"
	bannedNetV6  = "2001:db8:aa:1::5"
	bypassed     = "192.0.2.9"
	bypassedV6   = "2001:db8:bb::1"
	bypassFile   = "# of the trial\n192.0.2.0/28\n2001:db8:bb::/48\n"
	banFileFixed = "# of the trial\n" +
		bannedIP + "||trial|captcha_only\n" +
		"203.0.113.0/24||trial|pow_only\n" +
		"2001:db8:aa:1::/64||trial|pow_then_captcha\n"
)

// visitor is a kind of client: the protocol it speaks, and with it the JA4 it
// has.
type visitor struct {
	name string
	url  string // scheme and host
	http *http.Client
	ja4  string // "" without TLS
	// The version of HTTP nginx speaks with it (alone).  Being built with
	// HTTP/2 does not settle it: an OpenSSL before 1.0.2 has no ALPN to agree
	// on that with.
	proto int
}

// variables: what /vars answers with, by the name used in the trial.
var variables = []struct{ name, variable string }{
	{"addr", "remote_addr"},
	{"ja4", "client_ja4"},
	{"ban_ja4", "unmask_ban_ja4"},
	{"kind", "unmask_bv_kind"},
	{"id", "unmask_bv_id"},
	{"captcha", "unmask_bv_captcha_valid"},
	{"pow", "unmask_bv_pow_valid"},
	{"banned", "unmask_banned"},
	{"action", "unmask_ban_action"},
	{"signed", "unmask_has_signed_agent"},
	{"bypass", "unmask_bypass_ip_rt"},
	{"compose", "unmask_compose"},
	{"bind", "unmask_bind_key"},
	{"module", "unmask_module_id"},
}

func (t *trial) plainSocket() string { return t.own + "/http" }
func (t *trial) tlsSocket() string   { return t.own + "/https" }

// listening is whether nginx takes connections at both: it opens one after
// the other.
func (t *trial) listening() error {
	for _, s := range []string{t.plainSocket(), t.tlsSocket()} {
		c, err := net.Dial("unix", s)
		if err != nil {
			return err
		}
		_ = c.Close()
	}
	return nil
}

// prepare writes the configuration, the certificate and the lists, and sets
// up the visitors.
func (t *trial) prepare() error {
	b, err := os.ReadFile(t.Module)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	t.moduleID = hex.EncodeToString(sum[:8])
	t.secret = rand.Text() + rand.Text()

	roots, err := t.writeCertificate()
	if err != nil {
		return err
	}
	if err := t.addVisitors(roots); err != nil {
		return err
	}
	for name, text := range map[string]string{
		"nginx.conf":    t.config(true),
		"alone.conf":    t.config(false),
		"page":          page,
		"bypass-ip.txt": bypassFile, // the ban list comes later: absent
	} {
		if err := t.write(name, []byte(text)); err != nil {
			return err
		}
	}
	return nil
}

// config is the configuration of the trial's nginx, with the module or, for
// alone, without what is the module's.  Nothing in it is the operator's, and
// nothing it names is outside the trial's directory but the module.
func (t *trial) config(module bool) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	if module {
		line(`load_module "%s";`, t.Module)
	}
	line(`daemon off;`)
	line(`worker_processes 1;`)
	line(`pid "%s/pid";`, t.own)
	line(`error_log "%s" notice;`, t.errorLog())
	line(`events { worker_connections 256; }`)
	line(`http {`)
	line(`    access_log off;`)
	line(`    default_type text/plain;`)
	line(`    keepalive_requests 100000;`)
	for _, p := range []struct{ prefix, module string }{
		{"client_body", ""}, {"proxy", "http_proxy_module"}, {"fastcgi", "http_fastcgi_module"},
		{"uwsgi", "http_uwsgi_module"}, {"scgi", "http_scgi_module"},
	} {
		if p.module == "" || !t.build.without(p.module) {
			line(`    %s_temp_path "%s/tmp-%s";`, p.prefix, t.own, p.prefix)
		}
	}
	if module {
		line(`    unmask_bv_secret "%s";`, t.secret)
		line(`    unmask_bv_pow_valid_seconds 3600;`)
		line(`    unmask_bv_captcha_valid_seconds 7200;`)
		line(`    unmask_bv_pow_difficulty %d;`, powBits)
		line(`    unmask_ban_file "%s/ban.txt";`, t.dir)
		if t.dryRun() {
			line(`    limit_req_zone $unmask_client_net zone=trial:1m rate=1r/m;`)
		}
	}
	line(`    set_real_ip_from unix:;`)
	line(`    real_ip_header %s;`, addressHeader)
	line(`    ssl_certificate "%s/certificate";`, t.dir)
	line(`    ssl_certificate_key "%s/key";`, t.dir)
	line(`    ssl_ciphers HIGH:!aNULL:!MD5;`) // nginx's own default, where a distribution has another
	if t.build.Version.AtLeast(Version{1, 13, 0}) {
		line(`    ssl_protocols TLSv1.2 TLSv1.3;`)
	}
	line(`    server {`)
	line(`        server_name %s;`, host)
	line(`        listen "unix:%s";`, t.plainSocket())
	switch {
	case !t.http2():
		line(`        listen "unix:%s" ssl;`, t.tlsSocket())
	case t.build.Version.AtLeast(Version{1, 25, 1}):
		line(`        listen "unix:%s" ssl;`, t.tlsSocket())
		line(`        http2 on;`)
	default:
		line(`        listen "unix:%s" ssl http2;`, t.tlsSocket())
	}
	line(`        location = / { return 200; }`)
	if module {
		t.locations(line)
	}
	line(`    }`)
	line(`}`)
	return b.String()
}

// locations: the addresses the questions are asked at.
func (t *trial) locations(line func(format string, a ...any)) {
	vars := "pid=$pid\\n"
	for _, v := range variables {
		vars += v.name + "=$" + v.variable + "\\n"
	}
	line(`        location = /vars { return 200 "%s"; }`, vars)
	line(`        location = /net { return 200 $unmask_client_net; }`)
	// What the rendered protect.inc does at a protected address, with the
	// verdict written down instead of worked out.
	flow := func(name, gate, more string) {
		line(`        location = /flow/%s { set $unmask_compose 1; set $unmask_gate "%s"; %salias "%s/page"; add_header X-Trial-Ja4 $client_ja4; }`,
			name, gate, more, t.dir)
	}
	flow("open", "0:", "")
	flow("gated", "1:", "")
	flow("daemon-down", "1:1", "")
	if t.dryRun() {
		flow("capped", "0:", "limit_req zone=trial; limit_req_dry_run on; limit_req_log_level info; ")
	}
	line(`        location /unmask/ { return 200 "uri=$uri\nargs=$args\n%s"; }`, vars)
}

func (t *trial) http2() bool { return t.build.with("http_v2_module") }

// dryRun: whether this nginx says over $limit_req_status what limit_req would
// have done, which is what the module goes by at a protected address
// (1.17.6; the render does without on an older one).
func (t *trial) dryRun() bool {
	return t.build.Version.AtLeast(Version{1, 17, 6}) && !t.build.without("http_limit_req_module")
}

// banFile: an address with one fingerprint for every visitor that has one,
// one address whatever its fingerprint, a network of either kind, and later
// one address more.
func (t *trial) banFile(later bool) string {
	text := banFileFixed
	for _, v := range t.visitors {
		if v.ja4 != "" {
			text += bannedTuple + "|" + v.ja4 + "|trial|deny\n"
		}
	}
	if later {
		text += bannedLater + "||trial|deny\n"
	}
	return text
}

func (t *trial) writeCertificate() (*x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	c := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		DNSNames: []string{host}, IPAddresses: []net.IP{net.ParseIP(noName)},
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	for name, block := range map[string]*pem.Block{
		"certificate": {Type: "CERTIFICATE", Bytes: der}, "key": {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := t.write(name, pem.EncodeToMemory(block)); err != nil {
			return nil, err
		}
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return roots, nil
}

func (t *trial) addVisitors(roots *x509.CertPool) error {
	now := time.Now()
	overTLS := func(name string, cfg *tls.Config) error {
		cfg.RootCAs = roots
		// A trial may come in the first seconds of a boot, and the clock be
		// put right in the middle of it.
		cfg.Time = func() time.Time { return now }
		rec, err := helloOf(cfg)
		if err != nil {
			return err
		}
		ja4, err := ja4OfHello(rec)
		if err != nil {
			return err
		}
		v := &visitor{name: name, url: "https://" + host, ja4: ja4}
		v.http = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			ForceAttemptHTTP2: slices.Contains(cfg.NextProtos, "h2"),
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, "unix", t.tlsSocket())
				if err != nil {
					return nil, err
				}
				c := tls.Client(raw, cfg)
				if err := c.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				return c, nil
			},
		}}
		t.visitors = append(t.visitors, v)
		return nil
	}
	if err := overTLS("HTTP/1.1 over TLS", &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}}); err != nil {
		return err
	}
	if t.http2() {
		if err := overTLS("HTTP/2", &tls.Config{ServerName: host, NextProtos: []string{"h2", "http/1.1"}}); err != nil {
			return err
		}
	}
	// An address for a name is not sent: neither a name nor a protocol in
	// this hello, and the older handshake.
	if err := overTLS("TLS 1.2", &tls.Config{ServerName: noName, MaxVersion: tls.VersionTLS12}); err != nil { //nolint:gosec // a client of the trial's own, on a socket of its own
		return err
	}
	t.visitors = append(t.visitors, &visitor{name: "HTTP without TLS", url: "http://" + host, http: &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", t.plainSocket())
		}},
	}})
	return nil
}

// helloOf is the first record a client with cfg sends.  It is the same from
// one connection to the next in everything the fingerprint is made of.
func helloOf(cfg *tls.Config) ([]byte, error) {
	near, far := net.Pipe()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = tls.Client(near, cfg.Clone()).Handshake() // it gets no answer
	}()
	defer func() { _ = far.Close(); _ = near.Close(); <-ended }()
	_ = far.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 5)
	if _, err := io.ReadFull(far, head); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(head[3:]))
	if _, err := io.ReadFull(far, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// answer is what came back for one request.
type answer struct {
	proto  int
	reused bool // over a connection that had carried a request before
	header http.Header
	body   string
}

// get asks for path as v, from an address, with the headers given in pairs.
func (t *trial) get(ctx context.Context, v *visitor, path, from string, headers ...string) (answer, error) {
	var a answer
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { a.reused = i.Reused }})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url+path, nil)
	if err != nil {
		return a, err
	}
	req.Header.Set(addressHeader, from)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	failed := func(what string, err error) error {
		what = v.name + ": " + what + " for " + path
		if ctx.Err() != nil { // given up on
			return errors.New(what)
		}
		var u *url.Error // says the address again
		if errors.As(err, &u) {
			err = u.Err
		}
		return fmt.Errorf("%s: %w", what, err)
	}
	resp, err := v.http.Do(req)
	if err != nil {
		return a, failed("no answer", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return a, failed("half an answer", err)
	}
	a.proto, a.header, a.body = resp.ProtoMajor, resp.Header, string(b)
	if resp.StatusCode != http.StatusOK {
		return a, fmt.Errorf("%s: status %d for %s", v.name, resp.StatusCode, path)
	}
	return a, nil
}

// wrong is the error for an answer that is not the right one.
func wrong(v *visitor, what, got, want string) error {
	return fmt.Errorf("%s: %s is %q, and should be %q", v.name, what, got, want)
}

func (t *trial) check(v *visitor, what, got, want string) error {
	t.checks++
	if got != want {
		return wrong(v, what, got, want)
	}
	return nil
}

// values reads the lines of /vars.
func values(body string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

// expected is every variable of a visitor on no list and with no pass, with
// what is different this time, given in pairs.
func (t *trial) expected(v *visitor, from string, but ...string) map[string]string {
	m := map[string]string{
		"addr": from, "ja4": v.ja4, "ban_ja4": v.ja4, "kind": "", "id": "", "captcha": "0", "pow": "0",
		"banned": "0", "action": "", "signed": "0", "bypass": "0", "compose": "", "bind": "", "module": t.moduleID,
	}
	for i := 0; i+1 < len(but); i += 2 {
		m[but[i]] = but[i+1]
	}
	return m
}

func (t *trial) compare(v *visitor, body string, want map[string]string) error {
	got := values(body)
	for _, x := range variables {
		if err := t.check(v, "$"+x.variable+" for "+want["addr"], got[x.name], want[x.name]); err != nil {
			return err
		}
	}
	return nil
}

// ask is the whole trial.
func (t *trial) ask(ctx context.Context, srv *server) error {
	if err := t.absent(ctx); err != nil {
		return err
	}
	if err := t.round(ctx, 1); err != nil {
		return err
	}
	// A reload reads the configuration, and loads the module, in the master
	// that has run with it; the worker that answers from then on is another.
	if err := t.reload(ctx, srv); err != nil {
		return fmt.Errorf("after a reload: %w", err)
	}
	if err := t.round(ctx, 2); err != nil {
		return fmt.Errorf("after a reload: %w", err)
	}
	if err := t.newList(ctx, true, bannedLater); err != nil {
		return err
	}
	if err := t.unreadable(ctx); err != nil {
		return err
	}
	return t.crowd(ctx)
}

// round asks for everything once.
func (t *trial) round(ctx context.Context, n int) error {
	for i, v := range t.visitors {
		if err := t.lists(ctx, v); err != nil {
			return err
		}
		if err := t.passes(ctx, v); err != nil {
			return err
		}
		if err := t.flows(ctx, v, fmt.Sprintf("198.18.%d.%d", n, i+1)); err != nil {
			return err
		}
	}
	return nil
}

// lists: the fingerprint, the address and the lists it is looked up in, the
// rate limit's key, the request's headers.
func (t *trial) lists(ctx context.Context, v *visitor) error {
	tuple, tupleAction := "0", ""
	if v.ja4 != "" {
		tuple, tupleAction = "1", "deny"
	}
	mappedNet, mappedIP := "::ffff:203.0.113.78", "::ffff:"+bannedIP // an IPv4 visitor on an IPv6 socket
	for _, c := range []map[string]string{
		t.expected(v, clean),
		t.expected(v, cleanV6),
		t.expected(v, bannedTuple, "banned", tuple, "action", tupleAction),
		t.expected(v, bannedIP, "banned", "1", "action", "captcha_only"),
		t.expected(v, mappedIP, "banned", "1", "action", "captcha_only"),
		t.expected(v, bannedNet, "banned", "1", "action", "pow_only"),
		t.expected(v, mappedNet, "banned", "1", "action", "pow_only"),
		t.expected(v, bannedNetV6, "banned", "1", "action", "pow_then_captcha"),
		t.expected(v, bypassed, "bypass", "1"),
		t.expected(v, bypassedV6, "bypass", "1"),
	} {
		a, err := t.get(ctx, v, "/vars", c["addr"])
		if err != nil {
			return err
		}
		if err := t.compare(v, a.body, c); err != nil {
			return err
		}
		if a.proto != v.proto {
			return wrong(v, "the version of HTTP", strconv.Itoa(a.proto), strconv.Itoa(v.proto))
		}
	}
	for _, from := range []string{clean, cleanV6, mappedNet} {
		a, err := t.get(ctx, v, "/net", from)
		if err != nil {
			return err
		}
		if err := t.check(v, "$unmask_client_net for "+from, hex.EncodeToString([]byte(a.body)), hex.EncodeToString(network(from))); err != nil {
			return err
		}
	}
	// nginx keeps a request's headers in parts of twenty: enough of them for
	// a second part, the signature's sent last where the order is kept.
	var many []string
	for i := range 25 {
		many = append(many, fmt.Sprintf("A-Trial-%02d", i), "x")
	}
	for _, signed := range []string{"0", "1"} {
		headers := many
		if signed == "1" {
			headers = append(headers, "Signature-Input", `sig1=("@authority");created=1`)
		}
		a, err := t.get(ctx, v, "/vars", clean, headers...)
		if err != nil {
			return err
		}
		if err := t.compare(v, a.body, t.expected(v, clean, "signed", signed)); err != nil {
			return err
		}
	}
	return nil
}

// network is what $unmask_client_net holds for an address: all of an IPv4
// one, the /64 of an IPv6 one.
func network(addr string) []byte {
	a := netip.MustParseAddr(addr).Unmap()
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:8]
}

// passes: the _bv cookie, in the forms the daemon and the challenge page make.
func (t *trial) passes(ctx context.Context, v *visitor) error {
	now := time.Now().Unix()
	captcha := cookies.IssueValueAtH(cookies.SigSHA256Wide, t.secret, clean, host, "captcha", now)
	rebind := cookies.IssueValueAtH(cookies.SigSHA1, t.secret, clean, host, "rebind", now)
	ofV6 := cookies.IssueValueAtH(cookies.SigSHA256, t.secret, cleanV6, host, "captcha", now)
	seed := cookies.PowSeedH(cookies.SigSHA256, t.secret, clean, host, now)
	var others []string // what else the module tries the nonce on, below
	for _, h := range cookies.SigHashes {
		for _, from := range []string{clean, bannedIP} {
			if s := cookies.PowSeedH(h, t.secret, from, host, now); s != seed {
				others = append(others, s)
			}
		}
	}
	pow := fmt.Sprintf("%d.pow2.%s.0", now, strconv.FormatInt(solve(seed, others), 36))
	last := "0"
	if strings.Contains(captcha, ".0") {
		last = "1"
	}
	forged := strconv.FormatInt(now, 10) + "." + last + captcha[strings.Index(captcha, ".")+2:]
	for _, c := range []struct {
		cookie string
		want   map[string]string
	}{
		{captcha, t.expected(v, clean, "kind", "captcha", "captcha", "1", "id", cookies.IssuedPassID(captcha))},
		{forged + "~" + rebind, t.expected(v, clean, "kind", "rebind", "id", cookies.IssuedPassID(rebind))},
		{pow, t.expected(v, clean, "kind", "pow", "pow", "1", "id", seed[:cookies.PassIDLen])},
		{ofV6, t.expected(v, cleanV6Next, "kind", "captcha", "captcha", "1", "id", cookies.IssuedPassID(ofV6))},
		{forged, t.expected(v, clean)},
		{captcha + "~" + pow, t.expected(v, bannedIP, "banned", "1", "action", "captcha_only")}, // another's
	} {
		a, err := t.get(ctx, v, "/vars", c.want["addr"], "Cookie", "first=1; _bv="+c.cookie+"; last=1")
		if err != nil {
			return err
		}
		if err := t.compare(v, a.body, c.want); err != nil {
			return err
		}
	}
	return nil
}

// solve is the proof of work of the trial's difficulty: a few hundred tries.
// One number in 256 solves any given seed; this one solves none of others, or
// an answer that has to be no would be yes once in a while.
func solve(seed string, others []string) int64 {
	solves := func(seed string, n int64) bool {
		return sha256.Sum256([]byte(seed + ":" + strconv.FormatInt(n, 10)))[0] == 0 // powBits
	}
	for n := int64(0); ; n++ {
		if solves(seed, n) && !slices.ContainsFunc(others, func(o string) bool { return solves(o, n) }) {
			return n
		}
	}
}

// flows: a protected address, where the module sends the request elsewhere
// inside nginx or lets it pass.  from is an address the rate limit has not
// seen.
func (t *trial) flows(ctx context.Context, v *visitor, from string) error {
	const query = "?x=1&y=a%26b"
	signature := []string{"Signature-Input", "sig1=()"}
	passes := func(name string) error {
		a, err := t.get(ctx, v, "/flow/"+name+query, from, signature...)
		if err != nil {
			return err
		}
		if err := t.check(v, "the page at /flow/"+name, a.body, page); err != nil {
			return err
		}
		return t.check(v, "$client_ja4 at the page", a.header.Get("X-Trial-Ja4"), v.ja4)
	}
	sentTo := func(name, uri, args string) error {
		a, err := t.get(ctx, v, "/flow/"+name+query, from, signature...)
		if err != nil {
			return err
		}
		got := values(a.body)
		if err := t.check(v, "where /flow/"+name+" is sent", got["uri"]+"?"+got["args"], uri+"?"+args); err != nil {
			return err
		}
		// Still the same request, on the same connection, with the same
		// answers -- the flag protect.inc set among them.
		return t.compare(v, a.body, t.expected(v, from, "signed", "1", "compose", "1"))
	}
	// kept: and nginx keeps the connection for the next request.  Go's client
	// gives one up itself when this process gets no processor for a twentieth
	// of a second at the wrong moment, so a new one is asked about again.
	kept := func(name, uri, args string) error {
		reused := false
		for i := 0; i < 3 && !reused; i++ {
			if err := sentTo(name, uri, args); err != nil {
				return err
			}
			a, err := t.get(ctx, v, "/vars", from)
			if err != nil {
				return err
			}
			reused = a.reused
		}
		return t.check(v, "keeping the connection after /flow/"+name, strconv.FormatBool(reused), "true")
	}
	if err := passes("open"); err != nil {
		return err
	}
	if err := passes("daemon-down"); err != nil {
		return err
	}
	escaped := strings.NewReplacer("&", "%26", "%", "%25").Replace(query)
	if err := kept("gated", "/unmask/challenge/", "_orig=/flow/gated"+escaped); err != nil {
		return err
	}
	if !t.dryRun() {
		return nil
	}
	if err := passes("capped"); err != nil {
		return err
	}
	return kept("capped", "/unmask/_rl/flow/capped", query[1:])
}

// reload has nginx read its configuration again and waits until the new worker
// is the only one.
func (t *trial) reload(ctx context.Context, srv *server) error {
	plain := t.visitors[len(t.visitors)-1]
	worker := func() (string, error) {
		plain.http.CloseIdleConnections()
		a, err := t.get(ctx, plain, "/vars", clean)
		return values(a.body)["pid"], err
	}
	was, err := worker()
	if err != nil {
		return err
	}
	for _, v := range t.visitors {
		v.http.CloseIdleConnections()
	}
	old, err := strconv.Atoi(was)
	if err != nil {
		return fmt.Errorf("the worker's number: %w", err)
	}
	if err := srv.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		return err
	}
	if err := until(ctx, "no new worker", func() (bool, error) {
		now, err := worker()
		return err == nil && now != was, err
	}); err != nil {
		return err
	}
	// nginx starts the new worker a tenth of a second before it tells the old
	// one to go.  Both take connections until then, and the old one keeps none
	// of its own open.
	return until(ctx, "the worker from before does not end", func() (bool, error) {
		return errors.Is(syscall.Kill(old, 0), syscall.ESRCH), nil
	})
}

// newList writes the ban list, as the daemon does, while the worker runs: an
// address that goes on it is banned from the next second on.
func (t *trial) newList(ctx context.Context, later bool, on string) error {
	v := t.visitors[0]
	banned := func() (bool, error) {
		a, err := t.get(ctx, v, "/vars", on)
		return values(a.body)["banned"] == "1", err
	}
	t.checks++
	if yes, err := banned(); err != nil {
		return err
	} else if yes {
		return wrong(v, "$unmask_banned for "+on, "1", "0")
	}
	if err := t.write("ban.next", []byte(t.banFile(later))); err != nil {
		return err
	}
	if err := os.Rename(t.dir+"/ban.next", t.dir+"/ban.txt"); err != nil {
		return err
	}
	return until(ctx, "a changed ban list is not read", banned)
}

// absent: there is no ban list yet.  The module says so twice, when the
// worker starts and at the first request that asks, and each time finds the
// log in another of nginx's structures.
func (t *trial) absent(ctx context.Context) error {
	if err := t.newList(ctx, false, bannedIP); err != nil {
		return err
	}
	var atStart, atRequest bool
	for _, l := range t.logLines(t.errorLog()) {
		if strings.Contains(l, "[notice]") && strings.Contains(l, t.dir+"/ban.txt\" does not exist") {
			if strings.Contains(l, asker(bannedIP)) {
				atRequest = true
			} else {
				atStart = true
			}
		}
	}
	t.checks += 2
	if !atStart || !atRequest {
		return fmt.Errorf("the module does not write to nginx's error log (at the worker's start: %v, at a request: %v)", atStart, atRequest)
	}
	return nil
}

// asker is how nginx names, behind what it logs, the request it was serving.
func asker(from string) string { return ", client: " + from + ", server: " + host }

// unreadable: there is no reading the ban list, because a directory is in its
// place.  nginx says so, with the name and to the log the module has given
// it, and the list from before stays in force.
func (t *trial) unreadable(ctx context.Context) error {
	list := t.dir + "/ban.txt"
	if err := os.Rename(list, t.dir+"/ban.was"); err != nil {
		return err
	}
	if err := os.Mkdir(list, 0o700); err != nil {
		return err
	}
	if err := t.give(list); err != nil {
		return err
	}
	v := t.visitors[0]
	return until(ctx, "a ban list that cannot be read is not logged", func() (bool, error) {
		a, err := t.get(ctx, v, "/vars", bannedLater)
		if err != nil {
			return false, err
		}
		if err := t.check(v, "$unmask_banned for "+bannedLater+" with a list that cannot be read", values(a.body)["banned"], "1"); err != nil {
			return false, err
		}
		for _, l := range t.logLines(t.errorLog()) {
			if strings.Contains(l, t.unread()) && strings.Contains(l, asker(bannedLater)) {
				return true, nil
			}
		}
		return false, nil
	})
}

// unread is what nginx logs of such a list.
func (t *trial) unread() string { return `pread() "` + t.dir + `/ban.txt" failed (21: ` }

// until asks again and again for up to five seconds.
func until(ctx context.Context, failed string, ask func() (bool, error)) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		ok, err := ask()
		if ok {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			if err != nil {
				return fmt.Errorf("%s: %w", failed, err)
			}
			return errors.New(failed)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// crowd: many visitors at once, over connections old and new.  What one
// request leaves in memory is there for the next to trip over.
func (t *trial) crowd(ctx context.Context) error {
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error
		done  int
	)
	for g := range 8 {
		wg.Go(func() {
			for i := range 24 {
				v := t.visitors[(g+i)%len(t.visitors)]
				want := t.expected(v, clean)
				if i%2 == 1 {
					want = t.expected(v, bannedNet, "banned", "1", "action", "pow_only")
				}
				a, err := t.get(ctx, v, "/vars", want["addr"])
				if err == nil {
					got := values(a.body)
					for _, x := range variables {
						if got[x.name] != want[x.name] {
							err = wrong(v, "$"+x.variable+" for "+want["addr"]+", many at once,", got[x.name], want[x.name])
							break
						}
					}
				}
				mu.Lock()
				done++
				if first == nil {
					first = err
				}
				stop := first != nil
				mu.Unlock()
				if stop {
					return
				}
			}
		})
	}
	wg.Wait()
	t.checks += done
	for _, v := range t.visitors {
		v.http.CloseIdleConnections()
	}
	return first
}
