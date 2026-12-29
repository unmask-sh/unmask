package handlers

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// applyGatewayForm reads settings > Gateway: what it listens on, which
// hostnames it answers for (all, or a list), the certificates (parallel
// arrays, one entry each in DOM order, a <select> per entry and never a
// checkbox), and the ACME account.  Sections that do not apply to the
// current choice are disabled in the tab rather than hidden, and a
// disabled fieldset is not submitted: each carries a *_present marker, and
// a section without its marker keeps its stored values.  A pasted pair is checked and
// kept for the entry's id (files: in place once the save is made), and its
// SANs are the entry's domains; so are a mounted file's when the admin
// can read it (same mount as the nginx service).  The field is typed for
// Let's Encrypt and, optionally, for a file the admin cannot see.
func applyGatewayForm(g *settings.GatewayConfig, r *http.Request, outDir string, files *heldFiles) error {
	g.Normalize()
	if err := r.ParseForm(); err != nil {
		return err
	}
	g.TLS = ""
	g.Listen = nil
	if r.FormValue("listen_http") == "1" {
		g.Listen = append(g.Listen, settings.GatewayListenHTTP)
	}
	if r.FormValue("listen_https") == "1" {
		g.Listen = append(g.Listen, settings.GatewayListenHTTPS)
	}
	if len(g.Listen) == 0 {
		return errors.New("listen: the gateway must serve http, https or both")
	}
	switch strings.TrimSpace(r.FormValue("hostnames_mode")) {
	case "", settings.GatewayHostsAll:
		// The list is disabled (kept, so switching back shows it again).
		g.Hostnames.Mode = settings.GatewayHostsAll
	case settings.GatewayHostsCustom:
		g.Hostnames.Mode = settings.GatewayHostsCustom
		if r.Form.Has("hostnames_present") {
			g.Hostnames.Names = strings.Join(settings.SplitHostnames(r.FormValue("hostnames")), " ")
		}
	default:
		return errors.New("hostnames: unknown choice")
	}
	g.Upstream = strings.TrimSpace(r.FormValue("upstream"))
	if r.Form.Has("acme_present") {
		g.ACMEEmail = strings.TrimSpace(r.FormValue("acme_email"))
		switch strings.TrimSpace(r.FormValue("acme_directory")) {
		case "", "production":
			g.ACMEDirectory = ""
			g.ACMEInsecure = false
		case "staging":
			g.ACMEDirectory = settings.ACMEDirectoryLetsEncryptStaging
			g.ACMEInsecure = false
		case "custom":
			g.ACMEDirectory = strings.TrimSpace(r.FormValue("acme_directory_custom"))
			g.ACMEInsecure = r.FormValue("acme_insecure") == "1"
		default:
			return errors.New("ACME directory: unknown choice")
		}
	}
	if !r.Form.Has("certs_present") {
		// The certificates section is disabled (no https): keep what is
		// stored, so ticking https again finds it as it was.
		return g.Validate()
	}

	col := func(k string) []string { return r.Form[k] }
	ids, modes, domains := col("cert_id"), col("cert_mode"), col("cert_domains")
	certPaths, keyPaths := col("cert_cert_path"), col("cert_key_path")
	certPEMs, chainPEMs, keyPEMs := col("cert_cert_pem"), col("cert_chain_pem"), col("cert_key_pem")
	at := func(a []string, i int) string {
		if i < len(a) {
			return strings.TrimSpace(a[i])
		}
		return ""
	}
	var certs []settings.GatewayCertificate
	for i := 0; i < len(modes); i++ {
		c := settings.GatewayCertificate{ID: at(ids, i)}
		// "new" is a row added on the page.  The first one was sent without an
		// id, which is the name of the oldest pair: a row put in place of a
		// deleted one had that pair without it being pasted.
		if c.ID == "new" || c.ID == "" && i > 0 {
			c.ID = settings.NewCertificateID()
		}
		// Before any file is read or written under the id (Validate runs
		// after this loop, too late for the stored pair).
		if err := settings.CheckCertificateID(c.ID); err != nil {
			return fmt.Errorf("certificate %d: %w", i+1, err)
		}
		mode := at(modes, i)
		switch mode {
		case settings.GatewayTLSACME, settings.GatewayTLSUpload, settings.GatewayTLSFiles, settings.GatewayTLSSelfSigned:
		case "":
			mode = settings.GatewayTLSFiles
		default:
			return fmt.Errorf("certificate %d: unknown source %q", i+1, mode)
		}
		c.Mode = mode
		c.Domains = strings.Join(settings.SplitHostnames(at(domains, i)), " ")
		if mode == settings.GatewayTLSSelfSigned {
			// A self-signed pair is temporary; its names are always the
			// automatic rule (the hostnames, else localhost) -- no field.
			c.Domains = ""
		}
		c.CertPath = at(certPaths, i)
		c.KeyPath = at(keyPaths, i)
		if mode == settings.GatewayTLSUpload && !g.TLSInFront() {
			certPEM, chainPEM, keyPEM := at(certPEMs, i), at(chainPEMs, i), at(keyPEMs, i)
			switch {
			case certPEM == "" && keyPEM == "":
				b, err := os.ReadFile(settings.UploadedCertPath(outDir, c.ID))
				if err != nil {
					return fmt.Errorf("certificate %d: paste the certificate and its private key (none is stored yet)", i+1)
				}
				if leaf, err := parseLeafCert(string(b)); err == nil {
					c.Domains = strings.Join(certDomains(leaf), " ")
				}
			case certPEM == "" || keyPEM == "":
				return fmt.Errorf("certificate %d: paste both the certificate and the private key", i+1)
			default:
				leaf, err := storeUploadedCert(files, outDir, c.ID, certPEM, chainPEM, keyPEM)
				if err != nil {
					return fmt.Errorf("certificate %d: %w", i+1, err)
				}
				c.Domains = strings.Join(certDomains(leaf), " ")
			}
		}
		if mode == settings.GatewayTLSFiles && !g.TLSInFront() {
			if leaf, err := readLeafFile(c.CertPathResolved(outDir)); err == nil {
				c.Domains = strings.Join(certDomains(leaf), " ")
			}
		}
		certs = append(certs, c)
	}
	// A row that is gone takes its stored pair along, unless another row names
	// one of the files: the private key stayed on the disk and in every backup.
	used := map[string]bool{}
	for _, c := range certs {
		for _, p := range []string{settings.UploadedCertPath(outDir, c.ID), settings.UploadedKeyPath(outDir, c.ID), c.CertPathResolved(outDir), c.KeyPathResolved(outDir)} {
			used[p] = true
		}
	}
	for _, c := range g.Certificates {
		for _, p := range []string{settings.UploadedCertPath(outDir, c.ID), settings.UploadedKeyPath(outDir, c.ID)} {
			if !used[p] {
				files.remove(p)
			}
		}
	}
	g.Certificates = certs
	return g.Validate()
}

// certWithoutFiles names a pasted certificate whose pair is not there, by its
// domains or its place on the tab; "" when each has one.
func certWithoutFiles(g settings.GatewayConfig, outDir string) string {
	for i, c := range g.Certificates {
		if c.ModeResolved() != settings.GatewayTLSUpload {
			continue
		}
		for _, p := range []string{c.CertPathResolved(outDir), c.KeyPathResolved(outDir)} {
			if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
				return cmp.Or(c.Domains, strconv.Itoa(i+1))
			}
		}
	}
	return ""
}

// readLeafFile: the leaf of a certificate file, when the admin can see it.
func readLeafFile(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator's own certificate path, validated as an absolute nginx token
	if err != nil {
		return nil, err
	}
	return parseLeafCert(string(b))
}

// certDomains: the names a certificate is for -- its SANs, or the common
// name when it has none (old-style certificates).
func certDomains(c *x509.Certificate) []string {
	var out []string
	for _, n := range c.DNSNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !strings.ContainsAny(n, " ;{}\"'$#\\") {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		if cn := strings.ToLower(strings.TrimSpace(c.Subject.CommonName)); cn != "" && strings.Trim(cn, "abcdefghijklmnopqrstuvwxyz0123456789.-*") == "" {
			out = append(out, cn)
		}
	}
	return out
}

// storeUploadedCert validates a pasted pair and keeps it as the entry's
// files, key readable by the daemon only.  Returns the leaf.
func storeUploadedCert(files *heldFiles, outDir, id, certPEM, chainPEM, keyPEM string) (*x509.Certificate, error) {
	full := certPEM + "\n"
	if chainPEM != "" {
		full += chainPEM + "\n"
	}
	leaf, err := parseLeafCert(full)
	if err != nil {
		return nil, err
	}
	if _, err := tls.X509KeyPair([]byte(full), []byte(keyPEM+"\n")); err != nil {
		return nil, fmt.Errorf("certificate: the private key does not match the certificate, or is not a PEM key (%v)", err)
	}
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate: expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("certificate: mkdir %s: %w", outDir, err)
	}
	if err := files.write(settings.UploadedKeyPath(outDir, id), []byte(keyPEM+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("certificate: store key: %w", err)
	}
	if err := files.write(settings.UploadedCertPath(outDir, id), []byte(full), 0o644); err != nil {
		return nil, fmt.Errorf("certificate: store certificate: %w", err)
	}
	return leaf, nil
}

func parseLeafCert(bundle string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(bundle))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate: not a PEM certificate (expected a -----BEGIN CERTIFICATE----- block)")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certificate: %v", err)
	}
	return c, nil
}

// gatewayCertView: what the gateway's :443 serves for a name, read off the
// wire -- the truth, whatever the settings say.
type gatewayCertView struct {
	Checked   bool
	OK        bool
	Err       string
	Subject   string
	Issuer    string
	NotAfter  string
	DaysLeft  int
	NameMatch bool
	Names     string
}

func gatewayCertStatus(addr, serverName string) gatewayCertView {
	v := gatewayCertView{Checked: true}
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec // the probe shows whatever :443 serves, self-signed included; verification is the browser's job
	})
	if err != nil {
		v.Err = err.Error()
		return v
	}
	defer func() { _ = conn.Close() }()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		v.Err = "no certificate presented"
		return v
	}
	c := certs[0]
	v.OK = true
	v.Subject = dnLabel(c.Subject)
	v.Issuer = dnLabel(c.Issuer)
	v.NotAfter = c.NotAfter.UTC().Format("2006-01-02")
	v.DaysLeft = int(time.Until(c.NotAfter).Hours() / 24)
	v.Names = strings.Join(c.DNSNames, ", ")
	if serverName != "" {
		v.NameMatch = c.VerifyHostname(serverName) == nil
	}
	return v
}

// gatewayAddr: where the admin reaches the gateway's :443 (compose: the
// nginx service).
func gatewayAddr() string {
	if a := strings.TrimSpace(os.Getenv("UNMASK_GATEWAY_ADDR")); a != "" {
		return a
	}
	return "nginx:443"
}

// gatewayCertEntryView: one certificate entry of the tab.
type gatewayCertEntryView struct {
	Index    int
	C        settings.GatewayCertificate
	Default  bool // the first: served to any hostname no certificate names
	Cert     gatewayCertView
	Uploaded map[string]any
	// FileReadable: files mode and the admin can read the certificate, so
	// FileSANs are its names and no domains need typing.
	FileReadable bool
	FileSANs     string
	// FileDenied: the file is there but the daemon (user unmask) may not
	// read it -- a 0600 certificate; nginx reads as root and never notices.
	FileDenied bool
}

// gatewayCertViews builds the entries; probe = dial :443 per certificate
// with its first domain as SNI (the default without one), only when the tab
// is open.
func gatewayCertViews(g settings.GatewayConfig, outDir string, probe bool) []gatewayCertEntryView {
	g.Normalize()
	var out []gatewayCertEntryView
	for i, c := range g.Certificates {
		row := gatewayCertEntryView{Index: i + 1, C: c, Default: i == 0}
		subj, iss, exp, ok := uploadedCertInfo(outDir, c.ID)
		row.Uploaded = map[string]any{"OK": ok, "Subject": subj, "Issuer": iss, "NotAfter": exp}
		if c.ModeResolved() == settings.GatewayTLSFiles {
			leaf, err := readLeafFile(c.CertPathResolved(outDir))
			switch {
			case err == nil:
				row.FileReadable = true
				row.FileSANs = strings.Join(certDomains(leaf), " ")
			case errors.Is(err, fs.ErrPermission):
				row.FileDenied = true
			}
		}
		if probe && !g.TLSInFront() {
			row.Cert = gatewayCertStatus(gatewayAddr(), c.FirstDomain())
		}
		out = append(out, row)
	}
	return out
}

func uploadedCertInfo(outDir, id string) (subject, issuer, notAfter string, ok bool) {
	b, err := os.ReadFile(settings.UploadedCertPath(outDir, id))
	if err != nil {
		return "", "", "", false
	}
	c, err := parseLeafCert(string(b))
	if err != nil {
		return "", "", "", false
	}
	return dnLabel(c.Subject), dnLabel(c.Issuer), c.NotAfter.UTC().Format("2006-01-02"), true
}

// GatewayNginxStatus reads what the nginx container reported about itself
// (its gateway-includes.sh writes key=value lines into the shared
// /run/unmask): which upstream / trusted proxies its environment carries,
// so the tab can say what an empty field falls back to, and under "refused"
// what nginx has against the rendered configuration, while it does not take
// it.
func GatewayNginxStatus() map[string]string {
	path := strings.TrimSpace(os.Getenv("UNMASK_GATEWAY_STATUS"))
	if path == "" {
		path = "/run/unmask/gateway-nginx.status"
	}
	b, err := os.ReadFile(path) //nolint:gosec // a fixed path in the daemon's own run directory
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

// gatewayHostnamesText: the custom list, one per line.
func gatewayHostnamesText(g settings.GatewayConfig) string {
	g.Normalize()
	return strings.Join(g.HostnameList(), "\n")
}

// gatewayRefusedNames: what the gateway has been asked for and refused, less
// what its list has now -- a name added since, and the first name of the list,
// which is what nginx logs for a request that names no host.  The most often
// asked for, ten at most.
func gatewayRefusedNames(g settings.GatewayConfig, refused []nginxlog.RefusedName) []nginxlog.RefusedName {
	g.Normalize()
	if g.HostnamesAll() {
		return nil
	}
	listed := nginxconf.GatewayHostMatcher(g.HostnameList())
	var out []nginxlog.RefusedName
	for _, n := range refused {
		if len(out) == 10 {
			break
		}
		if !listed(n.Host) {
			out = append(out, n)
		}
	}
	return out
}

// nginxOutDir: where the admin renders, and where uploaded pairs live.
func nginxOutDir(s settings.Settings) string {
	if s.Nginx.OutputDir != "" {
		return s.Nginx.OutputDir
	}
	return settings.DefaultOutputDir
}

// dnLabel names a certificate party the way an operator reads it: the common
// name, with the organization when it adds something ("R11 (Let's Encrypt)",
// "Sectigo RSA Domain Validation Secure Server CA (Sectigo Limited)").  A
// name without a common name falls back to the organization alone.
func dnLabel(n pkix.Name) string {
	org := ""
	if len(n.Organization) > 0 {
		org = strings.TrimSpace(n.Organization[0])
	}
	cn := strings.TrimSpace(n.CommonName)
	switch {
	case cn == "":
		return org
	case org == "" || org == cn:
		return cn
	default:
		return cn + " (" + org + ")"
	}
}
