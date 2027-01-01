//go:build linux

package reverseproxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nuomiiiii/lite-agent/protection"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func makeTestCertPair(t *testing.T, domain string, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	return makeTestCertPairSANs(t, notAfter, domain)
}

func makeTestCertPairSANs(t *testing.T, notAfter time.Time, sans ...string) ([]byte, []byte) {
	t.Helper()
	if len(sans) == 0 {
		t.Fatal("at least one SAN required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sans[0]},
		DNSNames:     append([]string(nil), sans...),
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func newIsolatedManager(t *testing.T) (*Manager, string, map[string]struct{ crt, key []byte }) {
	t.Helper()
	root := t.TempDir()
	certs := map[string]struct{ crt, key []byte }{}
	m := NewManager(Options{
		StatePath:          filepath.Join(root, "state", "reverse-proxy-state.json"),
		CertExportDir:      filepath.Join(root, "certs"),
		LogDir:             filepath.Join(root, "logs"),
		CaddyfilePath:      filepath.Join(root, "caddy", "Caddyfile"),
		CaddyCommonPath:    filepath.Join(root, "caddy", "lite-plus-proxy.caddy"),
		CaddySitesDir:      filepath.Join(root, "caddy", "lite-plus-sites"),
		NginxConfDDir:      filepath.Join(root, "nginx", "conf.d"),
		NginxSnippetsDir:   filepath.Join(root, "nginx", "snippets"),
		NginxMainConf:      filepath.Join(root, "nginx", "nginx.conf"),
		NginxLogrotatePath: filepath.Join(root, "logrotate.d", "lite-plus-proxy-nginx"),
		Privileged:         func() bool { return true },
		IPv6Supported:      func() bool { return true },
		ReloadPollInterval: 5 * time.Millisecond,
		CertReader: func(certKey string) ([]byte, []byte, error) {
			pair, ok := certs[certKey]
			if !ok {
				return nil, nil, os.ErrNotExist
			}
			return pair.crt, pair.key, nil
		},
		ChownKey: func(string, string) {},
		ChownDir: func(string, bool) {},
	})
	return m, root, certs
}

func TestInstallIdempotentAndDisabledNodeUntouched(t *testing.T) {
	m, _, _ := newIsolatedManager(t)
	var cmds []string
	installed := map[string]bool{"caddy": true, "apt-get": true, "systemctl": true}
	m.opts.LookPath = func(name string) (string, bool) {
		if installed[name] {
			return "/usr/bin/" + name, true
		}
		return "", false
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if name == "apt-get" && len(args) > 0 && args[0] == "install" {
			installed["nginx"] = true
		}
		if name == "caddy" {
			return "v2.8.4", nil
		}
		if name == "nginx" {
			return "nginx version: nginx/1.26.0", nil
		}
		return "inactive", nil
	}

	// Already installed Caddy: skip package manager.
	res := m.Install(v2.ReverseProxyEngineCaddy)
	if res.Status != v2.ReverseProxyStatusOK || !res.Installed || !res.SkippedInstall {
		t.Fatalf("already-installed caddy result = %+v", res)
	}
	for _, c := range cmds {
		if strings.HasPrefix(c, "apt-get") {
			t.Fatalf("apt-get must not run when caddy is already installed, ran: %v", cmds)
		}
	}

	// Missing Nginx: install once via apt-get.
	cmds = nil
	res = m.Install(v2.ReverseProxyEngineNginx)
	if res.Status != v2.ReverseProxyStatusOK || !res.Installed || res.SkippedInstall {
		t.Fatalf("missing nginx result = %+v", res)
	}
	installCount := 0
	for _, c := range cmds {
		if strings.HasPrefix(c, "apt-get install") && strings.Contains(c, "nginx") {
			installCount++
		}
	}
	if installCount != 1 {
		t.Fatalf("expected 1 apt-get install nginx, got %d (%v)", installCount, cmds)
	}

	// Disabled node Apply must not trigger install or service start/reload.
	cmds = nil
	installed["nginx"] = false
	res = m.Apply(v2.ReverseProxyConfig{Enabled: false, Engine: ""})
	if res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("disabled apply = %+v", res)
	}
	for _, c := range cmds {
		if strings.HasPrefix(c, "apt-get") || strings.HasPrefix(c, "systemctl enable") || strings.HasPrefix(c, "systemctl start") || strings.HasPrefix(c, "systemctl reload") {
			t.Fatalf("disabled node must not install/start/reload, ran: %v", cmds)
		}
	}
}

func TestCaddyDirsGetGroupAccess(t *testing.T) {
	m, _, _ := newIsolatedManager(t)
	var chowns []string
	m.opts.ChownDir = func(p string, groupWrite bool) {
		chowns = append(chowns, fmt.Sprintf("%s=%v", p, groupWrite))
	}
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, name == v2.ReverseProxyEngineCaddy || name == "systemctl"
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, _ string, _ ...string) (string, error) {
		return "inactive", nil
	}

	res := m.Install(v2.ReverseProxyEngineCaddy)
	if res.Status != v2.ReverseProxyStatusOK || !res.SkippedInstall {
		t.Fatalf("already-installed caddy result = %+v", res)
	}
	want := []string{
		fmt.Sprintf("%s=false", filepath.Dir(m.opts.CertExportDir)),
		fmt.Sprintf("%s=false", m.opts.CertExportDir),
		fmt.Sprintf("%s=true", m.opts.LogDir),
	}
	if !slices.Equal(chowns, want) {
		t.Fatalf("chown calls = %v, want %v", chowns, want)
	}

	// nginx reads certs as root and never needs group access: no chown calls.
	chowns = nil
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, name == v2.ReverseProxyEngineNginx || name == "systemctl"
	}
	res = m.Install(v2.ReverseProxyEngineNginx)
	if res.Status != v2.ReverseProxyStatusOK || !res.SkippedInstall {
		t.Fatalf("already-installed nginx result = %+v", res)
	}
	if len(chowns) != 0 {
		t.Fatalf("nginx must not chown dirs, got %v", chowns)
	}
}

func TestInstallCaddyAddsOfficialAptRepoWhenDistroMissing(t *testing.T) {
	m, _, _ := newIsolatedManager(t)
	var cmds []string
	installed := map[string]bool{"apt-get": true, "bash": true, "systemctl": true}
	caddyInApt := false
	m.opts.LookPath = func(name string) (string, bool) {
		if installed[name] {
			return "/usr/bin/" + name, true
		}
		return "", false
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if name == "apt-get" && slices.Contains(args, "-s") {
			if caddyInApt {
				return "", nil
			}
			return "", errors.New("E: Unable to locate package caddy")
		}
		if name == "apt-get" && slices.Contains(args, "install") && slices.Contains(args, "caddy") {
			installed[v2.ReverseProxyEngineCaddy] = true
			caddyInApt = true
		}
		return "", nil
	}

	res := m.Install(v2.ReverseProxyEngineCaddy)
	if res.Status != v2.ReverseProxyStatusOK || !res.Installed || res.SkippedInstall {
		t.Fatalf("caddy install = %+v", res)
	}
	joined := strings.Join(cmds, "\n")
	for _, want := range []string{
		"dl.cloudsmith.io/public/caddy/stable/gpg.key",
		"/etc/apt/sources.list.d/caddy-stable.list",
		"force-confold curl gnupg",
		"force-confold caddy",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in install plan:\n%s", want, joined)
		}
	}
	iPre := strings.Index(joined, "force-confold curl gnupg")
	iRepo := strings.Index(joined, "bash -c")
	iInstall := strings.Index(joined, "force-confold caddy")
	if !(iPre >= 0 && iRepo > iPre && iInstall > iRepo) {
		t.Fatalf("repo steps out of order:\n%s", joined)
	}
	if got := strings.Count(joined, "apt-get update -y"); got != 2 {
		t.Fatalf("expected 2 apt-get updates (before and after repo add), got %d:\n%s", got, joined)
	}

	// With the package already reachable, the plan must skip repo setup.
	cmds = nil
	installed[v2.ReverseProxyEngineCaddy] = false
	res = m.Install(v2.ReverseProxyEngineCaddy)
	if res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("second caddy install = %+v", res)
	}
	joined = strings.Join(cmds, "\n")
	if strings.Contains(joined, "cloudsmith") || strings.Contains(joined, "bash -c") {
		t.Fatalf("repo steps must not run when caddy is already in apt:\n%s", joined)
	}
}

func TestCaddyImportsIdempotentAndRollbackOnValidateOrReloadFailure(t *testing.T) {
	m, root, certs := newIsolatedManager(t)
	if err := os.MkdirAll(filepath.Dir(m.opts.CaddyfilePath), 0o755); err != nil {
		t.Fatal(err)
	}
	userCaddy := "existing.example.net {\n\trespond \"ok\"\n}\n"
	if err := os.WriteFile(m.opts.CaddyfilePath, []byte(userCaddy), 0o644); err != nil {
		t.Fatal(err)
	}
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}

	failValidate := false
	failReload := false
	reloads := 0
	m.opts.LookPath = func(name string) (string, bool) { return "/usr/bin/" + name, name == "caddy" || name == "systemctl" }
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			if failValidate {
				return "Error: bad config", errors.New("exit 1")
			}
			return "Valid configuration", nil
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "reload" {
			reloads++
			if failReload {
				failReload = false
				return "reload error", errors.New("exit 1")
			}
			return "", nil
		}
		return "", nil
	}

	cfg := v2.ReverseProxyConfig{
		Revision: 1,
		Enabled:  true,
		Engine:   v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8080",
			ListenPort: 443, RedirectHTTP: true, CertKey: "example.com",
		}},
	}
	res := m.Apply(cfg)
	if res.Status != v2.ReverseProxyStatusOK || len(res.SiteStatuses) != 1 || res.SiteStatuses[0].Status != v2.ReverseProxySiteActive {
		t.Fatalf("caddy apply failed: %+v", res)
	}
	caddyfileBytes, _ := os.ReadFile(m.opts.CaddyfilePath)
	caddyfile := string(caddyfileBytes)
	commonPos := strings.Index(caddyfile, "import "+m.opts.CaddyCommonPath)
	sitesPos := strings.Index(caddyfile, "import "+filepath.Join(m.opts.CaddySitesDir, "*.caddy"))
	if !strings.Contains(caddyfile, "existing.example.net") || commonPos < 0 || sitesPos < 0 || commonPos >= sitesPos {
		t.Fatalf("unexpected Caddyfile:\n%s", caddyfile)
	}
	siteBytes, _ := os.ReadFile(m.caddySitePath("app.example.com"))
	if !strings.Contains(string(siteBytes), "http://app.example.com") || !strings.Contains(string(siteBytes), "reverse_proxy 127.0.0.1:8080") {
		t.Fatalf("unexpected caddy site:\n%s", string(siteBytes))
	}
	// Apply again: Caddyfile imports stay idempotent (single occurrence each).
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("second caddy apply failed: %+v", res)
	}
	caddyfileBytes2, _ := os.ReadFile(m.opts.CaddyfilePath)
	if strings.Count(string(caddyfileBytes2), "import "+m.opts.CaddyCommonPath) != 1 {
		t.Fatalf("duplicate common import:\n%s", string(caddyfileBytes2))
	}

	// Validate failure rolls back new site and restores old upstream.
	failValidate = true
	badCfg := cfg
	badCfg.Sites = []v2.ReverseProxySite{{
		ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:9999",
		ListenPort: 443, RedirectHTTP: true, CertKey: "example.com",
	}}
	if res := m.Apply(badCfg); res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("expected validate error, got %+v", res)
	}
	afterRollback, _ := os.ReadFile(filepath.Join(root, "caddy", "lite-plus-sites", "app.example.com.caddy"))
	if !strings.Contains(string(afterRollback), "127.0.0.1:8080") {
		t.Fatalf("caddy site not rolled back:\n%s", string(afterRollback))
	}

	// Reload failure rolls back and triggers a rollback reload.
	failValidate = false
	failReload = true
	reloadsBefore := reloads
	reloadRes := m.Apply(badCfg)
	if reloadRes.Status != v2.ReverseProxyStatusError {
		t.Fatalf("expected reload error, got %+v", reloadRes)
	}
	if len(reloadRes.SiteStatuses) != 1 || reloadRes.SiteStatuses[0].Status != v2.ReverseProxySiteError {
		t.Fatalf("site must not claim active after a failed reload: %+v", reloadRes.SiteStatuses)
	}
	if reloads-reloadsBefore < 2 {
		t.Fatalf("expected failed reload + rollback reload, reloads delta=%d", reloads-reloadsBefore)
	}
	afterRollback2, _ := os.ReadFile(filepath.Join(root, "caddy", "lite-plus-sites", "app.example.com.caddy"))
	if !strings.Contains(string(afterRollback2), "127.0.0.1:8080") {
		t.Fatalf("caddy site not rolled back after reload failure:\n%s", string(afterRollback2))
	}
}

func TestNginxRenderValidationReloadConfirmAndRollback(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPairSANs(t, time.Now().UTC().Add(30*24*time.Hour), "web.example.com", "cdn.example.com")
	certs["web.example.com"] = struct{ crt, key []byte }{crt, key}

	missingInclude := false
	failSyntax := false
	workerChanged := true
	pgrepCalls := 0
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, slices.Contains([]string{"nginx", "systemctl", "pgrep"}, name)
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		switch {
		case name == "systemctl" && len(args) == 2 && args[0] == "is-active":
			return "active", nil
		case name == "systemctl" && len(args) == 5 && args[0] == "show":
			return "1234", nil
		case name == "pgrep":
			pgrepCalls++
			if !workerChanged || pgrepCalls%2 == 1 {
				return "2001\n2002\n", nil
			}
			return "3001\n3002\n", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-t":
			if failSyntax {
				return "nginx: configuration file test failed", errors.New("exit 1")
			}
			return "syntax is ok", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-T":
			if missingInclude {
				return "# configuration file /etc/nginx/nginx.conf:\n", nil
			}
			return fmt.Sprintf("# configuration file %s:\n# configuration file %s:\n",
				m.nginxSitePath("web.example.com"), m.nginxSitePath("cdn.example.com")), nil
		default:
			return "", nil
		}
	}

	cfg := v2.ReverseProxyConfig{
		Revision: 1,
		Enabled:  true,
		Engine:   v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{
			{ID: "direct", Enabled: true, Domain: "web.example.com", Upstream: "127.0.0.1:3000", ListenPort: 443, RedirectHTTP: true, DeployMode: v2.ReverseProxyDeployDirect, CertKey: "web.example.com"},
			{ID: "proxy", Enabled: true, Domain: "cdn.example.com", Upstream: "127.0.0.1:3001", ListenPort: 8443, DeployMode: v2.ReverseProxyDeployProxy, CertKey: "web.example.com"},
		},
	}
	res := m.Apply(cfg)
	if res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("nginx apply failed: %+v", res)
	}
	directConf, _ := os.ReadFile(m.nginxSitePath("web.example.com"))
	proxyConf, _ := os.ReadFile(m.nginxSitePath("cdn.example.com"))
	for _, want := range []string{
		"listen 443 ssl http2;",
		"listen [::]:443 ssl http2;",
		"proxy_buffering off;",
		"proxy_read_timeout 1h;",
		"if ($host != web.example.com)",
		`if ($ssl_server_name !~* ^web\.example\.com$)`,
		"return 404;",
	} {
		if !strings.Contains(string(directConf), want) {
			t.Fatalf("direct nginx conf missing %q:\n%s", want, string(directConf))
		}
	}
	if strings.Contains(string(directConf), "lite-plus-cloudflare.conf") {
		t.Fatalf("direct site must not include CF snippet:\n%s", string(directConf))
	}
	if !strings.Contains(string(proxyConf), "lite-plus-cloudflare.conf") || strings.Contains(string(proxyConf), "listen 80;") {
		t.Fatalf("proxy site config mismatch:\n%s", string(proxyConf))
	}

	// nginx -t failure rolls back.
	failSyntax = true
	bad := cfg
	bad.Sites = []v2.ReverseProxySite{{ID: "direct", Enabled: true, Domain: "web.example.com", Upstream: "127.0.0.1:4444", ListenPort: 443, CertKey: "web.example.com"}}
	if res := m.Apply(bad); res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("expected nginx -t error, got %+v", res)
	}
	restored, _ := os.ReadFile(m.nginxSitePath("web.example.com"))
	if !strings.Contains(string(restored), "127.0.0.1:3000") {
		t.Fatalf("nginx conf not rolled back on -t failure:\n%s", string(restored))
	}

	// nginx -T missing include rolls back.
	failSyntax = false
	missingInclude = true
	if res := m.Apply(bad); res.Status != v2.ReverseProxyStatusError || !strings.Contains(res.Error, "未被 Nginx 主配置加载") {
		t.Fatalf("expected missing include error, got %+v", res)
	}

	// Unchanged worker PID fails reload confirmation and rolls back.
	missingInclude = false
	workerChanged = false
	if res := m.Apply(bad); res.Status != v2.ReverseProxyStatusError || !strings.Contains(res.Error, "worker") {
		t.Fatalf("expected reload confirm error, got %+v", res)
	}
}

func TestWaitingCertIsolationAndHotReload(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt1, key1 := makeTestCertPair(t, "ready.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["ready.example.com"] = struct{ crt, key []byte }{crt1, key1}

	reloads := 0
	m.opts.LookPath = func(name string) (string, bool) { return "/usr/bin/" + name, name == "caddy" || name == "systemctl" }
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && args[0] == "is-active" {
			return "active", nil
		}
		if name == "systemctl" && args[0] == "reload" {
			reloads++
		}
		return "", nil
	}

	cfg := v2.ReverseProxyConfig{
		Revision: 1,
		Enabled:  true,
		Engine:   v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{
			{ID: "s1", Enabled: true, Domain: "ready.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "ready.example.com"},
			{ID: "s2", Enabled: true, Domain: "wait.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "wait.example.com"},
		},
	}
	res := m.Apply(cfg)
	if res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("apply with waiting site failed: %+v", res)
	}
	if res.SiteStatuses[0].Status != v2.ReverseProxySiteActive || res.SiteStatuses[1].Status != v2.ReverseProxySiteWaitingCert {
		t.Fatalf("site statuses = %+v", res.SiteStatuses)
	}
	if _, err := os.Stat(m.caddySitePath("ready.example.com")); err != nil {
		t.Fatalf("ready site must be written: %v", err)
	}
	if _, err := os.Stat(m.caddySitePath("wait.example.com")); !os.IsNotExist(err) {
		t.Fatalf("waiting site must not be written")
	}

	// Unrelated cert update is ignored.
	if _, triggered := m.OnCertUpdated("other.example.com"); triggered {
		t.Fatal("unrelated cert update must not trigger reload")
	}

	// Delivering the missing cert brings the waiting site online automatically.
	crt2, key2 := makeTestCertPair(t, "wait.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["wait.example.com"] = struct{ crt, key []byte }{crt2, key2}
	reloaded, triggered := m.OnCertUpdated("wait.example.com")
	if !triggered || reloaded.Kind != v2.ReverseProxyKindCertReload || reloaded.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("OnCertUpdated = (%+v, %v)", reloaded, triggered)
	}
	if reloaded.SiteStatuses[1].Status != v2.ReverseProxySiteActive {
		t.Fatalf("expected wait.example.com active after cert update, got %+v", reloaded.SiteStatuses)
	}
	if reloads < 2 {
		t.Fatalf("expected reload after cert update, got %d", reloads)
	}
}

func TestRenderedLogFormatsMatchProtectionParser(t *testing.T) {
	caddyLine := `{"ts":1735689600.123,"status":404,"request":{"remote_ip":"198.51.100.9","client_ip":"203.0.113.5","method":"GET","uri":"/.env?foo=bar","proto":"HTTP/2.0","host":"app.example.com"}}`
	rec, err := protection.ParseLine(v2.ProtectionLogCaddyJSON, caddyLine)
	if err != nil {
		t.Fatalf("parse caddy_json failed: %v", err)
	}
	if rec.IP != "203.0.113.5" || rec.PeerAddr != "198.51.100.9" || rec.Host != "app.example.com" || rec.Path != "/.env" || rec.Status != 404 {
		t.Fatalf("unexpected caddy record: %+v", rec)
	}

	nginxCommon, err := RenderNginxCommon("/var/log/lite-plus-proxy/nginx-access.json", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"ts":$msec`, `"remote_addr":"$remote_addr"`, `"server_addr":"$server_addr"`, `"server_port":$server_port`, `"host":"$host"`, `"method":"$request_method"`, `"uri":"$request_uri"`, `"protocol":"$server_protocol"`, `"status":$status`, `"peer_addr":"$realip_remote_addr"`} {
		if !strings.Contains(nginxCommon, field) {
			t.Fatalf("nginx log_format missing %s:\n%s", field, nginxCommon)
		}
	}
	nginxLine := `{"ts":1735689600.456,"remote_addr":"203.0.113.8","server_addr":"192.0.2.1","server_port":443,"host":"web.example.com","method":"GET","uri":"/.git/config","protocol":"HTTP/2.0","status":404,"peer_addr":"173.245.48.10"}`
	nrec, err := protection.ParseLine(v2.ProtectionLogNginxJSON, nginxLine)
	if err != nil {
		t.Fatalf("parse nginx_json failed: %v", err)
	}
	if nrec.IP != "203.0.113.8" || nrec.DestAddr != "192.0.2.1" || nrec.ServerPort != 443 || nrec.Host != "web.example.com" || nrec.Path != "/.git/config" || nrec.Status != 404 || nrec.PeerAddr != "173.245.48.10" {
		t.Fatalf("unexpected nginx record: %+v", nrec)
	}
}

func applyRunCmdStub(m *Manager, validateFail *bool) {
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, name == v2.ReverseProxyEngineCaddy || name == "systemctl"
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			if validateFail != nil && *validateFail {
				return "Error: bad config", errors.New("exit 1")
			}
			return "Valid configuration", nil
		}
		return "", nil
	}
}

func TestApplyRejectsStaleRevision(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	applyRunCmdStub(m, nil)
	site := v2.ReverseProxySite{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"}
	rev2 := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{site}}
	if res := m.Apply(rev2); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("rev2 apply failed: %+v", res)
	}
	older := rev2
	older.Revision = 1
	older.Sites = []v2.ReverseProxySite{{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:9999", ListenPort: 443, CertKey: "example.com"}}
	res := m.Apply(older)
	if res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("stale apply must be acknowledged ok, got %+v", res)
	}
	if res.Revision != 2 {
		t.Fatalf("stale apply must report the current revision, got %d", res.Revision)
	}
	content, err := os.ReadFile(m.caddySitePath("app.example.com"))
	if err != nil || !strings.Contains(string(content), "127.0.0.1:8001") {
		t.Fatalf("stale apply must not touch site files: %v %s", err, string(content))
	}
	if st := m.loadState(); st.Config.Revision != 2 {
		t.Fatalf("persisted revision regressed: %+v", st.Config)
	}
}

func TestCaddyLogFilePreparedAndCaddyfileModePreserved(t *testing.T) {
	m, root, certs := newIsolatedManager(t)
	var prepared []string
	m.opts.PrepareLogFile = func(p string) { prepared = append(prepared, p) }
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	caddyfile := filepath.Join(root, "preexisting", "Caddyfile")
	m.opts.CaddyfilePath = caddyfile
	if err := os.MkdirAll(filepath.Dir(caddyfile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caddyfile, []byte("existing.example.net {\n\treverse_proxy 127.0.0.1:1\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	applyRunCmdStub(m, nil)
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	res := m.Apply(cfg)
	if res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("apply failed: %+v", res)
	}
	if len(prepared) != 1 || prepared[0] != m.caddyAccessLog() {
		t.Fatalf("caddy access log must be prepared with caddy ownership before validate: %v", prepared)
	}
	fi, err := os.Stat(caddyfile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("pre-existing Caddyfile mode expanded: %o", fi.Mode().Perm())
	}
}

func TestDisableClearFailureIsReported(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	reloadOK := true
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, name == v2.ReverseProxyEngineCaddy || name == "systemctl"
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			return "Valid configuration", nil
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "reload" {
			if !reloadOK {
				return "reload error", errors.New("exit 1")
			}
			return "", nil
		}
		return "", nil
	}
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial apply failed: %+v", res)
	}
	reloadOK = false
	dis := cfg
	dis.Revision = 2
	dis.Enabled = false
	res := m.Apply(dis)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("disable with failed clear must not report ok: %+v", res)
	}
	if res.Error == "" {
		t.Fatal("disable failure must explain the risk")
	}
	if st := m.loadState(); st.Config.Enabled {
		t.Fatal("desired disabled state must still persist for retry")
	}
}

func TestEngineSwitchValidatesBeforeClearingOld(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	failNginxSyntax := false
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, slices.Contains([]string{v2.ReverseProxyEngineCaddy, v2.ReverseProxyEngineNginx, "systemctl", "pgrep"}, name)
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		switch {
		case name == "systemctl" && len(args) == 2 && args[0] == "is-active":
			if args[1] == v2.ReverseProxyEngineCaddy {
				return "active", nil
			}
			return "inactive", nil
		case name == "caddy" && len(args) > 0 && args[0] == "validate":
			return "Valid configuration", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-t":
			if failNginxSyntax {
				return "nginx: configuration file test failed", errors.New("exit 1")
			}
			return "syntax is ok", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-T":
			return fmt.Sprintf("# configuration file %s:\n", m.nginxSitePath("app.example.com")), nil
		default:
			return "", nil
		}
	}
	caddyCfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "app.example.com"},
	}}
	if res := m.Apply(caddyCfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("caddy apply failed: %+v", res)
	}
	// A switch whose new engine fails validation must leave the old engine intact.
	failNginxSyntax = true
	switchCfg := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineNginx, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "app.example.com"},
	}}
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("switch with bad nginx config must fail: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must survive a failed switch: %v", err)
	}
	if _, err := os.Stat(m.nginxSitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("failed switch must not leave the new site file: %v", err)
	}
	// A valid switch clears the old engine and activates the new one.
	failNginxSyntax = false
	res = m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("valid switch failed: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("old engine sites must be cleared after a successful switch: %v", err)
	}
	if _, err := os.Stat(m.nginxSitePath("app.example.com")); err != nil {
		t.Fatalf("new site file missing after switch: %v", err)
	}
	if st := m.loadState(); st.ActiveEngine != v2.ReverseProxyEngineNginx {
		t.Fatalf("active engine not switched: %+v", st)
	}
}

func TestExportedCertMustCoverDomainAndBeUnexpired(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crtOther, keyOther := makeTestCertPair(t, "other.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["other.example.com"] = struct{ crt, key []byte }{crtOther, keyOther}
	crtOld, keyOld := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(-24*time.Hour))
	certs["expired"] = struct{ crt, key []byte }{crtOld, keyOld}
	applyRunCmdStub(m, nil)
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "other.example.com"},
		{ID: "s2", Enabled: true, Domain: "live.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "expired"},
	}}
	res := m.Apply(cfg)
	if len(res.SiteStatuses) != 2 {
		t.Fatalf("expected two site statuses: %+v", res)
	}
	if res.SiteStatuses[0].Status != v2.ReverseProxySiteError || !strings.Contains(res.SiteStatuses[0].Error, "不覆盖") {
		t.Fatalf("uncovered cert must fail the site: %+v", res.SiteStatuses[0])
	}
	if res.SiteStatuses[1].Status != v2.ReverseProxySiteError || !strings.Contains(res.SiteStatuses[1].Error, "过期") {
		t.Fatalf("expired cert must fail the site: %+v", res.SiteStatuses[1])
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("site with invalid cert must not be rendered: %v", err)
	}
}

func TestCertFilesRollBackWithFailedApply(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crtA, keyA := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crtA, keyA}
	failValidate := false
	applyRunCmdStub(m, &failValidate)
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial apply failed: %+v", res)
	}
	crtB, keyB := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(60*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crtB, keyB}
	failValidate = true
	cfg2 := cfg
	cfg2.Revision = 2
	cfg2.Sites = []v2.ReverseProxySite{{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:9999", ListenPort: 443, CertKey: "example.com"}}
	res := m.Apply(cfg2)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("expected validate failure: %+v", res)
	}
	if len(res.SiteStatuses) != 1 || res.SiteStatuses[0].Status != v2.ReverseProxySiteError {
		t.Fatalf("site must not claim active after a failed apply: %+v", res.SiteStatuses)
	}
	crtPath, keyPath := m.certPaths("example.com")
	gotCrt, err := os.ReadFile(crtPath)
	if err != nil || !bytes.Equal(gotCrt, crtA) {
		t.Fatalf("cert file must roll back to previously served material: %v", err)
	}
	gotKey, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(gotKey, keyA) {
		t.Fatalf("key file must roll back to previously served material: %v", err)
	}
	site, err := os.ReadFile(m.caddySitePath("app.example.com"))
	if err != nil || !strings.Contains(string(site), "127.0.0.1:8001") {
		t.Fatalf("site file must keep the last working config: %v %s", err, string(site))
	}
}
