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
	reloads := 0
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
			reloads++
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
	sitePath := m.caddySitePath("app.example.com")
	reloadOK = false
	reloads = 0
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
	if len(res.SiteStatuses) != 1 || res.SiteStatuses[0].Status != v2.ReverseProxySiteError {
		t.Fatalf("failed disable must mark sites error, got %+v", res.SiteStatuses)
	}
	if _, err := os.Stat(sitePath); err != nil {
		t.Fatalf("failed disable must restore old site file: %v", err)
	}
	if st := m.loadState(); !st.Config.Enabled || st.Config.Revision != 1 {
		t.Fatalf("failed disable must not advance persisted state: %+v", st.Config)
	}
	// Retry while reload still fails must still attempt reload and report error.
	retry := m.Apply(dis)
	if retry.Status != v2.ReverseProxyStatusError || reloads < 2 {
		t.Fatalf("retry must still reload and fail: reloads=%d res=%+v", reloads, retry)
	}
	// Once reload works, retry clears the site and saves disabled state.
	reloadOK = true
	okRes := m.Apply(dis)
	if okRes.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("retry after reload recovery must succeed: %+v", okRes)
	}
	if _, err := os.Stat(sitePath); !os.IsNotExist(err) {
		t.Fatalf("site file must be removed after disable succeeds: %v", err)
	}
	if st := m.loadState(); st.Config.Enabled || st.Config.Revision != 2 {
		t.Fatalf("persisted state must advance after disable succeeds: %+v", st.Config)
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

func TestEngineSwitchClearOldFailureRollsBackNewSite(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	failCaddyReload := false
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
		case name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == v2.ReverseProxyEngineCaddy:
			if failCaddyReload {
				return "caddy reload failed", errors.New("exit 1")
			}
			return "", nil
		case name == "caddy" && len(args) > 0 && args[0] == "validate":
			return "Valid configuration", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-t":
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
	failCaddyReload = true
	switchCfg := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineNginx, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "app.example.com"},
	}}
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("switch must fail when old engine reload fails: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must be restored: %v", err)
	}
	for _, p := range []string{m.nginxSitePath("app.example.com"), m.nginxCommonPath(), m.nginxCFSnippetPath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("failed switch must roll back staged nginx file %s: %v", p, err)
		}
	}
	if st := m.loadState(); st.ActiveEngine != v2.ReverseProxyEngineCaddy {
		t.Fatalf("active engine must stay caddy after failed switch: %+v", st)
	}
}

func TestStaleApplyDoesNotConfirmFailedDisable(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	failReload := false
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
		if name == "systemctl" && len(args) == 2 && args[0] == "reload" && failReload {
			return "reload failed", errors.New("exit 1")
		}
		return "", nil
	}
	rev2 := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(rev2); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("rev2 apply failed: %+v", res)
	}
	failReload = true
	rev3 := rev2
	rev3.Revision = 3
	rev3.Enabled = false
	if res := m.Apply(rev3); res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("rev3 disable must fail: %+v", res)
	}
	failReload = false
	res := m.Apply(rev2)
	if res.Revision != 2 || res.Engine != v2.ReverseProxyEngineCaddy {
		t.Fatalf("stale rev2 after failed rev3 must report persisted rev2/caddy, got %+v", res)
	}
}

func TestInvalidRenewedCertPreservesLiveSiteAndReportsError(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	goodCrt, goodKey := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{goodCrt, goodKey}
	applyRunCmdStub(m, nil)
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial apply failed: %+v", res)
	}
	badCrt, badKey := makeTestCertPair(t, "other.example.com", time.Now().UTC().Add(60*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{badCrt, badKey}
	cfg2 := cfg
	cfg2.Revision = 2
	cfg2.Sites = []v2.ReverseProxySite{{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:9001", ListenPort: 443, CertKey: "example.com"}}
	res := m.Apply(cfg2)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("invalid renewed cert must fail apply: %+v", res)
	}
	if len(res.SiteStatuses) != 1 || res.SiteStatuses[0].Status != v2.ReverseProxySiteError || !strings.Contains(res.SiteStatuses[0].Error, "已保留原生效站点与证书") || res.SiteStatuses[0].CertNotAfter == "" {
		t.Fatalf("unexpected site status: %+v", res.SiteStatuses)
	}
	site, err := os.ReadFile(m.caddySitePath("app.example.com"))
	if err != nil || !strings.Contains(string(site), "127.0.0.1:8001") {
		t.Fatalf("live site file must remain intact: %v %s", err, string(site))
	}
	crtPath, keyPath := m.certPaths("example.com")
	if got, err := os.ReadFile(crtPath); err != nil || !bytes.Equal(got, goodCrt) {
		t.Fatalf("live cert must remain intact: %v", err)
	}
	if got, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(got, goodKey) {
		t.Fatalf("live key must remain intact: %v", err)
	}
	if st := m.loadState(); st.Config.Revision != 1 {
		t.Fatalf("persisted revision must not advance on cert error: %+v", st.Config)
	}
}

func TestEngineSwitchInvalidCertPreservesOldSite(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	caddyReloads := 0
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, slices.Contains([]string{v2.ReverseProxyEngineCaddy, v2.ReverseProxyEngineNginx, "systemctl", "pgrep"}, name)
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			if args[1] == v2.ReverseProxyEngineCaddy {
				return "active", nil
			}
			return "inactive", nil
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == v2.ReverseProxyEngineCaddy {
			caddyReloads++
			return "", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			return "Valid configuration", nil
		}
		if name == "nginx" && len(args) == 1 && args[0] == "-t" {
			return "syntax is ok", nil
		}
		if name == "nginx" && len(args) == 1 && args[0] == "-T" {
			return fmt.Sprintf("# configuration file %s:\n", m.nginxSitePath("app.example.com")), nil
		}
		return "", nil
	}
	caddyCfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "app.example.com"},
	}}
	if res := m.Apply(caddyCfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("caddy apply failed: %+v", res)
	}
	caddyReloads = 0
	wrongCrt, wrongKey := makeTestCertPair(t, "other.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{wrongCrt, wrongKey}
	switchCfg := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineNginx, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "app.example.com"},
	}}
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("switch with invalid cert must fail: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must remain intact: %v", err)
	}
	if _, err := os.Stat(m.nginxSitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("new nginx site must not be written: %v", err)
	}
	if caddyReloads != 0 {
		t.Fatalf("old caddy engine must not be cleared on aborted switch, reloads=%d", caddyReloads)
	}
	if st := m.loadState(); st.ActiveEngine != v2.ReverseProxyEngineCaddy || st.Config.Revision != 1 {
		t.Fatalf("state must stay on caddy rev 1: %+v", st)
	}
}

func TestEngineSwitchActivateFailureRestoresKeyModeBeforeOldValidate(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	_, keyPath := m.certPaths("app.example.com")
	switchingNow := false
	failCaddyRecover := false
	nginxStartFailed := false
	var keyModeAtRecoverValidate os.FileMode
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
			if switchingNow && nginxStartFailed {
				if fi, err := os.Stat(keyPath); err == nil {
					keyModeAtRecoverValidate = fi.Mode().Perm()
				}
				if failCaddyRecover {
					return "permission denied", errors.New("exit 1")
				}
			}
			return "Valid configuration", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-t":
			return "syntax is ok", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-T":
			return fmt.Sprintf("# configuration file %s:\n", m.nginxSitePath("app.example.com")), nil
		case name == "systemctl" && len(args) >= 2 && args[len(args)-1] == v2.ReverseProxyEngineNginx:
			nginxStartFailed = true
			return "nginx start failed", errors.New("exit 1")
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
	switchingNow = true
	switchCfg := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineNginx, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "app.example.com"},
	}}
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("switch must fail when nginx fails to start: %+v", res)
	}
	if keyModeAtRecoverValidate != 0o640 {
		t.Fatalf("key mode must be restored to 0640 before caddy validate on rollback, got %o", keyModeAtRecoverValidate)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must be restored: %v", err)
	}
	// When old engine recovery reload fails, error must explicitly say recovery failed (not rolled back).
	nginxStartFailed = false
	failCaddyRecover = true
	res2 := m.Apply(switchCfg)
	if res2.Status != v2.ReverseProxyStatusError || !strings.Contains(res2.Error, "恢复旧引擎 caddy 失败") {
		t.Fatalf("failed old-engine recovery must be reported explicitly: %+v", res2)
	}
	if len(res2.SiteStatuses) != 1 || !strings.Contains(res2.SiteStatuses[0].Error, "恢复失败") {
		t.Fatalf("site status must not claim rollback succeeded: %+v", res2.SiteStatuses)
	}
}

func TestSharedCertRenewalOrderIndependentAndMissingSourceKeepsLiveSite(t *testing.T) {
	oldNotAfter := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	runOrder := func(t *testing.T, sites []v2.ReverseProxySite) (v2.ReverseProxyResultParams, bool, string) {
		t.Helper()
		m, _, certs := newIsolatedManager(t)
		wildCrt, wildKey := makeWildcardCertPair(t, "example.com", oldNotAfter)
		certs["example.com"] = struct{ crt, key []byte }{wildCrt, wildKey}
		applyRunCmdStub(m, nil)
		cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: sites}
		if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
			t.Fatalf("initial apply failed: %+v", res)
		}
		rootOnlyCrt, rootOnlyKey := makeTestCertPair(t, "example.com", time.Now().UTC().Add(60*24*time.Hour))
		certs["example.com"] = struct{ crt, key []byte }{rootOnlyCrt, rootOnlyKey}
		res, ok := m.OnCertUpdated("example.com")
		if !ok || res.Status != v2.ReverseProxyStatusError {
			t.Fatalf("OnCertUpdated must report error: ok=%v res=%+v", ok, res)
		}
		if _, err := os.Stat(m.caddySitePath("example.com")); err != nil {
			t.Fatalf("root site must remain: %v", err)
		}
		if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
			t.Fatalf("sub site must remain: %v", err)
		}
		crtPath, keyPath := m.certPaths("example.com")
		_, coversSub := existingExportedCertValid(crtPath, keyPath, "app.example.com")
		return res, coversSub, oldNotAfter.Format(time.RFC3339)
	}
	rootSite := v2.ReverseProxySite{ID: "root", Enabled: true, Domain: "example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"}
	subSite := v2.ReverseProxySite{ID: "sub", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "example.com"}

	res1, cov1, wantNotAfter := runOrder(t, []v2.ReverseProxySite{rootSite, subSite})
	res2, cov2, _ := runOrder(t, []v2.ReverseProxySite{subSite, rootSite})
	if !cov1 || !cov2 {
		t.Fatalf("exported cert must still cover subdomain in both orders: cov1=%v cov2=%v", cov1, cov2)
	}
	findStatus := func(res v2.ReverseProxyResultParams, id string) v2.ReverseProxySiteStatus {
		for _, s := range res.SiteStatuses {
			if s.ID == id {
				return s
			}
		}
		t.Fatalf("missing site status %s in %+v", id, res.SiteStatuses)
		return v2.ReverseProxySiteStatus{}
	}
	if findStatus(res1, "root").CertNotAfter != wantNotAfter || findStatus(res2, "root").CertNotAfter != wantNotAfter {
		t.Fatalf("root CertNotAfter must match old disk cert %s: res1=%+v res2=%+v", wantNotAfter, res1.SiteStatuses, res2.SiteStatuses)
	}
	if findStatus(res1, "sub").Status != v2.ReverseProxySiteError || findStatus(res2, "sub").Status != v2.ReverseProxySiteError {
		t.Fatalf("sub must report error in both orders: res1=%+v res2=%+v", res1.SiteStatuses, res2.SiteStatuses)
	}

	// Missing source cert on an already-live site keeps the site and reports error (not waiting_cert).
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "live.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["live.example.com"] = struct{ crt, key []byte }{crt, key}
	applyRunCmdStub(m, nil)
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "live.example.com", Upstream: "127.0.0.1:8003", ListenPort: 443, CertKey: "live.example.com"},
	}}
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial apply failed: %+v", res)
	}
	delete(certs, "live.example.com")
	res := m.Apply(cfg)
	if res.Status != v2.ReverseProxyStatusError || len(res.SiteStatuses) != 1 || res.SiteStatuses[0].Status != v2.ReverseProxySiteError {
		t.Fatalf("missing source cert for live site must report error: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("live.example.com")); err != nil {
		t.Fatalf("live site file must remain when source cert temporarily missing: %v", err)
	}
}

func makeWildcardCertPair(t *testing.T, base string, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: base},
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{base, "*." + base},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestPartialApplyAbortsAtomicallyWithoutDriftingPersistedState(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crtA, keyA := makeTestCertPair(t, "a.example.com", time.Now().UTC().Add(30*24*time.Hour))
	badB, badKeyB := makeTestCertPair(t, "other.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["a.example.com"] = struct{ crt, key []byte }{crtA, keyA}
	certs["b.example.com"] = struct{ crt, key []byte }{badB, badKeyB}
	applyRunCmdStub(m, nil)
	rev2 := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "a", Enabled: true, Domain: "a.example.com", Upstream: "127.0.0.1:8080", ListenPort: 443, CertKey: "a.example.com"},
	}}
	if res := m.Apply(rev2); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("rev2 apply failed: %+v", res)
	}
	rev3 := v2.ReverseProxyConfig{Revision: 3, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "a", Enabled: true, Domain: "a.example.com", Upstream: "127.0.0.1:9012", ListenPort: 443, CertKey: "a.example.com"},
		{ID: "b", Enabled: true, Domain: "b.example.com", Upstream: "127.0.0.1:9013", ListenPort: 443, CertKey: "b.example.com"},
	}}
	res := m.Apply(rev3)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("partial bad apply must fail: %+v", res)
	}
	raw, err := os.ReadFile(m.caddySitePath("a.example.com"))
	if err != nil || !strings.Contains(string(raw), "127.0.0.1:8080") {
		t.Fatalf("site A must stay on 8080 after aborted rev3: %v %s", err, string(raw))
	}
	if res.SiteStatuses[0].Status != v2.ReverseProxySiteError {
		t.Fatalf("site A must not report active on aborted rev3: %+v", res.SiteStatuses)
	}
	if st := m.loadState(); st.Config.Revision != 2 {
		t.Fatalf("persisted revision must remain 2: %+v", st.Config)
	}
	reloaded, triggered := m.OnCertUpdated("a.example.com")
	if !triggered || reloaded.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("cert reload on A failed: ok=%v res=%+v", triggered, reloaded)
	}
	raw, _ = os.ReadFile(m.caddySitePath("a.example.com"))
	if !strings.Contains(string(raw), "127.0.0.1:8080") {
		t.Fatalf("site A drifted after cert reload: %s", string(raw))
	}
}

func TestStaleApplyAfterFailedCertReloadReportsFailure(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	failReload := false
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
		if name == "systemctl" && len(args) == 2 && args[0] == "reload" && failReload {
			return "reload failed", errors.New("exit 1")
		}
		return "", nil
	}
	rev2 := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(rev2); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("rev2 apply failed: %+v", res)
	}
	failReload = true
	if res, ok := m.OnCertUpdated("example.com"); !ok || res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("expected failed cert reload: ok=%v res=%+v", ok, res)
	}
	failReload = false
	rev1 := rev2
	rev1.Revision = 1
	stale := m.Apply(rev1)
	if stale.Status != v2.ReverseProxyStatusError || stale.Revision != 2 || len(stale.SiteStatuses) != 1 {
		t.Fatalf("stale apply after failed cert reload must report failure and site statuses: %+v", stale)
	}
}

func TestUnwritableStatePathFailsBeforeModifyingSites(t *testing.T) {
	m, root, certs := newIsolatedManager(t)
	dirState := filepath.Join(root, "state-is-dir")
	if err := os.MkdirAll(dirState, 0o755); err != nil {
		t.Fatal(err)
	}
	m.opts.StatePath = dirState
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	applyRunCmdStub(m, nil)
	rev3 := v2.ReverseProxyConfig{Revision: 3, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8003", ListenPort: 443, CertKey: "example.com"},
	}}
	res := m.Apply(rev3)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("unwritable state path must fail apply: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("unwritable state path must abort before writing site files: %v", err)
	}
}

func makeCertPairWithValidity(t *testing.T, domain string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestSwitchAndRebindWithMissingCertPreserveLiveSite(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	caddyReloads := 0
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, slices.Contains([]string{v2.ReverseProxyEngineCaddy, v2.ReverseProxyEngineNginx, "systemctl", "pgrep"}, name)
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			if args[1] == v2.ReverseProxyEngineCaddy {
				return "active", nil
			}
			return "inactive", nil
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == v2.ReverseProxyEngineCaddy {
			caddyReloads++
			return "", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			return "Valid configuration", nil
		}
		return "", nil
	}
	rev1 := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "app.example.com"},
	}}
	if res := m.Apply(rev1); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial caddy apply failed: %+v", res)
	}
	caddyReloads = 0
	delete(certs, "app.example.com")

	// Missing source cert while switching to nginx must abort and leave caddy intact.
	switchCfg := rev1
	switchCfg.Revision = 2
	switchCfg.Engine = v2.ReverseProxyEngineNginx
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError || res.SiteStatuses[0].Status != v2.ReverseProxySiteError {
		t.Fatalf("switch with missing cert must fail: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must survive aborted switch: %v", err)
	}
	if _, err := os.Stat(m.nginxSitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("nginx site must not be created: %v", err)
	}
	if caddyReloads != 0 {
		t.Fatalf("old caddy must not reload on aborted switch: reloads=%d", caddyReloads)
	}
	if st := m.loadState(); st.ActiveEngine != v2.ReverseProxyEngineCaddy || st.Config.Revision != 1 {
		t.Fatalf("state must remain caddy rev 1: %+v", st)
	}

	// Rebinding live caddy site to a missing cert key must also abort and preserve old site.
	rebind := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "missing.example.com"},
	}}
	res = m.Apply(rebind)
	if res.Status != v2.ReverseProxyStatusError || !strings.Contains(res.SiteStatuses[0].Error, "新绑定证书尚未到达") {
		t.Fatalf("rebind to missing cert must fail and preserve old site: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must survive aborted rebind: %v", err)
	}
	if st := m.loadState(); st.Config.Revision != 1 {
		t.Fatalf("state must remain rev 1 after aborted rebind: %+v", st)
	}
}

func TestNotYetValidCertDoesNotOverwriteLiveCert(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	goodCrt, goodKey := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{goodCrt, goodKey}
	applyRunCmdStub(m, nil)
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial apply failed: %+v", res)
	}
	futureCrt, futureKey := makeCertPairWithValidity(t, "app.example.com", time.Now().UTC().Add(time.Hour), time.Now().UTC().Add(60*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{futureCrt, futureKey}
	res, ok := m.OnCertUpdated("example.com")
	if !ok || res.Status != v2.ReverseProxyStatusError || !strings.Contains(res.Error, "尚未生效") {
		t.Fatalf("not-yet-valid cert must fail update: ok=%v res=%+v", ok, res)
	}
	crtPath, keyPath := m.certPaths("example.com")
	got, err := os.ReadFile(crtPath)
	if err != nil || !bytes.Equal(got, goodCrt) {
		t.Fatalf("live cert must remain unchanged: %v", err)
	}
	if _, valid := existingExportedCertValid(crtPath, keyPath, "app.example.com"); !valid {
		t.Fatal("disk cert must remain valid at current time")
	}
}

func TestCertReloadFailAtStatePrecheckPreventsStaleOK(t *testing.T) {
	m, root, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	applyRunCmdStub(m, nil)
	rev2 := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(rev2); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("rev2 apply failed: %+v", res)
	}
	dirState := filepath.Join(root, "state-dir-precheck")
	if err := os.MkdirAll(dirState, 0o755); err != nil {
		t.Fatal(err)
	}
	m.opts.StatePath = dirState
	if res, ok := m.OnCertUpdated("example.com"); !ok || res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("cert reload with unwritable state must fail: ok=%v res=%+v", ok, res)
	}
	rev1 := rev2
	rev1.Revision = 1
	stale := m.Apply(rev1)
	if stale.Status != v2.ReverseProxyStatusError || stale.Revision != 2 {
		t.Fatalf("stale apply after precheck failure must report error rev 2: %+v", stale)
	}
	for _, s := range stale.SiteStatuses {
		if s.Status == v2.ReverseProxySiteActive {
			t.Fatalf("stale apply after failed reload must not report active sites: %+v", stale.SiteStatuses)
		}
	}
}

func TestDisableFailsWhenServiceStateUnknown(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	breakIsActive := false
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, name == v2.ReverseProxyEngineCaddy || name == "systemctl"
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			if breakIsActive {
				return "Failed to connect to bus", errors.New("exit 1")
			}
			return "active", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			return "Valid configuration", nil
		}
		return "", nil
	}
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial apply failed: %+v", res)
	}
	breakIsActive = true
	dis := cfg
	dis.Revision = 2
	dis.Enabled = false
	res := m.Apply(dis)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("disable with unknown service state must fail: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("site file must not be removed when service state is unknown: %v", err)
	}
	if st := m.loadState(); !st.Config.Enabled || st.Config.Revision != 1 {
		t.Fatalf("state must not switch to disabled: %+v", st.Config)
	}
}

func TestSwitchSaveStateFailureStopsNewEngineBeforeRestoringOld(t *testing.T) {
	m, root, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	var ops []string
	dirState := filepath.Join(root, "state-dir-post-activate")
	if err := os.MkdirAll(dirState, 0o755); err != nil {
		t.Fatal(err)
	}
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
			ops = append(ops, "caddy-validate")
			return "Valid configuration", nil
		case name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == v2.ReverseProxyEngineCaddy:
			ops = append(ops, "caddy-reload")
			return "", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-t":
			return "syntax is ok", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-T":
			return fmt.Sprintf("# configuration file %s:\n", m.nginxSitePath("app.example.com")), nil
		case name == "systemctl" && len(args) >= 2 && args[len(args)-1] == v2.ReverseProxyEngineNginx && (args[0] == "enable" || args[0] == "start"):
			ops = append(ops, "nginx-start")
			m.opts.StatePath = dirState
			return "", nil
		case name == "systemctl" && len(args) == 2 && args[0] == "stop" && args[1] == v2.ReverseProxyEngineNginx:
			ops = append(ops, "nginx-stop")
			return "", nil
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
	ops = nil
	switchCfg := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineNginx, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8002", ListenPort: 443, CertKey: "app.example.com"},
	}}
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("saveState failure after switch must fail: %+v", res)
	}
	stopIdx, restoreIdx := -1, -1
	for i, op := range ops {
		if op == "nginx-stop" && stopIdx < 0 {
			stopIdx = i
		}
		if op == "caddy-reload" && stopIdx >= 0 && restoreIdx < 0 {
			restoreIdx = i
		}
	}
	if stopIdx < 0 || restoreIdx <= stopIdx {
		t.Fatalf("rollback must stop nginx before reloading caddy, ops=%v", ops)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must be restored: %v", err)
	}
	if _, err := os.Stat(m.nginxSitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("nginx site must be removed on rollback: %v", err)
	}
}

func TestUpdateFailsWhenServiceStateUnknownWithoutEnableNow(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	breakIsActive := false
	enableCalled := false
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, name == v2.ReverseProxyEngineCaddy || name == "systemctl"
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			if breakIsActive {
				return "Failed to connect to bus", errors.New("exit 1")
			}
			return "active", nil
		}
		if name == "systemctl" && len(args) >= 2 && args[0] == "enable" {
			enableCalled = true
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			return "Valid configuration", nil
		}
		return "", nil
	}
	rev2 := v2.ReverseProxyConfig{Revision: 2, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(rev2); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("rev2 apply failed: %+v", res)
	}
	breakIsActive = true
	rev3 := rev2
	rev3.Revision = 3
	rev3.Sites = []v2.ReverseProxySite{{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:9001", ListenPort: 443, CertKey: "example.com"}}
	res := m.Apply(rev3)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("update with unknown service state must fail: %+v", res)
	}
	if enableCalled {
		t.Fatal("unknown service state must not call systemctl enable --now")
	}
	raw, err := os.ReadFile(m.caddySitePath("app.example.com"))
	if err != nil || !strings.Contains(string(raw), "127.0.0.1:8001") {
		t.Fatalf("old site upstream must remain unchanged: %v %s", err, string(raw))
	}
	if st := m.loadState(); st.Config.Revision != 2 {
		t.Fatalf("state revision must stay 2: %+v", st.Config)
	}
}

func TestSwitchAbortsWhenNewEngineStateUnknown(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	stopNginxCalled := false
	caddyReloads := 0
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, slices.Contains([]string{v2.ReverseProxyEngineCaddy, v2.ReverseProxyEngineNginx, "systemctl", "pgrep"}, name)
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		switch {
		case name == "systemctl" && len(args) == 2 && args[0] == "is-active":
			if args[1] == v2.ReverseProxyEngineCaddy {
				return "active", nil
			}
			return "Failed to connect to bus", errors.New("exit 1")
		case name == "systemctl" && len(args) == 2 && args[0] == "stop" && args[1] == v2.ReverseProxyEngineNginx:
			stopNginxCalled = true
			return "", nil
		case name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == v2.ReverseProxyEngineCaddy:
			caddyReloads++
			return "", nil
		case name == "caddy" && len(args) > 0 && args[0] == "validate":
			return "Valid configuration", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-t":
			return "syntax is ok", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-T":
			return fmt.Sprintf("# configuration file %s:\n", m.nginxSitePath("app.example.com")), nil
		default:
			return "", nil
		}
	}
	rev1 := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "app.example.com"},
	}}
	if res := m.Apply(rev1); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("caddy apply failed: %+v", res)
	}
	caddyReloads = 0
	switchCfg := rev1
	switchCfg.Revision = 2
	switchCfg.Engine = v2.ReverseProxyEngineNginx
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("switch with unknown new engine state must fail: %+v", res)
	}
	if stopNginxCalled || caddyReloads != 0 {
		t.Fatalf("must not stop nginx or clear caddy: stopNginx=%v caddyReloads=%d", stopNginxCalled, caddyReloads)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must remain: %v", err)
	}
	if _, err := os.Stat(m.nginxSitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("staged nginx site must be rolled back: %v", err)
	}
}

func TestSwitchRollbackRestoresOldSiteAndKeyEvenWhenStopNewFails(t *testing.T) {
	m, root, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["app.example.com"] = struct{ crt, key []byte }{crt, key}
	dirState := filepath.Join(root, "state-dir-stop-fail")
	if err := os.MkdirAll(dirState, 0o755); err != nil {
		t.Fatal(err)
	}
	caddyRecoverReloaded := false
	nginxStarted := false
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
		case name == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == v2.ReverseProxyEngineCaddy:
			if nginxStarted {
				caddyRecoverReloaded = true
			}
			return "", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-t":
			return "syntax is ok", nil
		case name == "nginx" && len(args) == 1 && args[0] == "-T":
			return fmt.Sprintf("# configuration file %s:\n", m.nginxSitePath("app.example.com")), nil
		case name == "systemctl" && len(args) >= 2 && args[len(args)-1] == v2.ReverseProxyEngineNginx && (args[0] == "enable" || args[0] == "start"):
			nginxStarted = true
			m.opts.StatePath = dirState
			return "", nil
		case name == "systemctl" && len(args) == 2 && args[0] == "stop" && args[1] == v2.ReverseProxyEngineNginx:
			return "stop failed", errors.New("exit 1")
		default:
			return "", nil
		}
	}
	rev1 := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "app.example.com"},
	}}
	if res := m.Apply(rev1); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("caddy apply failed: %+v", res)
	}
	switchCfg := rev1
	switchCfg.Revision = 2
	switchCfg.Engine = v2.ReverseProxyEngineNginx
	res := m.Apply(switchCfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("expected error on saveState+stop failure: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("old caddy site must still be restored when stop nginx fails: %v", err)
	}
	_, keyPath := m.certPaths("app.example.com")
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("key mode must be restored to 0640 even when stop nginx fails: err=%v perm=%o", err, fi.Mode().Perm())
	}
	if !caddyRecoverReloaded {
		t.Fatal("rollback must still attempt reloading old caddy engine")
	}
}

func TestDisableFailsWhenEngineBinaryMissingWhileServiceActive(t *testing.T) {
	m, _, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	caddyPresent := true
	m.opts.LookPath = func(name string) (string, bool) {
		if name == v2.ReverseProxyEngineCaddy {
			return "/usr/bin/caddy", caddyPresent
		}
		return "/usr/bin/" + name, name == "systemctl"
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			return "Valid configuration", nil
		}
		return "", nil
	}
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	if res := m.Apply(cfg); res.Status != v2.ReverseProxyStatusOK {
		t.Fatalf("initial apply failed: %+v", res)
	}
	caddyPresent = false
	dis := cfg
	dis.Revision = 2
	dis.Enabled = false
	res := m.Apply(dis)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("disable must fail when active engine binary is missing: %+v", res)
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); err != nil {
		t.Fatalf("site file must remain when active engine binary is missing: %v", err)
	}
	if st := m.loadState(); !st.Config.Enabled || st.Config.Revision != 1 {
		t.Fatalf("state must not switch to disabled: %+v", st.Config)
	}
}

func TestFirstStartSaveStateFailureStopsStartedEngine(t *testing.T) {
	m, root, certs := newIsolatedManager(t)
	crt, key := makeTestCertPair(t, "app.example.com", time.Now().UTC().Add(30*24*time.Hour))
	certs["example.com"] = struct{ crt, key []byte }{crt, key}
	dirState := filepath.Join(root, "state-dir-first-start")
	if err := os.MkdirAll(dirState, 0o755); err != nil {
		t.Fatal(err)
	}
	stopCalled := false
	m.opts.LookPath = func(name string) (string, bool) {
		return "/usr/bin/" + name, name == v2.ReverseProxyEngineCaddy || name == "systemctl"
	}
	m.opts.RunCmd = func(_ time.Duration, _ []string, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "inactive", nil
		}
		if name == "caddy" && len(args) > 0 && args[0] == "validate" {
			return "Valid configuration", nil
		}
		if name == "systemctl" && len(args) >= 2 && args[len(args)-1] == v2.ReverseProxyEngineCaddy && (args[0] == "enable" || args[0] == "start") {
			m.opts.StatePath = dirState
			return "", nil
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "stop" && args[1] == v2.ReverseProxyEngineCaddy {
			stopCalled = true
			return "", nil
		}
		return "", nil
	}
	cfg := v2.ReverseProxyConfig{Revision: 1, Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: []v2.ReverseProxySite{
		{ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8001", ListenPort: 443, CertKey: "example.com"},
	}}
	res := m.Apply(cfg)
	if res.Status != v2.ReverseProxyStatusError {
		t.Fatalf("first start with saveState failure must return error: %+v", res)
	}
	if !stopCalled {
		t.Fatal("rollback after first start saveState failure must stop newly started caddy")
	}
	if _, err := os.Stat(m.caddySitePath("app.example.com")); !os.IsNotExist(err) {
		t.Fatalf("site file must be rolled back: %v", err)
	}
}
