package reverseproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nuomiiiii/lite-agent/nodemgt/certstore"
	nodemgtruntime "github.com/nuomiiiii/lite-agent/nodemgt/runtime"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

const stateFileName = "reverse-proxy-state.json"

type Options struct {
	StatePath          string
	CertExportDir      string
	LogDir             string
	CaddyfilePath      string
	CaddyCommonPath    string
	CaddySitesDir      string
	NginxConfDDir      string
	NginxSnippetsDir   string
	NginxMainConf      string
	NginxLogrotatePath string
	RunCmd             func(timeout time.Duration, env []string, name string, args ...string) (string, error)
	LookPath           func(name string) (string, bool)
	Privileged         func() bool
	IPv6Supported      func() bool
	CertReader         func(certKey string) (certPEM, keyPEM []byte, err error)
	ChownKey           func(path, engine string)
	ChownDir           func(path string, groupWrite bool)
	PrepareLogFile     func(path string)
	ReloadPollInterval time.Duration
}

type persistedState struct {
	Config       v2.ReverseProxyConfig `json:"config"`
	ActiveEngine string                `json:"active_engine,omitempty"`
}

type Manager struct {
	mu   sync.Mutex
	opts Options
}

func defaultStatePath() string {
	dir := strings.TrimSpace(os.Getenv("AGENT_DATA_DIR"))
	if dir == "" {
		if home, err := os.UserConfigDir(); err == nil && home != "" {
			dir = filepath.Join(home, "lite-plus-agent")
		} else {
			dir = os.TempDir()
		}
	}
	return filepath.Join(dir, stateFileName)
}

func defaultCertReader(certKey string) ([]byte, []byte, error) {
	store := nodemgtruntime.CurrentCertStore()
	if store == nil {
		return nil, nil, os.ErrNotExist
	}
	return store.PEM(certKey)
}

var _ = certstore.Store{}

func NewManager(opts Options) *Manager {
	if opts.StatePath == "" {
		opts.StatePath = defaultStatePath()
	}
	if opts.CertExportDir == "" {
		opts.CertExportDir = "/etc/lite-plus-proxy/certs"
	}
	if opts.LogDir == "" {
		opts.LogDir = "/var/log/lite-plus-proxy"
	}
	if opts.CaddyfilePath == "" {
		opts.CaddyfilePath = "/etc/caddy/Caddyfile"
	}
	if opts.CaddyCommonPath == "" {
		opts.CaddyCommonPath = "/etc/caddy/lite-plus-proxy.caddy"
	}
	if opts.CaddySitesDir == "" {
		opts.CaddySitesDir = "/etc/caddy/lite-plus-sites"
	}
	if opts.NginxConfDDir == "" {
		opts.NginxConfDDir = "/etc/nginx/conf.d"
	}
	if opts.NginxSnippetsDir == "" {
		opts.NginxSnippetsDir = "/etc/nginx/snippets"
	}
	if opts.NginxMainConf == "" {
		opts.NginxMainConf = "/etc/nginx/nginx.conf"
	}
	if opts.NginxLogrotatePath == "" {
		opts.NginxLogrotatePath = "/etc/logrotate.d/lite-plus-proxy-nginx"
	}
	if opts.CertReader == nil {
		opts.CertReader = defaultCertReader
	}
	if opts.ReloadPollInterval <= 0 {
		opts.ReloadPollInterval = 200 * time.Millisecond
	}
	return &Manager{opts: opts}
}

func (m *Manager) loadState() persistedState {
	raw, err := os.ReadFile(m.opts.StatePath)
	if err != nil || len(raw) == 0 {
		return persistedState{}
	}
	var st persistedState
	if json.Unmarshal(raw, &st) != nil {
		return persistedState{}
	}
	return st
}

func (m *Manager) saveState(st persistedState) error {
	if err := os.MkdirAll(filepath.Dir(m.opts.StatePath), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(m.opts.StatePath, raw, 0o600)
}

func (m *Manager) caddyAccessLog() string {
	if m.opts.LogDir == "/var/log/lite-plus-proxy" {
		return v2.ReverseProxyCaddyAccessLog
	}
	return filepath.Join(m.opts.LogDir, "caddy-access.json")
}

func (m *Manager) nginxAccessLog() string {
	if m.opts.LogDir == "/var/log/lite-plus-proxy" {
		return v2.ReverseProxyNginxAccessLog
	}
	return filepath.Join(m.opts.LogDir, "nginx-access.json")
}

func (m *Manager) nginxCommonPath() string {
	return filepath.Join(m.opts.NginxConfDDir, "lite-plus-proxy.conf")
}

func (m *Manager) nginxCFSnippetPath() string {
	return filepath.Join(m.opts.NginxSnippetsDir, "lite-plus-cloudflare.conf")
}

func (m *Manager) nginxSitePath(domain string) string {
	return filepath.Join(m.opts.NginxConfDDir, "lite-plus-site-"+domain+".conf")
}

func (m *Manager) caddySitePath(domain string) string {
	return filepath.Join(m.opts.CaddySitesDir, domain+".caddy")
}

func (m *Manager) certPaths(certKey string) (string, string) {
	return filepath.Join(m.opts.CertExportDir, certKey+".crt"),
		filepath.Join(m.opts.CertExportDir, certKey+".key")
}

func certKeyForSite(site v2.ReverseProxySite) string {
	if key := strings.TrimSpace(site.CertKey); key != "" && v2.ValidReverseProxyCertKey(key) {
		return key
	}
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(site.Domain)), "*.")
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lite-plus-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

var defaultManager = NewManager(Options{})

func Precheck() v2.ReverseProxyResultParams {
	return defaultManager.Precheck()
}

func Install(engine string) v2.ReverseProxyResultParams {
	return defaultManager.Install(engine)
}

func Apply(cfg v2.ReverseProxyConfig) v2.ReverseProxyResultParams {
	return defaultManager.Apply(cfg)
}

func OnCertUpdated(domain string) (v2.ReverseProxyResultParams, bool) {
	return defaultManager.OnCertUpdated(domain)
}
