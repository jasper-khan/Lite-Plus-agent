//go:build linux

package reverseproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

const (
	rpCmdTimeout     = 20 * time.Second
	rpInstallTimeout = 4 * time.Minute
)

var extraBinDirs = []string{"/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin"}

func (m *Manager) lookPath(name string) (string, bool) {
	if m.opts.LookPath != nil {
		return m.opts.LookPath(name)
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, dir := range extraBinDirs {
		cand := filepath.Join(dir, name)
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

func (m *Manager) privileged() bool {
	if m.opts.Privileged != nil {
		return m.opts.Privileged()
	}
	return os.Geteuid() == 0
}

func (m *Manager) ipv6Supported() bool {
	if m.opts.IPv6Supported != nil {
		return m.opts.IPv6Supported()
	}
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

func (m *Manager) runCmd(timeout time.Duration, env []string, name string, args ...string) (string, error) {
	if m.opts.RunCmd != nil {
		return m.opts.RunCmd(timeout, env, name, args...)
	}
	bin := name
	if resolved, ok := m.lookPath(name); ok {
		bin = resolved
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func (m *Manager) chownKey(path, engine string) {
	if m.opts.ChownKey != nil {
		m.opts.ChownKey(path, engine)
		return
	}
	if engine != v2.ReverseProxyEngineCaddy || os.Geteuid() != 0 {
		return
	}
	if grp, err := user.LookupGroup("caddy"); err == nil {
		if gid, err := strconv.Atoi(grp.Gid); err == nil {
			_ = os.Chown(path, 0, gid)
		}
	}
}

func (m *Manager) firstPackageManager() string {
	for _, mgr := range []string{"apt-get", "dnf", "yum", "zypper", "apk", "pacman"} {
		if _, ok := m.lookPath(mgr); ok {
			return mgr
		}
	}
	return ""
}

type installStep struct {
	name string
	args []string
	env  []string
}

func (m *Manager) engineInstallPlan(engine string) []installStep {
	debianEnv := []string{
		"DEBIAN_FRONTEND=noninteractive",
		"APT_LISTCHANGES_FRONTEND=none",
		"NEEDRESTART_MODE=a",
		"NEEDRESTART_SUSPEND=1",
		"UCF_FORCE_CONFFOLD=1",
		"DEBIAN_PRIORITY=critical",
	}
	has := func(name string) bool {
		_, ok := m.lookPath(name)
		return ok
	}
	switch {
	case has("apt-get"):
		steps := []installStep{
			{name: "apt-get", args: []string{"update", "-y"}, env: debianEnv},
		}
		if engine == v2.ReverseProxyEngineCaddy && !m.aptPackageAvailable(engine) {
			// Debian 12 / older Ubuntu ship no caddy package; add the official
			// caddy apt repo (https://caddyserver.com/docs/install#debian-ubuntu).
			steps = append(steps,
				installStep{name: "apt-get", args: []string{"install", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "curl", "gnupg"}, env: debianEnv},
				installStep{name: "bash", args: []string{"-c", caddyAptRepoScript}},
				installStep{name: "apt-get", args: []string{"update", "-y"}, env: debianEnv},
			)
		}
		return append(steps, installStep{name: "apt-get", args: []string{"install", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", engine}, env: debianEnv})
	case has("dnf"):
		return []installStep{{name: "dnf", args: []string{"install", "-y", engine}}}
	case has("yum"):
		return []installStep{{name: "yum", args: []string{"install", "-y", engine}}}
	case has("zypper"):
		return []installStep{{name: "zypper", args: []string{"--non-interactive", "install", "--auto-agree-with-licenses", engine}}}
	case has("apk"):
		return []installStep{
			{name: "apk", args: []string{"update"}},
			{name: "apk", args: []string{"add", engine}},
		}
	case has("pacman"):
		return []installStep{{name: "pacman", args: []string{"-Sy", "--noconfirm", engine}}}
	default:
		return nil
	}
}

const caddyAptRepoScript = `set -e
install -d -m 0755 /usr/share/keyrings
curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
`

func (m *Manager) aptPackageAvailable(pkg string) bool {
	_, err := m.runCmd(rpCmdTimeout, nil, "apt-get", "install", "-y", "-s", pkg)
	return err == nil
}

func (m *Manager) probeEngine(engine, cfgPath string) v2.ReverseProxyEngineInfo {
	info := v2.ReverseProxyEngineInfo{ConfigPath: cfgPath}
	if _, err := os.Stat(cfgPath); err == nil {
		info.ConfigExists = true
	}
	bin, ok := m.lookPath(engine)
	if !ok {
		return info
	}
	info.Installed = true
	info.BinPath = bin
	verArgs := []string{"version"}
	if engine == v2.ReverseProxyEngineNginx {
		verArgs = []string{"-v"}
	}
	if out, err := m.runCmd(rpCmdTimeout, nil, engine, verArgs...); err == nil {
		info.Version = firstLine(out)
	} else if strings.TrimSpace(out) != "" {
		info.Version = firstLine(out)
	}
	if _, ok := m.lookPath("systemctl"); ok {
		if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "is-active", engine); err == nil && strings.TrimSpace(out) == "active" {
			info.Active = true
		}
		if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "is-enabled", engine); err == nil {
			s := strings.TrimSpace(out)
			info.Enabled = s == "enabled" || s == "enabled-runtime"
		}
	}
	return info
}

func firstLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 120 {
				return line[:120]
			}
			return line
		}
	}
	return ""
}

func (m *Manager) probePorts() []v2.ReverseProxyPortInfo {
	ports := []v2.ReverseProxyPortInfo{{Port: 80}, {Port: 443}}
	if _, ok := m.lookPath("ss"); !ok {
		return ports
	}
	out, err := m.runCmd(rpCmdTimeout, nil, "ss", "-H", "-ltnp")
	if err != nil {
		return ports
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local := fields[3]
		proc := ""
		if len(fields) >= 6 {
			proc = strings.Join(fields[5:], " ")
			if len(proc) > 120 {
				proc = proc[:120]
			}
		}
		for i := range ports {
			suffix := ":" + strconv.Itoa(ports[i].Port)
			if strings.HasSuffix(local, suffix) {
				ports[i].InUse = true
				if ports[i].Process == "" {
					ports[i].Process = proc
				}
			}
		}
	}
	return ports
}

func (m *Manager) probeCapabilityLocked() v2.ReverseProxyCapability {
	st := m.loadState()
	cap := v2.ReverseProxyCapability{
		Platform:       runtime.GOOS,
		Linux:          true,
		Privileged:     m.privileged(),
		PackageManager: m.firstPackageManager(),
		Caddy:          m.probeEngine(v2.ReverseProxyEngineCaddy, m.opts.CaddyfilePath),
		Nginx:          m.probeEngine(v2.ReverseProxyEngineNginx, m.opts.NginxMainConf),
		Ports:          m.probePorts(),
		ActiveEngine:   st.ActiveEngine,
	}
	if !cap.Privileged {
		cap.Missing = append(cap.Missing, "需要 root 权限管理反向代理服务和证书")
		cap.ManualHints = append(cap.ManualHints, "请使用 root 运行 Lite-Plus Agent。")
	}
	if !cap.Caddy.Installed && !cap.Nginx.Installed && cap.PackageManager == "" {
		cap.Missing = append(cap.Missing, "未识别包管理器且未安装 Caddy 或 Nginx")
		cap.ManualHints = append(cap.ManualHints, "请先在节点手动安装 Caddy 或 Nginx 后重新检测。")
	}
	for _, p := range cap.Ports {
		if p.Port == 443 && p.InUse {
			lower := strings.ToLower(p.Process)
			if !strings.Contains(lower, "caddy") && !strings.Contains(lower, "nginx") {
				cap.ManualHints = append(cap.ManualHints, fmt.Sprintf("443 端口已被占用（%s），新增站点请确认端口或使用自定义监听端口。", p.Process))
			}
		}
	}
	return cap
}

func (m *Manager) Precheck() v2.ReverseProxyResultParams {
	m.mu.Lock()
	defer m.mu.Unlock()
	cap := m.probeCapabilityLocked()
	return v2.ReverseProxyResultParams{
		Kind:       v2.ReverseProxyKindPrecheck,
		Status:     v2.ReverseProxyStatusOK,
		Capability: &cap,
	}
}

func (m *Manager) Install(engine string) v2.ReverseProxyResultParams {
	engine = strings.ToLower(strings.TrimSpace(engine))
	result := v2.ReverseProxyResultParams{
		Kind:   v2.ReverseProxyKindInstall,
		Engine: engine,
	}
	if !v2.ValidReverseProxyEngine(engine) {
		result.Status = v2.ReverseProxyStatusError
		result.Error = fmt.Sprintf("不支持的反向代理引擎：%s", engine)
		return result
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.privileged() {
		cap := m.probeCapabilityLocked()
		result.Status = v2.ReverseProxyStatusUnsupported
		result.Error = "Agent 需要 root 权限才能安装反向代理引擎"
		result.Capability = &cap
		return result
	}
	if _, already := m.lookPath(engine); already {
		if err := m.prepareEngineDirs(engine); err != nil {
			cap := m.probeCapabilityLocked()
			result.Status = v2.ReverseProxyStatusError
			result.Error = err.Error()
			result.Capability = &cap
			return result
		}
		cap := m.probeCapabilityLocked()
		result.Status = v2.ReverseProxyStatusOK
		result.Installed = true
		result.SkippedInstall = true
		result.Capability = &cap
		return result
	}
	steps := m.engineInstallPlan(engine)
	if len(steps) == 0 {
		cap := m.probeCapabilityLocked()
		result.Status = v2.ReverseProxyStatusError
		result.Error = "未找到 apt / dnf / yum / zypper / apk / pacman，请先手动安装 " + engine
		result.Capability = &cap
		return result
	}
	for _, step := range steps {
		if out, err := m.runCmd(rpInstallTimeout, step.env, step.name, step.args...); err != nil {
			cap := m.probeCapabilityLocked()
			result.Status = v2.ReverseProxyStatusError
			result.Error = fmt.Sprintf("安装 %s 失败: %v (%s)", engine, err, firstLine(out))
			result.Capability = &cap
			return result
		}
	}
	if _, ok := m.lookPath(engine); !ok {
		cap := m.probeCapabilityLocked()
		result.Status = v2.ReverseProxyStatusError
		result.Error = fmt.Sprintf("已执行安装 %s，但仍未检测到可执行文件", engine)
		result.Capability = &cap
		return result
	}
	if err := m.prepareEngineDirs(engine); err != nil {
		cap := m.probeCapabilityLocked()
		result.Status = v2.ReverseProxyStatusError
		result.Error = err.Error()
		result.Capability = &cap
		return result
	}
	cap := m.probeCapabilityLocked()
	result.Status = v2.ReverseProxyStatusOK
	result.Installed = true
	result.SkippedInstall = false
	result.Capability = &cap
	return result
}

func (m *Manager) prepareEngineDirs(engine string) error {
	if err := os.MkdirAll(m.opts.CertExportDir, 0o750); err != nil {
		return fmt.Errorf("创建证书目录失败: %w", err)
	}
	if err := os.MkdirAll(m.opts.LogDir, 0o755); err != nil {
		return fmt.Errorf("创建日志目录失败: %w", err)
	}
	m.chownDirsForCaddy(engine)
	if engine == v2.ReverseProxyEngineCaddy {
		m.prepareLogFile(m.caddyAccessLog())
		return os.MkdirAll(m.opts.CaddySitesDir, 0o755)
	}
	if err := os.MkdirAll(m.opts.NginxConfDDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(m.opts.NginxSnippetsDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.opts.NginxLogrotatePath), 0o755); err != nil {
		return err
	}
	lr := RenderNginxLogrotate(m.nginxAccessLog(), "www-data", "adm")
	return writeFileAtomic(m.opts.NginxLogrotatePath, []byte(lr), 0o644)
}

// prepareLogFile runs before any `caddy validate`: validate executes as root
// and would create the access log root-owned, permanently locking out the
// unprivileged caddy service user. Creating it up front with caddy ownership
// (and repairing root-owned leftovers) keeps first deploy and reloads working.
func (m *Manager) prepareLogFile(path string) {
	if m.opts.PrepareLogFile != nil {
		m.opts.PrepareLogFile(path)
		return
	}
	if os.Geteuid() != 0 {
		return
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if f, ferr := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o640); ferr == nil {
			_ = f.Close()
		}
	}
	if u, err := user.Lookup("caddy"); err == nil {
		uid, uerr := strconv.Atoi(u.Uid)
		gid, gerr := strconv.Atoi(u.Gid)
		if uerr == nil && gerr == nil {
			_ = os.Chown(path, uid, gid)
		}
	}
	_ = os.Chmod(path, 0o640)
}

// Distro caddy packages run as the unprivileged caddy user: without this it
// cannot traverse root:root 0750 cert dirs nor create logs in a root:root
// 0755 dir. nginx needs nothing: its root master reads certs and opens logs
// before workers drop privileges.
func (m *Manager) chownDirsForCaddy(engine string) {
	if engine != v2.ReverseProxyEngineCaddy {
		return
	}
	if m.opts.ChownDir != nil {
		m.opts.ChownDir(filepath.Dir(m.opts.CertExportDir), false)
		m.opts.ChownDir(m.opts.CertExportDir, false)
		m.opts.ChownDir(m.opts.LogDir, true)
		return
	}
	if os.Geteuid() != 0 {
		return
	}
	grp, err := user.LookupGroup("caddy")
	if err != nil {
		return // manual caddy running as root: root-owned dirs already work
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return
	}
	for _, dir := range []string{filepath.Dir(m.opts.CertExportDir), m.opts.CertExportDir} {
		if os.Chown(dir, 0, gid) == nil {
			_ = os.Chmod(dir, 0o750) // group r-x: caddy can read certs
		}
	}
	if os.Chown(m.opts.LogDir, 0, gid) == nil {
		_ = os.Chmod(m.opts.LogDir, 0o775) // group rwx: caddy can create logs
	}
}

// certCoversDomain: exact SAN/CN match or a single leftmost-label wildcard.
func certCoversDomain(leaf *x509.Certificate, domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return false
	}
	names := leaf.DNSNames
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = []string{leaf.Subject.CommonName}
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name == d {
			return true
		}
		if strings.HasPrefix(name, "*.") && strings.HasSuffix(d, name[1:]) {
			rest := strings.TrimSuffix(d, name[1:])
			if rest != "" && !strings.Contains(rest, ".") {
				return true
			}
		}
	}
	return false
}

type rollbackFailedError struct {
	cause      error
	engine     string
	recoverErr error
}

func (e *rollbackFailedError) Error() string {
	return fmt.Sprintf("%v；且恢复旧引擎 %s 失败（原服务可能已中断）: %v", e.cause, e.engine, e.recoverErr)
}

func (e *rollbackFailedError) Unwrap() error { return e.cause }

func sameAppliedConfig(a, b v2.ReverseProxyConfig) bool {
	return a.Revision > 0 && a.Revision == b.Revision &&
		a.Enabled == b.Enabled && a.Engine == b.Engine &&
		len(a.Sites) == len(b.Sites) && reflect.DeepEqual(a.Sites, b.Sites)
}

func (m *Manager) writeExportedCert(certKey string, certPEM, keyPEM []byte, engine string) (crtPath, keyPath string, err error) {
	if err := os.MkdirAll(m.opts.CertExportDir, 0o750); err != nil {
		return "", "", err
	}
	crtPath, keyPath = m.certPaths(certKey)
	if err := writeFileAtomic(crtPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	keyMode := os.FileMode(0o600)
	if engine == v2.ReverseProxyEngineCaddy {
		keyMode = 0o640
	}
	if err := writeFileAtomic(keyPath, keyPEM, keyMode); err != nil {
		return "", "", err
	}
	m.chownKey(keyPath, engine)
	return crtPath, keyPath, nil
}

func (m *Manager) Apply(cfg v2.ReverseProxyConfig) v2.ReverseProxyResultParams {
	return m.applyWithKind(cfg, v2.ReverseProxyKindApply)
}

func (m *Manager) OnCertUpdated(domain string) (v2.ReverseProxyResultParams, bool) {
	m.mu.Lock()
	st := m.loadState()
	m.mu.Unlock()
	if !st.Config.Enabled || len(st.Config.Sites) == 0 {
		return v2.ReverseProxyResultParams{}, false
	}
	key := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."), "*.")
	if key == "" {
		return v2.ReverseProxyResultParams{}, false
	}
	matched := false
	for _, site := range st.Config.Sites {
		if !site.Enabled {
			continue
		}
		if certKeyForSite(site) == key || site.Domain == key {
			matched = true
			break
		}
	}
	if !matched {
		return v2.ReverseProxyResultParams{}, false
	}
	return m.applyWithKind(st.Config, v2.ReverseProxyKindCertReload), true
}

func (m *Manager) applyWithKind(cfg v2.ReverseProxyConfig, kind string) v2.ReverseProxyResultParams {
	res := v2.ReverseProxyResultParams{
		Kind:     kind,
		Engine:   cfg.Engine,
		Revision: cfg.Revision,
	}
	normalized, err := v2.NormalizeReverseProxyConfig(cfg)
	if err != nil {
		res.Status = v2.ReverseProxyStatusError
		res.Error = err.Error()
		return res
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.loadState()
	isSameOrReload := kind == v2.ReverseProxyKindCertReload || (prev.Config.Revision > 0 && normalized.Revision == prev.Config.Revision)
	if !m.privileged() {
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusUnsupported
		res.Error = "Agent 需要 root 权限才能应用反向代理配置"
		res.Capability = &cap
		if isSameOrReload {
			m.recordFailureLocked(prev, res.Error, nil)
		}
		return res
	}
	// 07: a stale or reordered dispatch must never roll the node back or mask a failed state.
	if kind == v2.ReverseProxyKindApply && cfg.Revision > 0 && prev.Config.Revision > cfg.Revision {
		res.Revision = prev.Config.Revision
		res.Engine = prev.ActiveEngine
		res.SiteStatuses = append([]v2.ReverseProxySiteStatus(nil), prev.LastSiteStatuses...)
		if prev.LastError != "" {
			res.Status = v2.ReverseProxyStatusError
			res.Error = prev.LastError
		} else {
			res.Status = v2.ReverseProxyStatusOK
		}
		return res
	}
	if err := m.checkStateWritable(); err != nil {
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusError
		res.Error = fmt.Sprintf("反向代理状态不可写，已中止变更: %v", err)
		res.Capability = &cap
		if isSameOrReload {
			m.recordFailureLocked(prev, res.Error, nil)
		}
		return res
	}
	if !normalized.Enabled || len(normalized.Sites) == 0 {
		hadActiveSites := prev.Config.Enabled && len(prev.Config.Sites) > 0
		prevBackup := snapshotFiles(m.managedSiteFiles(prev.ActiveEngine))
		var prevWasActive bool
		var clearErr error
		if prev.ActiveEngine != "" {
			prevWasActive, clearErr = m.clearManagedSites(prev.ActiveEngine, hadActiveSites)
		}
		if normalized.Engine != "" && normalized.Engine != prev.ActiveEngine {
			if _, err := m.clearManagedSites(normalized.Engine, false); err != nil && clearErr == nil {
				clearErr = err
			}
		}
		res.Engine = normalized.Engine
		if clearErr != nil {
			// 02: reload failed and backups were restored; keep persisted state
			// untouched so retries still execute reload instead of short-circuiting.
			msg := fmt.Sprintf("停用或清理托管站点未完成，服务可能仍在运行旧配置: %v", clearErr)
			statuses := make([]v2.ReverseProxySiteStatus, 0, len(normalized.Sites))
			for _, site := range normalized.Sites {
				statuses = append(statuses, v2.ReverseProxySiteStatus{
					ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteError, Error: msg,
				})
			}
			cap := m.probeCapabilityLocked()
			res.Status = v2.ReverseProxyStatusError
			res.Error = msg
			res.SiteStatuses = statuses
			res.Capability = &cap
			return res
		}
		statuses := make([]v2.ReverseProxySiteStatus, 0, len(normalized.Sites))
		for _, site := range normalized.Sites {
			statuses = append(statuses, v2.ReverseProxySiteStatus{
				ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteDisabled,
			})
		}
		if err := m.saveState(persistedState{Config: normalized, ActiveEngine: normalized.Engine, LastSiteStatuses: statuses}); err != nil {
			restoreFiles(prevBackup)
			var recoverErr error
			if prevWasActive {
				recoverErr = m.reloadEngineValidated(prev.ActiveEngine)
			}
			msg := fmt.Sprintf("保存停用状态失败: %v", err)
			if recoverErr != nil {
				msg = fmt.Sprintf("%s；且恢复旧引擎 %s 失败: %v", msg, prev.ActiveEngine, recoverErr)
			}
			for i := range statuses {
				statuses[i].Status = v2.ReverseProxySiteError
				statuses[i].Error = msg
			}
			cap := m.probeCapabilityLocked()
			res.Status = v2.ReverseProxyStatusError
			res.Error = msg
			res.SiteStatuses = statuses
			res.Capability = &cap
			return res
		}
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusOK
		res.SiteStatuses = statuses
		res.Capability = &cap
		return res
	}
	if _, installed := m.lookPath(normalized.Engine); !installed {
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusError
		res.Error = fmt.Sprintf("节点尚未安装 %s，请先在「检测与安装」中按需安装", normalized.Engine)
		res.Capability = &cap
		if isSameOrReload {
			m.recordFailureLocked(prev, res.Error, nil)
		}
		return res
	}
	if err := m.prepareEngineDirs(normalized.Engine); err != nil {
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusError
		res.Error = err.Error()
		res.Capability = &cap
		if isSameOrReload {
			m.recordFailureLocked(prev, res.Error, nil)
		}
		return res
	}
	statuses := make([]v2.ReverseProxySiteStatus, 0, len(normalized.Sites))
	rendered := make(map[string][]byte)
	activePaths := make([]string, 0, len(normalized.Sites))
	// 02: certs are exported before the engine transaction; snapshot them
	// first so a failed apply restores the previously served material.
	certPaths := make([]string, 0, len(normalized.Sites)*2)
	certKeyOrder := make([]string, 0, len(normalized.Sites))
	certKeySites := make(map[string][]int)
	for i, site := range normalized.Sites {
		if !site.Enabled {
			continue
		}
		ck := certKeyForSite(site)
		if _, exists := certKeySites[ck]; !exists {
			certKeyOrder = append(certKeyOrder, ck)
		}
		certKeySites[ck] = append(certKeySites[ck], i)
		crtPath, keyPath := m.certPaths(ck)
		certPaths = append(certPaths, crtPath, keyPath)
	}
	certBackup := snapshotFiles(certPaths)
	restoreCerts := func() { restoreFiles(certBackup) }
	switching := prev.ActiveEngine != "" && prev.ActiveEngine != normalized.Engine
	sameConfig := !switching && sameAppliedConfig(prev.Config, normalized)

	// Stage 1: validate every shared certKey across all sites that reference it
	// before writing any exported cert file so results never depend on site order.
	type sharedCertResult struct {
		readErr  error
		siteErrs map[int]error
		crtPath  string
		keyPath  string
		notAfter string
		allOK    bool
	}
	sharedCerts := make(map[string]*sharedCertResult, len(certKeyOrder))
	now := time.Now().UTC()
	for _, ck := range certKeyOrder {
		sc := &sharedCertResult{siteErrs: map[int]error{}}
		sharedCerts[ck] = sc
		certPEM, keyPEM, cerr := m.opts.CertReader(ck)
		if cerr != nil {
			sc.readErr = cerr
			continue
		}
		pair, cerr := tls.X509KeyPair(certPEM, keyPEM)
		if cerr != nil {
			sc.readErr = fmt.Errorf("证书与私钥不匹配: %w", cerr)
			continue
		}
		var leaf *x509.Certificate
		if len(pair.Certificate) > 0 {
			leaf, _ = x509.ParseCertificate(pair.Certificate[0])
		}
		if leaf == nil {
			sc.readErr = fmt.Errorf("证书解析失败")
			continue
		}
		if leaf.NotBefore.After(now) {
			sc.readErr = fmt.Errorf("证书尚未生效（生效时间 %s）", leaf.NotBefore.UTC().Format(time.RFC3339))
			continue
		}
		if leaf.NotAfter.Before(now) {
			sc.readErr = fmt.Errorf("证书已于 %s 过期", leaf.NotAfter.UTC().Format("2006-01-02"))
			continue
		}
		for _, idx := range certKeySites[ck] {
			dom := normalized.Sites[idx].Domain
			if !certCoversDomain(leaf, dom) {
				sc.siteErrs[idx] = fmt.Errorf("证书不覆盖站点域名 %s", dom)
			}
		}
		if len(sc.siteErrs) > 0 {
			continue
		}
		crtPath, keyPath, werr := m.writeExportedCert(ck, certPEM, keyPEM, normalized.Engine)
		if werr != nil {
			sc.readErr = werr
			continue
		}
		sc.crtPath = crtPath
		sc.keyPath = keyPath
		sc.notAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		sc.allOK = true
	}

	// Stage 2: render sites in original order; preserve valid live sites when
	// a shared cert fails renewal or its source cert temporarily disappears.
	hasSiteError := false
	firstSiteErr := ""
	for i, site := range normalized.Sites {
		if !site.Enabled {
			statuses = append(statuses, v2.ReverseProxySiteStatus{
				ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteDisabled,
			})
			continue
		}
		certKey := certKeyForSite(site)
		targetPath := m.nginxSitePath(site.Domain)
		if normalized.Engine == v2.ReverseProxyEngineCaddy {
			targetPath = m.caddySitePath(site.Domain)
		}
		sc := sharedCerts[certKey]
		if !sc.allOK {
			prevEngine := prev.ActiveEngine
			if prevEngine == "" {
				prevEngine = normalized.Engine
			}
			prevSitePath := m.nginxSitePath(site.Domain)
			if prevEngine == v2.ReverseProxyEngineCaddy {
				prevSitePath = m.caddySitePath(site.Domain)
			}
			prevCertKey := certKey
			if ps, ok := findPrevSite(prev, site); ok {
				prevCertKey = certKeyForSite(ps)
			}
			oldCrt, oldKey := m.certPaths(prevCertKey)
			oldData, rerr := os.ReadFile(prevSitePath)
			oldNotAfter, oldCertOK := existingExportedCertValid(oldCrt, oldKey, site.Domain)
			hasPriorLive := rerr == nil && oldCertOK
			siteErr := sc.readErr
			if siteErr == nil {
				siteErr = sc.siteErrs[i]
			}
			if siteErr != nil && errors.Is(siteErr, os.ErrNotExist) {
				if hasPriorLive {
					hasSiteError = true
					msg := "暂时无法读取源证书，已保留原生效站点与证书"
					if switching {
						msg = "目标引擎缺少可用源证书，已中止切换并保留原引擎站点与证书"
					} else if prevCertKey != certKey {
						msg = "新绑定证书尚未到达，已保留原生效站点与证书"
					}
					if !switching {
						rendered[targetPath] = oldData
						activePaths = append(activePaths, targetPath)
					}
					if firstSiteErr == "" {
						firstSiteErr = msg
					}
					statuses = append(statuses, v2.ReverseProxySiteStatus{
						ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteError, Error: msg, CertNotAfter: oldNotAfter,
					})
					continue
				}
				statuses = append(statuses, v2.ReverseProxySiteStatus{
					ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteWaitingCert, Error: "等待主控下发证书",
				})
				continue
			}
			if siteErr != nil {
				hasSiteError = true
				msg := siteErr.Error()
				siteStatus := v2.ReverseProxySiteStatus{
					ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteError, Error: msg,
				}
				if hasPriorLive {
					if !switching {
						rendered[targetPath] = oldData
						activePaths = append(activePaths, targetPath)
					}
					msg = fmt.Sprintf("新证书无效（%s），已保留原生效站点与证书", siteErr.Error())
					siteStatus.Error = msg
					siteStatus.CertNotAfter = oldNotAfter
				}
				if firstSiteErr == "" {
					firstSiteErr = msg
				}
				statuses = append(statuses, siteStatus)
				continue
			}
			// Sibling site sharing this certKey failed validation; keep existing live site & cert metadata.
			if hasPriorLive {
				if !switching {
					rendered[targetPath] = oldData
					activePaths = append(activePaths, targetPath)
				}
				statuses = append(statuses, v2.ReverseProxySiteStatus{
					ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteActive, CertNotAfter: oldNotAfter,
				})
				continue
			}
			hasSiteError = true
			msg := "共享证书校验未通过，未导出证书"
			if firstSiteErr == "" {
				firstSiteErr = msg
			}
			statuses = append(statuses, v2.ReverseProxySiteStatus{
				ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteError, Error: msg,
			})
			continue
		}
		var content string
		if normalized.Engine == v2.ReverseProxyEngineCaddy {
			content, err = RenderCaddySite(site, sc.crtPath, sc.keyPath)
		} else {
			content, err = RenderNginxSite(site, sc.crtPath, sc.keyPath, m.nginxCFSnippetPath(), m.nginxAccessLog(), m.ipv6Supported())
		}
		if err != nil {
			hasSiteError = true
			if firstSiteErr == "" {
				firstSiteErr = err.Error()
			}
			statuses = append(statuses, v2.ReverseProxySiteStatus{
				ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteError, Error: err.Error(),
			})
			continue
		}
		rendered[targetPath] = []byte(content)
		activePaths = append(activePaths, targetPath)
		statuses = append(statuses, v2.ReverseProxySiteStatus{
			ID: site.ID, Domain: site.Domain, Status: v2.ReverseProxySiteActive, CertNotAfter: sc.notAfter,
		})
	}

	// Stage 3: abort atomically on any site error for a new config or engine switch
	// so partial updates never drift disk away from persistedState.
	if hasSiteError && !sameConfig {
		restoreCerts()
		for i := range statuses {
			if statuses[i].Status == v2.ReverseProxySiteActive {
				statuses[i].Status = v2.ReverseProxySiteError
				statuses[i].Error = "本次配置因其他站点证书或渲染错误已中止，节点仍运行上一版配置"
			}
		}
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusError
		res.Error = firstSiteErr
		res.SiteStatuses = statuses
		res.Capability = &cap
		return res
	}

	var rollbackApplied func() error
	var applyErr error
	if switching {
		rollbackApplied, applyErr = m.applySwitch(prev.ActiveEngine, normalized.Engine, rendered, activePaths, restoreCerts)
	} else if normalized.Engine == v2.ReverseProxyEngineCaddy {
		rollbackApplied, applyErr = m.applyCaddyTxn(rendered, true, restoreCerts)
	} else {
		rollbackApplied, applyErr = m.applyNginxTxn(rendered, activePaths, true, restoreCerts)
	}
	if applyErr != nil {
		var rbErr *rollbackFailedError
		rollbackFailed := errors.As(applyErr, &rbErr)
		restoreCerts()
		siteMsg := "应用失败已回滚，节点仍运行上一版配置"
		if rollbackFailed {
			siteMsg = "应用失败且旧引擎恢复失败，请检查节点服务状态"
		}
		for i := range statuses {
			if statuses[i].Status == v2.ReverseProxySiteActive {
				statuses[i].Status = v2.ReverseProxySiteError
				statuses[i].Error = siteMsg
			}
		}
		if sameConfig {
			m.recordFailureLocked(prev, applyErr.Error(), statuses)
		}
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusError
		res.Error = applyErr.Error()
		res.SiteStatuses = statuses
		res.Capability = &cap
		return res
	}
	if hasSiteError {
		// sameConfig == true: live sites were preserved; record last error so stale applies cannot mask it.
		m.recordFailureLocked(prev, firstSiteErr, statuses)
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusError
		res.Error = firstSiteErr
		res.SiteStatuses = statuses
		res.Capability = &cap
		return res
	}
	if err := m.saveState(persistedState{Config: normalized, ActiveEngine: normalized.Engine, LastError: "", LastSiteStatuses: statuses}); err != nil {
		msg := fmt.Sprintf("保存状态失败: %v", err)
		if rollbackApplied != nil {
			if rerr := rollbackApplied(); rerr != nil {
				msg = fmt.Sprintf("%s；且回滚旧配置失败: %v", msg, rerr)
			}
		}
		for i := range statuses {
			if statuses[i].Status == v2.ReverseProxySiteActive {
				statuses[i].Status = v2.ReverseProxySiteError
				statuses[i].Error = msg
			}
		}
		cap := m.probeCapabilityLocked()
		res.Status = v2.ReverseProxyStatusError
		res.Error = msg
		res.SiteStatuses = statuses
		res.Capability = &cap
		return res
	}
	cap := m.probeCapabilityLocked()
	res.Status = v2.ReverseProxyStatusOK
	res.Engine = normalized.Engine
	res.SiteStatuses = statuses
	res.Capability = &cap
	return res
}

type fileBackup struct {
	existed bool
	data    []byte
	mode    os.FileMode
	uid     int
	gid     int
}

func snapshotFiles(paths []string) map[string]fileBackup {
	out := make(map[string]fileBackup, len(paths))
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			out[p] = fileBackup{existed: false}
			continue
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			out[p] = fileBackup{existed: false}
			continue
		}
		uid, gid := 0, 0
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
		out[p] = fileBackup{existed: true, data: data, mode: fi.Mode().Perm(), uid: uid, gid: gid}
	}
	return out
}

func restoreFiles(backups map[string]fileBackup) {
	for path, b := range backups {
		if b.existed {
			if err := writeFileAtomic(path, b.data, b.mode); err == nil {
				_ = os.Chown(path, b.uid, b.gid)
			}
		} else {
			_ = os.Remove(path)
		}
	}
}

// writePreservingMeta keeps a pre-existing file's owner and mode (e.g. a 0600
// Caddyfile) so appending managed imports never widens read access.
func writePreservingMeta(path string, data []byte, mode os.FileMode) error {
	orig := mode
	uid, gid := -1, -1
	if fi, err := os.Stat(path); err == nil {
		orig = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	}
	if err := writeFileAtomic(path, data, orig); err != nil {
		return err
	}
	if uid >= 0 {
		_ = os.Chown(path, uid, gid)
	}
	return nil
}

func (m *Manager) managedSiteFiles(engine string) []string {
	var out []string
	if engine == v2.ReverseProxyEngineCaddy {
		entries, _ := os.ReadDir(m.opts.CaddySitesDir)
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".caddy") {
				out = append(out, filepath.Join(m.opts.CaddySitesDir, e.Name()))
			}
		}
	} else if engine == v2.ReverseProxyEngineNginx {
		entries, _ := os.ReadDir(m.opts.NginxConfDDir)
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "lite-plus-site-") && strings.HasSuffix(e.Name(), ".conf") {
				out = append(out, filepath.Join(m.opts.NginxConfDDir, e.Name()))
			}
		}
	}
	sort.Strings(out)
	return out
}

func findPrevSite(prev persistedState, site v2.ReverseProxySite) (v2.ReverseProxySite, bool) {
	if !prev.Config.Enabled {
		return v2.ReverseProxySite{}, false
	}
	for _, ps := range prev.Config.Sites {
		if !ps.Enabled {
			continue
		}
		if ps.Domain == site.Domain || (site.ID != "" && ps.ID == site.ID) {
			return ps, true
		}
	}
	return v2.ReverseProxySite{}, false
}

func (m *Manager) serviceState(engine string) (bool, error) {
	if _, ok := m.lookPath("systemctl"); !ok {
		return false, fmt.Errorf("未找到 systemctl，无法确认 %s 服务状态", engine)
	}
	out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "is-active", engine)
	state := strings.TrimSpace(out)
	if err == nil && state == "active" {
		return true, nil
	}
	switch state {
	case "inactive", "dead", "failed":
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("查询 %s 服务状态失败: %v (%s)", engine, err, firstLine(out))
	}
	return false, fmt.Errorf("查询 %s 服务状态返回未知值: %s", engine, state)
}

func existingExportedCertValid(crtPath, keyPath, domain string) (string, bool) {
	certPEM, err := os.ReadFile(crtPath)
	if err != nil {
		return "", false
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return "", false
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return "", false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now().UTC()
	if err != nil || leaf.NotBefore.After(now) || leaf.NotAfter.Before(now) || !certCoversDomain(leaf, domain) {
		return "", false
	}
	return leaf.NotAfter.UTC().Format(time.RFC3339), true
}

func (m *Manager) clearManagedSites(engine string, forceReload bool) (bool, error) {
	files := m.managedSiteFiles(engine)
	if len(files) == 0 && !forceReload {
		return false, nil
	}
	active, serr := m.serviceState(engine)
	if serr != nil {
		return false, serr
	}
	if active {
		if _, ok := m.lookPath(engine); !ok {
			return true, fmt.Errorf("服务 %s 仍在运行但未找到可执行文件，无法校验并重载停用", engine)
		}
	}
	backups := snapshotFiles(files)
	for _, f := range files {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			restoreFiles(backups)
			return active, err
		}
	}
	if !active {
		return false, nil
	}
	if err := m.reloadEngineValidated(engine); err != nil {
		restoreFiles(backups)
		return true, err
	}
	return true, nil
}

// reloadEngineValidated validates then reloads a running engine so a file
// change takes effect (or is confirmed still loadable after a restore).
func (m *Manager) reloadEngineValidated(engine string) error {
	if engine == v2.ReverseProxyEngineCaddy {
		if _, err := m.runCmd(rpCmdTimeout, nil, "caddy", "validate", "--config", m.opts.CaddyfilePath, "--adapter", "caddyfile"); err != nil {
			return err
		}
		_, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "reload", "caddy")
		return err
	}
	if _, err := m.runCmd(rpCmdTimeout, nil, "nginx", "-t"); err != nil {
		return err
	}
	return m.reloadNginxConfirmed()
}

// activateEngine reloads a running engine or starts it when it has sites to
// serve. Shared by the apply transactions and the engine-switch flow.
func (m *Manager) activateEngine(engine string, hasSites bool) error {
	active, serr := m.serviceState(engine)
	if serr != nil {
		return serr
	}
	if active {
		if engine == v2.ReverseProxyEngineCaddy {
			if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "reload", "caddy"); err != nil {
				return fmt.Errorf("Caddy 重载失败: %v (%s)", err, firstLine(out))
			}
			return nil
		}
		return m.reloadNginxConfirmed()
	}
	if !hasSites {
		return nil
	}
	if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "enable", "--now", engine); err != nil {
		if sout, serr := m.runCmd(rpCmdTimeout, nil, "systemctl", "start", engine); serr != nil {
			return fmt.Errorf("%s 启动失败: %v (%s / %s)", engine, serr, firstLine(out), firstLine(sout))
		}
	}
	return nil
}

// applySwitch switches engines as one transaction: validate the new engine's
// config before touching the old one, and restore the old engine if the new
// one cannot take over, so a failed switch never leaves both engines down.
func (m *Manager) applySwitch(oldEngine, newEngine string, rendered map[string][]byte, activePaths []string, restoreCerts func()) (func() error, error) {
	var rollbackNew func() error
	var validateErr error
	if newEngine == v2.ReverseProxyEngineCaddy {
		rollbackNew, validateErr = m.applyCaddyTxn(rendered, false, restoreCerts)
	} else {
		rollbackNew, validateErr = m.applyNginxTxn(rendered, activePaths, false, restoreCerts)
	}
	if validateErr != nil {
		if restoreCerts != nil {
			restoreCerts()
		}
		return nil, validateErr
	}
	oldWasActive, oerr := m.serviceState(oldEngine)
	if oerr != nil {
		if rollbackNew != nil {
			_ = rollbackNew()
		}
		if restoreCerts != nil {
			restoreCerts()
		}
		return nil, fmt.Errorf("无法确认旧引擎 %s 服务状态: %w", oldEngine, oerr)
	}
	newWasActive, nerr := m.serviceState(newEngine)
	if nerr != nil {
		if rollbackNew != nil {
			_ = rollbackNew()
		}
		if restoreCerts != nil {
			restoreCerts()
		}
		return nil, fmt.Errorf("无法确认新引擎 %s 服务状态: %w", newEngine, nerr)
	}
	oldBackup := snapshotFiles(m.managedSiteFiles(oldEngine))
	if _, err := m.clearManagedSites(oldEngine, true); err != nil {
		if rollbackNew != nil {
			_ = rollbackNew()
		}
		if restoreCerts != nil {
			restoreCerts()
		}
		return nil, fmt.Errorf("清理旧引擎 %s 托管站点失败: %w", oldEngine, err)
	}
	rollbackBeforeActivate := func() error {
		if rollbackNew != nil {
			_ = rollbackNew()
		}
		// Restore certs (including Caddy 0640 key mode/owner) before validating the old engine.
		if restoreCerts != nil {
			restoreCerts()
		}
		restoreFiles(oldBackup)
		if oldWasActive {
			return m.reloadEngineValidated(oldEngine)
		}
		return nil
	}
	if err := m.activateEngine(newEngine, len(rendered) > 0); err != nil {
		if rerr := rollbackBeforeActivate(); rerr != nil {
			return nil, &rollbackFailedError{cause: err, engine: oldEngine, recoverErr: rerr}
		}
		return nil, err
	}
	rollbackAfterActivate := func() error {
		var errs []error
		if rollbackNew != nil {
			if err := rollbackNew(); err != nil {
				errs = append(errs, err)
			}
		}
		if newWasActive {
			if err := m.reloadEngineValidated(newEngine); err != nil {
				errs = append(errs, fmt.Errorf("回滚释放新引擎 %s 监听失败: %w", newEngine, err))
			}
		} else if len(rendered) > 0 {
			if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "stop", newEngine); err != nil {
				errs = append(errs, fmt.Errorf("回滚停止新引擎 %s 失败: %v (%s)", newEngine, err, firstLine(out)))
			}
		}
		// Always restore certs and old site files even if stopping the new engine failed.
		if restoreCerts != nil {
			restoreCerts()
		}
		restoreFiles(oldBackup)
		if oldWasActive {
			if err := m.reloadEngineValidated(oldEngine); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	return rollbackAfterActivate, nil
}

func (m *Manager) applyCaddyTxn(rendered map[string][]byte, activate bool, restoreCerts func()) (func() error, error) {
	commonText, err := RenderCaddyCommon(m.caddyAccessLog())
	if err != nil {
		return nil, err
	}
	existingCaddyfile := ""
	if raw, rerr := os.ReadFile(m.opts.CaddyfilePath); rerr == nil {
		existingCaddyfile = string(raw)
	}
	sitesGlob := filepath.Join(m.opts.CaddySitesDir, "*.caddy")
	nextCaddyfile, caddyfileChanged := EnsureCaddyfileImports(existingCaddyfile, m.opts.CaddyCommonPath, sitesGlob)

	existingSites := m.managedSiteFiles(v2.ReverseProxyEngineCaddy)
	backupSet := map[string]struct{}{
		m.opts.CaddyCommonPath: {},
		m.opts.CaddyfilePath:   {},
	}
	for _, p := range existingSites {
		backupSet[p] = struct{}{}
	}
	for p := range rendered {
		backupSet[p] = struct{}{}
	}
	backupPaths := make([]string, 0, len(backupSet))
	for p := range backupSet {
		backupPaths = append(backupPaths, p)
	}
	backups := snapshotFiles(backupPaths)
	wasActive := false
	if activate {
		var serr error
		wasActive, serr = m.serviceState(v2.ReverseProxyEngineCaddy)
		if serr != nil {
			if restoreCerts != nil {
				restoreCerts()
			}
			return nil, serr
		}
	}

	rollback := func(cause error) (func() error, error) {
		if activate && restoreCerts != nil {
			restoreCerts()
		}
		restoreFiles(backups)
		if activate && wasActive {
			if rerr := m.reloadEngineValidated(v2.ReverseProxyEngineCaddy); rerr != nil {
				return nil, &rollbackFailedError{cause: cause, engine: v2.ReverseProxyEngineCaddy, recoverErr: rerr}
			}
		}
		return nil, cause
	}

	if err := writeFileAtomic(m.opts.CaddyCommonPath, []byte(commonText), 0o644); err != nil {
		return rollback(fmt.Errorf("写入 Caddy 公共配置失败: %w", err))
	}
	for _, p := range existingSites {
		if _, keep := rendered[p]; !keep {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return rollback(fmt.Errorf("清理旧 Caddy 站点失败: %w", err))
			}
		}
	}
	for p, data := range rendered {
		if err := writeFileAtomic(p, data, 0o644); err != nil {
			return rollback(fmt.Errorf("写入 Caddy 站点配置失败: %w", err))
		}
	}
	if caddyfileChanged {
		if err := writePreservingMeta(m.opts.CaddyfilePath, []byte(nextCaddyfile), 0o644); err != nil {
			return rollback(fmt.Errorf("更新 Caddyfile 失败: %w", err))
		}
	}
	if out, err := m.runCmd(rpCmdTimeout, nil, "caddy", "validate", "--config", m.opts.CaddyfilePath, "--adapter", "caddyfile"); err != nil {
		return rollback(fmt.Errorf("Caddy 配置校验失败: %s", firstLine(out)))
	}
	if !activate {
		return func() error {
			restoreFiles(backups)
			return nil
		}, nil
	}
	if err := m.activateEngine(v2.ReverseProxyEngineCaddy, len(rendered) > 0); err != nil {
		return rollback(err)
	}
	return func() error {
		if restoreCerts != nil {
			restoreCerts()
		}
		restoreFiles(backups)
		if wasActive {
			return m.reloadEngineValidated(v2.ReverseProxyEngineCaddy)
		}
		if len(rendered) > 0 {
			if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "stop", v2.ReverseProxyEngineCaddy); err != nil {
				return fmt.Errorf("回滚停止 %s 失败: %v (%s)", v2.ReverseProxyEngineCaddy, err, firstLine(out))
			}
		}
		return nil
	}, nil
}

func (m *Manager) applyNginxTxn(rendered map[string][]byte, activePaths []string, activate bool, restoreCerts func()) (func() error, error) {
	commonText, err := RenderNginxCommon(m.nginxAccessLog(), true)
	if err != nil {
		return nil, err
	}
	cfSnippet := RenderNginxCloudflareSnippet(DefaultCloudflareCIDRs)

	commonPath := m.nginxCommonPath()
	cfPath := m.nginxCFSnippetPath()
	existingSites := m.managedSiteFiles(v2.ReverseProxyEngineNginx)
	backupSet := map[string]struct{}{
		commonPath: {},
		cfPath:     {},
	}
	for _, p := range existingSites {
		backupSet[p] = struct{}{}
	}
	for p := range rendered {
		backupSet[p] = struct{}{}
	}
	backupPaths := make([]string, 0, len(backupSet))
	for p := range backupSet {
		backupPaths = append(backupPaths, p)
	}
	backups := snapshotFiles(backupPaths)
	wasActive := false
	if activate {
		var serr error
		wasActive, serr = m.serviceState(v2.ReverseProxyEngineNginx)
		if serr != nil {
			if restoreCerts != nil {
				restoreCerts()
			}
			return nil, serr
		}
	}

	rollback := func(cause error) (func() error, error) {
		if activate && restoreCerts != nil {
			restoreCerts()
		}
		restoreFiles(backups)
		if activate && wasActive {
			if rerr := m.reloadEngineValidated(v2.ReverseProxyEngineNginx); rerr != nil {
				return nil, &rollbackFailedError{cause: cause, engine: v2.ReverseProxyEngineNginx, recoverErr: rerr}
			}
		}
		return nil, cause
	}

	if err := writeFileAtomic(commonPath, []byte(commonText), 0o644); err != nil {
		return rollback(fmt.Errorf("写入 Nginx 公共配置失败: %w", err))
	}
	if err := writeFileAtomic(cfPath, []byte(cfSnippet), 0o644); err != nil {
		return rollback(fmt.Errorf("写入 Cloudflare 回源配置失败: %w", err))
	}
	for _, p := range existingSites {
		if _, keep := rendered[p]; !keep {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return rollback(fmt.Errorf("清理旧 Nginx 站点失败: %w", err))
			}
		}
	}
	for p, data := range rendered {
		if err := writeFileAtomic(p, data, 0o644); err != nil {
			return rollback(fmt.Errorf("写入 Nginx 站点配置失败: %w", err))
		}
	}
	if out, err := m.runCmd(rpCmdTimeout, nil, "nginx", "-t"); err != nil {
		return rollback(fmt.Errorf("Nginx 配置校验失败: %s", firstLine(out)))
	}
	if len(activePaths) > 0 {
		dump, err := m.runCmd(rpCmdTimeout, nil, "nginx", "-T")
		if err != nil {
			return rollback(fmt.Errorf("Nginx 完整配置检查失败: %s", firstLine(err.Error())))
		}
		for _, p := range activePaths {
			marker := "configuration file " + p + ":"
			if !strings.Contains(dump, marker) {
				return rollback(fmt.Errorf("站点配置 %s 未被 Nginx 主配置加载，请检查 %s 是否 include conf.d/*.conf", p, m.opts.NginxMainConf))
			}
		}
	}
	if !activate {
		return func() error {
			restoreFiles(backups)
			return nil
		}, nil
	}
	if err := m.activateEngine(v2.ReverseProxyEngineNginx, len(rendered) > 0); err != nil {
		return rollback(err)
	}
	return func() error {
		if restoreCerts != nil {
			restoreCerts()
		}
		restoreFiles(backups)
		if wasActive {
			return m.reloadEngineValidated(v2.ReverseProxyEngineNginx)
		}
		if len(rendered) > 0 {
			if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "stop", v2.ReverseProxyEngineNginx); err != nil {
				return fmt.Errorf("回滚停止 %s 失败: %v (%s)", v2.ReverseProxyEngineNginx, err, firstLine(out))
			}
		}
		return nil
	}, nil
}

func (m *Manager) reloadNginxConfirmed() error {
	mainOut, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "show", "-p", "MainPID", "--value", "nginx")
	if err != nil {
		return fmt.Errorf("无法获取 Nginx 主进程 PID")
	}
	mainPID := strings.TrimSpace(mainOut)
	if pidNum, perr := strconv.Atoi(mainPID); perr != nil || pidNum <= 1 {
		return fmt.Errorf("Nginx 主进程 PID 异常: %s", mainPID)
	}
	beforeOut, err := m.runCmd(rpCmdTimeout, nil, "pgrep", "-P", mainPID)
	if err != nil {
		return fmt.Errorf("无法获取重载前 Nginx worker PID")
	}
	beforeSet := parsePIDSet(beforeOut)
	if len(beforeSet) == 0 {
		return fmt.Errorf("重载前未观察到 Nginx worker 进程")
	}
	if out, err := m.runCmd(rpCmdTimeout, nil, "systemctl", "reload", "nginx"); err != nil {
		return fmt.Errorf("systemctl reload nginx 失败: %s", firstLine(out))
	}
	if active, serr := m.serviceState(v2.ReverseProxyEngineNginx); serr != nil {
		return serr
	} else if !active {
		return fmt.Errorf("重载后 Nginx 服务未处于运行状态")
	}
	for i := 0; i < 50; i++ {
		afterOut, _ := m.runCmd(rpCmdTimeout, nil, "pgrep", "-P", mainPID)
		for pid := range parsePIDSet(afterOut) {
			if _, old := beforeSet[pid]; !old {
				return nil
			}
		}
		time.Sleep(m.opts.ReloadPollInterval)
	}
	return fmt.Errorf("10s 内未观察到新的 Nginx worker 进程，重载可能未生效")
}

func parsePIDSet(out string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, tok := range strings.Fields(out) {
		if _, err := strconv.Atoi(tok); err == nil {
			set[tok] = struct{}{}
		}
	}
	return set
}
