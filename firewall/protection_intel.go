package firewall

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

const (
	protectionIntelListFile   = "protection-intel.txt"
	protectionIntelMetaFile   = "protection-intel-meta.json"
	intelDefaultMinEntries    = 1000
	intelCustomMinEntries     = 1
	intelMaxEntries           = 300000
	intelMaxBytes             = 32 << 20
	intelHTTPTimeout          = 60 * time.Second
	intelSchedulerCheckPeriod = 10 * time.Minute
)

type intelSyncCall struct {
	done chan struct{}
	rev  uint64
	res  v2.ProtectionResultParams
}

var (
	intelFetchTimeout = intelHTTPTimeout
	intelHTTPClient   = &http.Client{Timeout: intelHTTPTimeout}
	intelSyncCallMu   sync.Mutex
	intelSyncActive   *intelSyncCall
	intelSchedMu      sync.Mutex
	intelSchedStop    chan struct{}
	intelSchedKey     string
	intelNeedsCleanup bool
	intelCGNAT        = netip.MustParsePrefix("100.64.0.0/10")
)

type persistedIntelMeta struct {
	Status    v2.ProtectionIntelStatus `json:"status"`
	SourceURL string                   `json:"source_url,omitempty"`
	CommitURL string                   `json:"commit_url,omitempty"`
	AppliedFP string                   `json:"applied_fp,omitempty"`
}

func intelFeedSHA256(ipv4, ipv6 []string) string {
	h := sha256.New()
	for _, ip := range ipv4 {
		h.Write([]byte(ip))
		h.Write([]byte{'\n'})
	}
	for _, ip := range ipv6 {
		h.Write([]byte(ip))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func intelAppliedFP(snapshotSHA256 string, whitelist []string) string {
	seen := map[string]struct{}{}
	entries := make([]string, 0, len(whitelist))
	for _, raw := range whitelist {
		if entry, ok := v2.NormalizeProtectionWhitelistEntry(raw); ok {
			if _, dup := seen[entry]; !dup {
				seen[entry] = struct{}{}
				entries = append(entries, entry)
			}
		}
	}
	sort.Strings(entries)
	h := sha256.New()
	h.Write([]byte(snapshotSHA256))
	h.Write([]byte{0})
	for _, entry := range entries {
		h.Write([]byte(entry))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func clearIntelAppliedMetaLocked() {
	if _, err := os.Stat(protectionIntelMetaPath()); err != nil {
		return
	}
	meta := loadIntelMeta()
	meta.AppliedFP = ""
	meta.Status.Enabled = false
	meta.Status.Active = false
	_ = saveIntelMeta(meta)
}

func protectionIntelListPath() string {
	return filepath.Join(filepath.Dir(statePath()), protectionIntelListFile)
}

func protectionIntelMetaPath() string {
	return filepath.Join(filepath.Dir(statePath()), protectionIntelMetaFile)
}

func intelEnabled(cfg v2.ProtectionConfig) bool {
	return cfg.Intel != nil && cfg.Intel.Enabled
}

func effectiveIntelConfig(cfg *v2.ProtectionIntelConfig) (srcURL, commitURL string, interval time.Duration, minEntries int) {
	hours := v2.DefaultProtectionIntelIntervalHours
	if cfg != nil && cfg.SyncIntervalHours > 0 {
		hours = cfg.SyncIntervalHours
	}
	interval = time.Duration(hours) * time.Hour
	if cfg == nil || strings.TrimSpace(cfg.SourceURL) == "" {
		return v2.DefaultProtectionIntelSourceURL, v2.DefaultProtectionIntelCommitURL, interval, intelDefaultMinEntries
	}
	return strings.TrimSpace(cfg.SourceURL), strings.TrimSpace(cfg.CommitURL), interval, intelCustomMinEntries
}

func loadIntelMeta() persistedIntelMeta {
	raw, err := os.ReadFile(protectionIntelMetaPath())
	if err != nil || len(raw) == 0 {
		return persistedIntelMeta{}
	}
	var meta persistedIntelMeta
	if json.Unmarshal(raw, &meta) != nil {
		return persistedIntelMeta{}
	}
	return meta
}

func saveIntelMeta(meta persistedIntelMeta) error {
	if err := os.MkdirAll(filepath.Dir(protectionIntelMetaPath()), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	tmp := protectionIntelMetaPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, protectionIntelMetaPath())
}

func loadProtectionIntelSnapshot() (ipv4, ipv6 []string, err error) {
	raw, err := os.ReadFile(protectionIntelListPath())
	if err != nil {
		return nil, nil, err
	}
	return parseIntelFeedBytes(raw, 0, intelMaxEntries)
}

func stageProtectionIntelSnapshot(ipv4, ipv6 []string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(protectionIntelListPath()), 0o755); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, ip := range ipv4 {
		b.WriteString(ip)
		b.WriteByte('\n')
	}
	for _, ip := range ipv6 {
		b.WriteString(ip)
		b.WriteByte('\n')
	}
	tmp := protectionIntelListPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return "", err
	}
	return tmp, nil
}

func saveProtectionIntelSnapshot(ipv4, ipv6 []string) error {
	tmp, err := stageProtectionIntelSnapshot(ipv4, ipv6)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, protectionIntelListPath()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func intelCleanupPendingLocked(state *persistedProtection) bool {
	if state != nil && state.RuntimeEnabled && state.Config.Enabled && intelEnabled(state.Config) {
		return false
	}
	if intelNeedsCleanup {
		return true
	}
	if _, err := os.Stat(bootPath(protectionIntelBootFile)); err == nil {
		return true
	}
	if runtime.GOOS == "linux" && protectionIntelDropin != "" {
		if _, err := os.Stat(protectionIntelDropin); err == nil {
			return true
		}
	}
	meta := loadIntelMeta()
	return meta.Status.Active || meta.AppliedFP != ""
}

func currentProtectionIntelStatusLocked(state *persistedProtection) *v2.ProtectionIntelStatus {
	meta := loadIntelMeta()
	st := meta.Status
	st.Enabled = state != nil && state.Config.Enabled && intelEnabled(state.Config)
	if runtime.GOOS == "linux" && lookPath("nft") {
		if live, err := probeIntelTableLive(); err != nil {
			st.Active = meta.Status.Active || intelNeedsCleanup
		} else {
			st.Active = live
		}
	} else if !st.Enabled || state == nil || !state.RuntimeEnabled {
		st.Active = false
	}
	return &st
}

func applyCachedProtectionIntelLocked(state *persistedProtection) error {
	if state == nil || !state.RuntimeEnabled || !state.Config.Enabled || !intelEnabled(state.Config) {
		return nil
	}
	ipv4, ipv6, err := loadProtectionIntelSnapshot()
	if err != nil {
		return err
	}
	if len(ipv4) == 0 && len(ipv6) == 0 {
		return nil
	}
	if err := applyProtectionIntelLocked(ipv4, ipv6, state.Config.Whitelist); err != nil {
		return err
	}
	meta := loadIntelMeta()
	if meta.Status.SHA256 == "" {
		meta.Status.SHA256 = intelFeedSHA256(ipv4, ipv6)
	}
	meta.AppliedFP = intelAppliedFP(meta.Status.SHA256, state.Config.Whitelist)
	meta.Status.Enabled = true
	meta.Status.Active = true
	meta.Status.IPv4Count = len(ipv4)
	meta.Status.IPv6Count = len(ipv6)
	state.IntelMeta = &meta.Status
	_ = saveIntelMeta(meta)
	return nil
}

func stopProtectionIntelScheduler() {
	intelSchedMu.Lock()
	if intelSchedStop != nil {
		close(intelSchedStop)
		intelSchedStop = nil
		intelSchedKey = ""
	}
	intelSchedMu.Unlock()
}

func ensureProtectionIntelScheduler(srcURL, commitURL string, interval time.Duration) {
	key := srcURL + "\x00" + commitURL + "\x00" + interval.String()
	intelSchedMu.Lock()
	if intelSchedStop != nil && intelSchedKey == key {
		intelSchedMu.Unlock()
		return
	}
	if intelSchedStop != nil {
		close(intelSchedStop)
	}
	stop := make(chan struct{})
	intelSchedStop = stop
	intelSchedKey = key
	intelSchedMu.Unlock()

	go runProtectionIntelScheduler(stop, srcURL, commitURL, interval)
}

func reconcileProtectionIntelLocked(state *persistedProtection, forceApply bool) error {
	if state == nil || !state.RuntimeEnabled || !state.Config.Enabled || !intelEnabled(state.Config) {
		stopProtectionIntelScheduler()
		return disableProtectionIntelLocked()
	}
	if runtime.GOOS != "linux" {
		stopProtectionIntelScheduler()
		return nil
	}
	srcURL, commitURL, interval, _ := effectiveIntelConfig(state.Config.Intel)
	meta := loadIntelMeta()
	wantFP := intelAppliedFP(meta.Status.SHA256, state.Config.Whitelist)
	live, probeErr := probeIntelTableLive()
	needApply := forceApply || (probeErr == nil && !live) || (meta.AppliedFP != "" && meta.AppliedFP != wantFP)
	if needApply {
		if err := applyCachedProtectionIntelLocked(state); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	ensureProtectionIntelScheduler(srcURL, commitURL, interval)
	return nil
}

func runProtectionIntelScheduler(stop <-chan struct{}, srcURL, commitURL string, interval time.Duration) {
	if intelSyncDue(srcURL, commitURL, interval, time.Now().UTC()) {
		_ = ProtectionSyncIntel()
	}
	ticker := time.NewTicker(intelSchedulerCheckPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			if intelSyncDue(srcURL, commitURL, interval, now.UTC()) {
				_ = ProtectionSyncIntel()
			}
		}
	}
}

func intelSyncDue(srcURL, commitURL string, interval time.Duration, now time.Time) bool {
	meta := loadIntelMeta()
	if meta.SourceURL != srcURL || meta.CommitURL != commitURL {
		return true
	}
	if meta.Status.IPv4Count == 0 && meta.Status.IPv6Count == 0 {
		return true
	}
	last := parseProtectionTime(meta.Status.LastSyncAt)
	if last.IsZero() {
		return true
	}
	return now.Sub(last) >= interval
}

func ProtectionSyncIntel() v2.ProtectionResultParams {
	for {
		opMu.Lock()
		wantRev := loadProtection().Config.Revision
		opMu.Unlock()

		intelSyncCallMu.Lock()
		if call := intelSyncActive; call != nil {
			intelSyncCallMu.Unlock()
			<-call.done
			opMu.Lock()
			curRev := loadProtection().Config.Revision
			opMu.Unlock()
			if curRev == call.rev {
				return call.res
			}
			continue
		}
		call := &intelSyncCall{done: make(chan struct{}), rev: wantRev}
		intelSyncActive = call
		intelSyncCallMu.Unlock()

		return func() (out v2.ProtectionResultParams) {
			defer func() {
				intelSyncCallMu.Lock()
				call.res = out
				close(call.done)
				intelSyncActive = nil
				intelSyncCallMu.Unlock()
			}()
			return runProtectionSyncIntel()
		}()
	}
}

func runProtectionSyncIntel() v2.ProtectionResultParams {
	result := v2.ProtectionResultParams{Kind: v2.ProtectionKindSyncIntel}
	if runtime.GOOS != "linux" {
		result.Status = v2.ProtectionStatusUnsupported
		result.Error = "此防护功能需要 Linux nftables"
		return result
	}

	opMu.Lock()
	state := loadProtection()
	if !state.RuntimeEnabled || !state.Config.Enabled || !intelEnabled(state.Config) {
		st := currentProtectionIntelStatusLocked(state)
		opMu.Unlock()
		result.Status = v2.ProtectionStatusError
		result.Error = "请先启用服务防护和威胁情报黑名单"
		result.Intel = st
		return result
	}
	intelCfg := *state.Config.Intel
	rev := state.Config.Revision
	opMu.Unlock()

	srcURL, commitURL, _, minEntries := effectiveIntelConfig(&intelCfg)
	now := time.Now().UTC()
	fetched, fetchErr := fetchProtectionIntel(srcURL, commitURL, minEntries)

	opMu.Lock()
	state = loadProtection()
	if !state.RuntimeEnabled || !state.Config.Enabled || !intelEnabled(state.Config) {
		st := currentProtectionIntelStatusLocked(state)
		opMu.Unlock()
		result.Status = v2.ProtectionStatusError
		result.Error = "同步完成时威胁情报已被关闭"
		result.Intel = st
		return result
	}
	curSrcURL, curCommitURL, _, _ := effectiveIntelConfig(state.Config.Intel)
	if state.Config.Revision != rev || curSrcURL != srcURL || curCommitURL != commitURL {
		st := currentProtectionIntelStatusLocked(state)
		opMu.Unlock()
		result.Status = v2.ProtectionStatusError
		result.Error = "同步期间威胁情报配置已变更，已忽略旧源结果"
		result.Intel = st
		return result
	}

	meta := loadIntelMeta()
	meta.Status.Enabled = true
	meta.Status.LastAttemptAt = now.Format(time.RFC3339Nano)
	failSync := func(errMsg string) v2.ProtectionResultParams {
		meta.Status.LastError = truncateIntelErr(errMsg, 320)
		_ = saveIntelMeta(meta)
		st := meta.Status
		cfgRev := state.Config.Revision
		opMu.Unlock()
		enqueueProtectionReport(v2.ProtectionReportParams{
			Kind:      v2.ProtectionKindReport,
			Intel:     &st,
			ConfigRev: cfgRev,
		})
		result.Status = v2.ProtectionStatusError
		result.Error = meta.Status.LastError
		result.Intel = &st
		return result
	}
	if fetchErr != nil {
		return failSync(fetchErr.Error())
	}
	tmpPath, err := stageProtectionIntelSnapshot(fetched.ipv4, fetched.ipv6)
	if err != nil {
		return failSync("保存情报快照失败: " + err.Error())
	}
	if err := applyProtectionIntelLocked(fetched.ipv4, fetched.ipv6, state.Config.Whitelist); err != nil {
		_ = os.Remove(tmpPath)
		return failSync(err.Error())
	}
	if err := os.Rename(tmpPath, protectionIntelListPath()); err != nil {
		_ = os.Remove(tmpPath)
		if oldV4, oldV6, loadErr := loadProtectionIntelSnapshot(); loadErr == nil && (len(oldV4) > 0 || len(oldV6) > 0) {
			_ = applyProtectionIntelLocked(oldV4, oldV6, state.Config.Whitelist)
		} else {
			_ = disableProtectionIntelLocked()
		}
		return failSync("提交情报快照失败: " + err.Error())
	}
	meta.SourceURL = srcURL
	meta.CommitURL = commitURL
	meta.AppliedFP = intelAppliedFP(fetched.sha256, state.Config.Whitelist)
	meta.Status = v2.ProtectionIntelStatus{
		Enabled:       true,
		Active:        true,
		IPv4Count:     len(fetched.ipv4),
		IPv6Count:     len(fetched.ipv6),
		LastSyncAt:    now.Format(time.RFC3339Nano),
		LastAttemptAt: now.Format(time.RFC3339Nano),
		SourceCommit:  fetched.commit,
		SHA256:        fetched.sha256,
	}
	state.IntelMeta = &meta.Status
	_ = saveIntelMeta(meta)
	_ = saveProtection(state)
	st := meta.Status
	cfgRev := state.Config.Revision
	opMu.Unlock()

	enqueueProtectionReport(v2.ProtectionReportParams{
		Kind:      v2.ProtectionKindReport,
		Intel:     &st,
		ConfigRev: cfgRev,
	})
	result.Status = v2.ProtectionStatusOK
	result.Intel = &st
	return result
}

type fetchedIntel struct {
	ipv4   []string
	ipv6   []string
	commit string
	sha256 string
}

func fetchProtectionIntel(sourceURL, commitURL string, minEntries int) (fetchedIntel, error) {
	if _, err := v2.NormalizeProtectionIntelConfig(&v2.ProtectionIntelConfig{SourceURL: sourceURL, CommitURL: commitURL}); err != nil {
		return fetchedIntel{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), intelFetchTimeout)
	defer cancel()
	commit := ""
	targetURL := sourceURL
	if strings.Contains(sourceURL, "{commit}") && commitURL != "" {
		resolved, err := resolveIntelCommit(ctx, commitURL)
		if err != nil {
			return fetchedIntel{}, fmt.Errorf("解析情报 commit 失败: %w", err)
		}
		commit = resolved
		targetURL = strings.ReplaceAll(sourceURL, "{commit}", commit)
	}
	body, err := intelHTTPGet(ctx, targetURL)
	if err != nil {
		return fetchedIntel{}, fmt.Errorf("下载情报黑名单失败: %w", err)
	}
	ipv4, ipv6, err := parseIntelFeedBytes(body, minEntries, intelMaxEntries)
	if err != nil {
		return fetchedIntel{}, err
	}
	return fetchedIntel{
		ipv4:   ipv4,
		ipv6:   ipv6,
		commit: commit,
		sha256: intelFeedSHA256(ipv4, ipv6),
	}, nil
}

func intelHTTPGet(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Lite-Plus-Agent")
	resp, err := intelHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, intelMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > intelMaxBytes {
		return nil, fmt.Errorf("情报文件超过大小上限 (%d bytes)", intelMaxBytes)
	}
	return data, nil
}

func resolveIntelCommit(ctx context.Context, commitURL string) (string, error) {
	body, err := intelHTTPGet(ctx, commitURL)
	if err != nil {
		return "", err
	}
	type shaOnly struct {
		SHA string `json:"sha"`
	}
	var list []shaOnly
	if json.Unmarshal(body, &list) == nil && len(list) > 0 && validCommitSHA(list[0].SHA) {
		return list[0].SHA, nil
	}
	var one shaOnly
	if json.Unmarshal(body, &one) == nil && validCommitSHA(one.SHA) {
		return one.SHA, nil
	}
	return "", fmt.Errorf("无法解析有效的 commit SHA")
}

func validCommitSHA(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func parseIntelFeedBytes(raw []byte, minEntries, maxEntries int) (ipv4, ipv6 []string, err error) {
	seen4 := map[netip.Addr]struct{}{}
	seen6 := map[netip.Addr]struct{}{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		addr, ok := parseIntelAddr(line)
		if !ok || !isPublicIntelAddr(addr) {
			continue
		}
		if addr.Is4() {
			seen4[addr] = struct{}{}
		} else {
			seen6[addr] = struct{}{}
		}
		if maxEntries > 0 && len(seen4)+len(seen6) > maxEntries {
			return nil, nil, fmt.Errorf("情报条目数超过上限 %d", maxEntries)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("解析情报列表失败: %w", err)
	}
	total := len(seen4) + len(seen6)
	if total < minEntries {
		return nil, nil, fmt.Errorf("情报有效条目不足（%d < %d）", total, minEntries)
	}
	ipv4 = make([]string, 0, len(seen4))
	for a := range seen4 {
		ipv4 = append(ipv4, a.String())
	}
	sort.Strings(ipv4)
	ipv6 = make([]string, 0, len(seen6))
	for a := range seen6 {
		ipv6 = append(ipv6, a.String())
	}
	sort.Strings(ipv6)
	return ipv4, ipv6, nil
}

func parseIntelAddr(line string) (netip.Addr, bool) {
	if strings.Contains(line, "/") {
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return netip.Addr{}, false
		}
		addr := p.Addr()
		if addr.Is4() && p.Bits() == 32 {
			return addr, true
		}
		if addr.Is6() && !addr.Is4In6() && p.Bits() == 128 {
			return addr, true
		}
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(line)
	if err != nil || addr.Is4In6() {
		return netip.Addr{}, false
	}
	return addr, true
}

func isPublicIntelAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Is4In6() {
		return false
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if addr.Is4() && intelCGNAT.Contains(addr) {
		return false
	}
	return true
}

func truncateIntelErr(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && (s[end]&0xC0) == 0x80 {
		end--
	}
	return s[:end] + "..."
}
