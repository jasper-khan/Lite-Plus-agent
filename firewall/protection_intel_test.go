package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func TestParseIntelFeedFiltersPrivateAndEnforcesBounds(t *testing.T) {
	raw := strings.Join([]string{
		"# comment line",
		"10.0.0.1",
		"192.168.1.2",
		"172.16.0.5",
		"127.0.0.1",
		"100.64.0.10",
		"169.254.1.1",
		"224.0.0.1",
		"::1",
		"fe80::1",
		"192.0.2.20 # trailing comment",
		"192.0.2.20",
		"198.51.100.7/32",
		"2001:db8:1::9",
		"2001:db8:1::/64",
		"not-an-ip",
	}, "\n")
	v4, v6, err := parseIntelFeedBytes([]byte(raw), 1, 100)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if strings.Join(v4, ",") != "192.0.2.20,198.51.100.7" {
		t.Fatalf("unexpected v4: %v", v4)
	}
	if strings.Join(v6, ",") != "2001:db8:1::9" {
		t.Fatalf("unexpected v6: %v", v6)
	}
	if _, _, err := parseIntelFeedBytes([]byte(raw), 10, 100); err == nil {
		t.Fatal("expected minEntries failure")
	}
	if _, _, err := parseIntelFeedBytes([]byte(raw), 1, 2); err == nil {
		t.Fatal("expected maxEntries failure")
	}
}

func TestFetchProtectionIntelResolvesCommitAndKeepsPriorSnapshotOnError(t *testing.T) {
	t.Setenv("AGENT_DATA_DIR", t.TempDir())
	sha := "abcdef1234567890abcdef1234567890abcdef12"
	failFeed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/commits":
			fmt.Fprintf(w, `[{"sha":"%s"}]`, sha)
		case "/feed/" + sha:
			if failFeed {
				http.Error(w, "boom", http.StatusBadGateway)
				return
			}
			fmt.Fprintln(w, "192.0.2.10")
			fmt.Fprintln(w, "198.51.100.11")
			fmt.Fprintln(w, "10.0.0.5")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prev := intelHTTPClient
	intelHTTPClient = srv.Client()
	defer func() { intelHTTPClient = prev }()

	fetched, err := fetchProtectionIntel(srv.URL+"/feed/{commit}", srv.URL+"/commits", 1)
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if fetched.commit != sha || len(fetched.ipv4) != 2 || fetched.sha256 == "" {
		t.Fatalf("unexpected fetched: %+v", fetched)
	}

	state := loadProtection()
	state.RuntimeEnabled = true
	state.Config = v2.ProtectionConfig{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel: &v2.ProtectionIntelConfig{
			Enabled:           true,
			SourceURL:         srv.URL + "/feed/{commit}",
			CommitURL:         srv.URL + "/commits",
			SyncIntervalHours: 6,
		},
	}
	if err := saveProtection(state); err != nil {
		t.Fatal(err)
	}
	if err := saveProtectionIntelSnapshot(fetched.ipv4, fetched.ipv6); err != nil {
		t.Fatal(err)
	}
	if err := saveIntelMeta(persistedIntelMeta{
		SourceURL: state.Config.Intel.SourceURL,
		CommitURL: state.Config.Intel.CommitURL,
		Status: v2.ProtectionIntelStatus{
			Enabled:      true,
			Active:       true,
			IPv4Count:    len(fetched.ipv4),
			LastSyncAt:   time.Now().UTC().Format(time.RFC3339Nano),
			SourceCommit: sha,
			SHA256:       fetched.sha256,
		},
	}); err != nil {
		t.Fatal(err)
	}

	failFeed = true
	res := ProtectionSyncIntel()
	if res.Status != v2.ProtectionStatusError || res.Intel == nil {
		t.Fatalf("expected error result with intel status, got %+v", res)
	}
	if res.Intel.IPv4Count != 2 || res.Intel.SourceCommit != sha || res.Intel.LastError == "" {
		t.Fatalf("prior snapshot metadata must be preserved on error: %+v", res.Intel)
	}
	v4, _, err := loadProtectionIntelSnapshot()
	if err != nil || len(v4) != 2 {
		t.Fatalf("snapshot overwritten on error: %v %v", v4, err)
	}
}

func setupFakeNft(t *testing.T) (dir string, setLive func(bool), setDeleteFail func(bool), setListTimeout func(bool), readCounts func() (checks, commits, deletes int), readLastScript func() string) {
	t.Helper()
	dir = t.TempDir()
	binDir := filepath.Join(dir, "bin")
	dropinDir := filepath.Join(dir, "nftables.d")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dropinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origPrivCheck := privilegedCheck
	privilegedCheck = func() bool { return true }
	origDropinDir := nftablesDropinDir
	origProtDropin := protectionDropin
	origIntelDropin := protectionIntelDropin
	nftablesDropinDir = dropinDir
	protectionDropin = filepath.Join(dropinDir, "lite-plus-protection.nft")
	protectionIntelDropin = filepath.Join(dropinDir, "lite-plus-protection-intel.nft")

	liveFile := filepath.Join(dir, "intel_live")
	delFailFile := filepath.Join(dir, "del_fail")
	listTimeoutFile := filepath.Join(dir, "list_timeout")
	checkLog := filepath.Join(dir, "checks.log")
	commitLog := filepath.Join(dir, "commits.log")
	deleteLog := filepath.Join(dir, "deletes.log")
	lastScript := filepath.Join(dir, "last_script.nft")

	if runtime.GOOS == "linux" {
		script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "nftables v1.0.6 (fake)"
  exit 0
fi
if [ "$1" = "list" ] && [ "$2" = "table" ] && [ "$3" = "inet" ] && [ "$4" = "%s" ]; then
  if [ -f "%s" ]; then
    echo "firewall command timed out" >&2
    exit 1
  fi
  if [ -f "%s" ]; then
    echo "table inet %s {"
    exit 0
  fi
  echo "Error: No such file or directory" >&2
  exit 1
fi
if [ "$1" = "list" ] && [ "$2" = "table" ] && [ "$3" = "inet" ] && [ "$4" = "%s" ]; then
  echo "table inet %s {"
  exit 0
fi
if [ "$1" = "list" ] && [ "$2" = "set" ]; then
  exit 0
fi
if [ "$1" = "list" ] && [ "$2" = "tables" ]; then
  exit 0
fi
if [ "$1" = "delete" ] && [ "$2" = "table" ] && [ "$3" = "inet" ] && [ "$4" = "%s" ]; then
  echo 1 >> "%s"
  if [ -f "%s" ]; then
    echo "injected delete error" >&2
    exit 1
  fi
  rm -f "%s"
  exit 0
fi
if [ "$1" = "-c" ] && [ "$2" = "-f" ] && [ "$3" = "-" ]; then
  body="$(cat)"
  if echo "$body" | grep -q "%s"; then
    echo 1 >> "%s"
  fi
  exit 0
fi
if [ "$1" = "-f" ] && [ "$2" = "-" ]; then
  body="$(cat)"
  if echo "$body" | grep -q "%s"; then
    echo 1 >> "%s"
    printf "%%s\n" "$body" > "%s"
    touch "%s"
  fi
  exit 0
fi
exit 0
`,
			protectionIntelNftTable, listTimeoutFile, liveFile, protectionIntelNftTable,
			protectionNftTable, protectionNftTable,
			protectionIntelNftTable, deleteLog, delFailFile, liveFile,
			protectionIntelNftTable, checkLog,
			protectionIntelNftTable, commitLog, lastScript, liveFile,
		)
		nftPath := filepath.Join(binDir, "nft")
		if err := os.WriteFile(nftPath, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	t.Cleanup(func() {
		stopProtectionIntelScheduler()
		privilegedCheck = origPrivCheck
		nftablesDropinDir = origDropinDir
		protectionDropin = origProtDropin
		protectionIntelDropin = origIntelDropin
		intelNeedsCleanup = false
		protectionDirty = false
		protectionEnableFailAt = time.Time{}
		protectionEnableDelay = 0
		lastProtectionBootFP = ""
	})
	countLines := func(p string) int {
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			return 0
		}
		return strings.Count(string(b), "\n")
	}
	setLive = func(on bool) {
		if on {
			_ = os.WriteFile(liveFile, []byte("1"), 0o600)
		} else {
			_ = os.Remove(liveFile)
		}
	}
	setDeleteFail = func(on bool) {
		if on {
			_ = os.WriteFile(delFailFile, []byte("1"), 0o600)
		} else {
			_ = os.Remove(delFailFile)
		}
	}
	setListTimeout = func(on bool) {
		if on {
			_ = os.WriteFile(listTimeoutFile, []byte("1"), 0o600)
		} else {
			_ = os.Remove(listTimeoutFile)
		}
	}
	readCounts = func() (int, int, int) {
		return countLines(checkLog), countLines(commitLog), countLines(deleteLog)
	}
	readLastScript = func() string {
		b, _ := os.ReadFile(lastScript)
		return string(b)
	}
	return dir, setLive, setDeleteFail, setListTimeout, readCounts, readLastScript
}

func TestIntelWatchdogSkipsRepeatedCommitWhenLiveAndUnchanged(t *testing.T) {
	t.Setenv("AGENT_DATA_DIR", t.TempDir())
	dir, setLive, _, _, readCounts, _ := setupFakeNft(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "192.0.2.10")
	}))
	defer srv.Close()
	prevClient := intelHTTPClient
	intelHTTPClient = srv.Client()
	defer func() { intelHTTPClient = prevClient }()

	v4 := []string{"192.0.2.10"}
	if err := saveProtectionIntelSnapshot(v4, nil); err != nil {
		t.Fatal(err)
	}
	sha := intelFeedSHA256(v4, nil)
	state := loadProtection()
	state.RuntimeEnabled = true
	state.Config = v2.ProtectionConfig{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel: &v2.ProtectionIntelConfig{
			Enabled:           true,
			SourceURL:         srv.URL + "/feed",
			SyncIntervalHours: 6,
		},
	}
	if err := saveProtection(state); err != nil {
		t.Fatal(err)
	}
	if err := saveIntelMeta(persistedIntelMeta{
		SourceURL: state.Config.Intel.SourceURL,
		AppliedFP: intelAppliedFP(sha, state.Config.Whitelist),
		Status: v2.ProtectionIntelStatus{
			Enabled:    true,
			Active:     true,
			IPv4Count:  1,
			LastSyncAt: time.Now().UTC().Format(time.RFC3339Nano),
			SHA256:     sha,
		},
	}); err != nil {
		t.Fatal(err)
	}
	setLive(true)
	protectionDirty = false

	for i := 0; i < 3; i++ {
		if err := ensureStacks(); err != nil {
			t.Fatalf("ensureStacks tick %d: %v", i, err)
		}
	}
	if checks, commits, _ := readCounts(); checks != 0 || commits != 0 {
		t.Fatalf("expected 0 checks/commits while live and unchanged, got checks=%d commits=%d", checks, commits)
	}

	// Once table disappears, next tick restores it once, then stays idle again.
	setLive(false)
	if err := ensureStacks(); err != nil {
		t.Fatalf("restore after missing table: %v", err)
	}
	if checks, commits, _ := readCounts(); checks != 1 || commits != 1 {
		t.Fatalf("expected 1 check/commit to restore missing table, got checks=%d commits=%d", checks, commits)
	}
	if _, err := os.Stat(filepath.Join(dir, "nftables.d", "lite-plus-protection-intel.nft")); err != nil {
		t.Fatalf("expected redirected dropin file to be written: %v", err)
	}
	if err := ensureStacks(); err != nil {
		t.Fatalf("post-restore tick: %v", err)
	}
	if checks, commits, _ := readCounts(); checks != 1 || commits != 1 {
		t.Fatalf("expected no further commits after restore, got checks=%d commits=%d", checks, commits)
	}
}

func TestIntelSyncDiscardsStaleFeedAfterConfigChange(t *testing.T) {
	t.Setenv("AGENT_DATA_DIR", t.TempDir())
	_, _, _, _, _, readLastScript := setupFakeNft(t)

	startedA := make(chan struct{})
	releaseA := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed-a":
			close(startedA)
			<-releaseA
			fmt.Fprintln(w, "192.0.2.7")
		case "/feed-b":
			fmt.Fprintln(w, "198.51.100.8")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	prevClient := intelHTTPClient
	intelHTTPClient = srv.Client()
	defer func() { intelHTTPClient = prevClient }()

	state := loadProtection()
	state.RuntimeEnabled = true
	state.Config = v2.ProtectionConfig{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel: &v2.ProtectionIntelConfig{
			Enabled:           true,
			SourceURL:         srv.URL + "/feed-a",
			SyncIntervalHours: 6,
		},
	}
	if err := saveProtection(state); err != nil {
		t.Fatal(err)
	}

	done := make(chan v2.ProtectionResultParams, 1)
	go func() {
		done <- ProtectionSyncIntel()
	}()
	<-startedA

	// Update config to rev 2 / source B while source A download is still in flight.
	opMu.Lock()
	next := loadProtection()
	next.Config.Revision = 2
	next.Config.Intel.SourceURL = srv.URL + "/feed-b"
	if err := saveProtection(next); err != nil {
		opMu.Unlock()
		t.Fatal(err)
	}
	opMu.Unlock()

	close(releaseA)
	res := <-done
	if res.Status != v2.ProtectionStatusError {
		t.Fatalf("stale feed must be rejected, got %+v", res)
	}
	if strings.Contains(readLastScript(), "192.0.2.7") {
		t.Fatalf("stale IP written to nft script:\n%s", readLastScript())
	}
	if snap4, _, err := loadProtectionIntelSnapshot(); err == nil && len(snap4) > 0 {
		t.Fatalf("stale IP must not overwrite snapshot: %v", snap4)
	}
	if meta := loadIntelMeta(); strings.Contains(meta.SourceURL, "feed-a") {
		t.Fatalf("stale source meta recorded: %+v", meta)
	}
}

func TestDisableIntelFailureReturnsErrorAndReportsActive(t *testing.T) {
	t.Setenv("AGENT_DATA_DIR", t.TempDir())
	_, setLive, setDeleteFail, _, readCounts, _ := setupFakeNft(t)

	state := loadProtection()
	state.RuntimeEnabled = true
	state.Config = v2.ProtectionConfig{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel:          &v2.ProtectionIntelConfig{Enabled: true, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
	}
	state.ConfigAppliedRevision = 1
	if err := saveProtection(state); err != nil {
		t.Fatal(err)
	}
	setLive(true)
	setDeleteFail(true)

	res := ApplyProtectionConfig(v2.ProtectionConfig{
		Revision:       2,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel:          &v2.ProtectionIntelConfig{Enabled: false, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
	})
	if res.Status != v2.ProtectionStatusError || res.Error == "" {
		t.Fatalf("expected error when intel table delete fails, got %+v", res)
	}
	if res.Intel == nil || res.Intel.Enabled || !res.Intel.Active {
		t.Fatalf("expected intel enabled=false active=true when table stays live, got %+v", res.Intel)
	}
	if _, _, deletes := readCounts(); deletes != 1 {
		t.Fatalf("expected 1 delete attempt, got %d", deletes)
	}
	if got := loadProtection().ConfigAppliedRevision; got != 1 {
		t.Fatalf("failed apply must not advance ConfigAppliedRevision: got %d want 1", got)
	}
}

func TestDisableIntelWhenListTimesOutDeletesAndWatchdogRetries(t *testing.T) {
	t.Run("list timeout still deletes table", func(t *testing.T) {
		t.Setenv("AGENT_DATA_DIR", t.TempDir())
		_, setLive, _, setListTimeout, readCounts, _ := setupFakeNft(t)
		state := loadProtection()
		state.RuntimeEnabled = true
		state.Config = v2.ProtectionConfig{
			Revision:       1,
			Enabled:        true,
			RuntimeEnabled: true,
			Intel:          &v2.ProtectionIntelConfig{Enabled: true, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
		}
		state.ConfigAppliedRevision = 1
		if err := saveProtection(state); err != nil {
			t.Fatal(err)
		}
		setLive(true)
		setListTimeout(true)

		res := ApplyProtectionConfig(v2.ProtectionConfig{
			Revision:       2,
			Enabled:        true,
			RuntimeEnabled: true,
			Intel:          &v2.ProtectionIntelConfig{Enabled: false, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
		})
		if res.Status != v2.ProtectionStatusOK {
			t.Fatalf("expected delete to succeed despite list timeout, got %+v", res)
		}
		if _, _, deletes := readCounts(); deletes != 1 {
			t.Fatalf("expected 1 delete attempt during list timeout, got %d", deletes)
		}
		setListTimeout(false)
		if intelTableLive() {
			t.Fatal("intel table must be deleted even when initial list timed out")
		}
	})

	t.Run("list timeout plus delete failure retries in watchdog", func(t *testing.T) {
		t.Setenv("AGENT_DATA_DIR", t.TempDir())
		_, setLive, setDeleteFail, setListTimeout, readCounts, _ := setupFakeNft(t)
		state := loadProtection()
		state.RuntimeEnabled = true
		state.Config = v2.ProtectionConfig{
			Revision:       1,
			Enabled:        true,
			RuntimeEnabled: true,
			Intel:          &v2.ProtectionIntelConfig{Enabled: true, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
		}
		state.ConfigAppliedRevision = 1
		if err := saveProtection(state); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bootPath(protectionIntelBootFile), []byte("stub"), 0o600); err != nil {
			t.Fatal(err)
		}
		setLive(true)
		setListTimeout(true)
		setDeleteFail(true)

		res := ApplyProtectionConfig(v2.ProtectionConfig{
			Revision:       2,
			Enabled:        true,
			RuntimeEnabled: true,
			Intel:          &v2.ProtectionIntelConfig{Enabled: false, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
		})
		if res.Status != v2.ProtectionStatusError || res.Intel == nil || res.Intel.Enabled || !res.Intel.Active {
			t.Fatalf("expected error with enabled=false active=true, got %+v", res)
		}
		if got := loadProtection().ConfigAppliedRevision; got != 1 {
			t.Fatalf("ConfigAppliedRevision = %d, want 1", got)
		}
		if !intelNeedsCleanup {
			t.Fatal("intelNeedsCleanup must be set after failed delete")
		}
		setListTimeout(false)
		setDeleteFail(false)
		protectionDirty = false
		if err := ensureStacks(); err != nil {
			t.Fatalf("watchdog cleanup tick: %v", err)
		}
		if intelTableLive() || intelNeedsCleanup {
			t.Fatalf("watchdog must finish deleting orphaned intel table: live=%v pending=%v", intelTableLive(), intelNeedsCleanup)
		}
		if _, err := os.Stat(bootPath(protectionIntelBootFile)); !os.IsNotExist(err) {
			t.Fatalf("expected intel boot file removed after cleanup, err=%v", err)
		}
		for i := 0; i < 2; i++ {
			if err := ensureStacks(); err != nil {
				t.Fatalf("post-cleanup tick %d: %v", i, err)
			}
		}
		if _, _, deletes := readCounts(); deletes != 2 {
			t.Fatalf("expected exactly 2 delete calls (1 failed + 1 cleanup), got %d", deletes)
		}
	})
}

func TestDisableIntelDropinRemoveErrorRetriesInWatchdog(t *testing.T) {
	t.Setenv("AGENT_DATA_DIR", t.TempDir())
	_, setLive, _, _, readCounts, _ := setupFakeNft(t)

	v4 := []string{"192.0.2.7"}
	if err := saveProtectionIntelSnapshot(v4, nil); err != nil {
		t.Fatal(err)
	}
	state := loadProtection()
	state.RuntimeEnabled = true
	state.Config = v2.ProtectionConfig{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel:          &v2.ProtectionIntelConfig{Enabled: true, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
	}
	state.ConfigAppliedRevision = 1
	if err := saveProtection(state); err != nil {
		t.Fatal(err)
	}
	setLive(true)
	// Non-empty directory blocks os.Remove even when running as root.
	keepDir := filepath.Join(protectionIntelDropin, "keep")
	if err := os.MkdirAll(keepDir, 0o755); err != nil {
		t.Fatal(err)
	}

	res := ApplyProtectionConfig(v2.ProtectionConfig{
		Revision:       2,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel:          &v2.ProtectionIntelConfig{Enabled: false, SourceURL: "https://example.com/feed", SyncIntervalHours: 6},
	})
	if res.Status != v2.ProtectionStatusError {
		t.Fatalf("expected error when dropin removal fails, got %+v", res)
	}
	if got := loadProtection().ConfigAppliedRevision; got != 1 {
		t.Fatalf("ConfigAppliedRevision = %d, want 1", got)
	}
	if !intelCleanupPendingLocked(loadProtection()) {
		t.Fatal("intelCleanupPendingLocked must remain true while dropin persists")
	}

	// Simulate permissions restored and stale dropin reloaded into nft.
	if err := os.Remove(keepDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(protectionIntelDropin); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(protectionIntelDropin, []byte("ip saddr @intel4 drop\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setLive(true)
	protectionDirty = false
	if err := ensureStacks(); err != nil {
		t.Fatalf("watchdog cleanup tick: %v", err)
	}
	if _, err := os.Stat(protectionIntelDropin); !os.IsNotExist(err) {
		t.Fatalf("expected dropin removed after watchdog cleanup, err=%v", err)
	}
	if intelTableLive() || intelNeedsCleanup {
		t.Fatalf("expected reloaded table removed and pending cleared: live=%v pending=%v", intelTableLive(), intelNeedsCleanup)
	}
	for i := 0; i < 2; i++ {
		if err := ensureStacks(); err != nil {
			t.Fatalf("post-cleanup tick %d: %v", i, err)
		}
	}
	if _, _, deletes := readCounts(); deletes != 2 {
		t.Fatalf("expected 2 deletes (initial disable + watchdog cleanup), got %d", deletes)
	}
}

func TestIntelSyncStagesSnapshotBeforeApplyAndReportsError(t *testing.T) {
	t.Setenv("AGENT_DATA_DIR", t.TempDir())
	resetProtectionLogTestState()
	_, _, _, _, readCounts, _ := setupFakeNft(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "198.51.100.22")
	}))
	defer srv.Close()
	prevClient := intelHTTPClient
	intelHTTPClient = srv.Client()
	defer func() { intelHTTPClient = prevClient }()

	prior := []string{"192.0.2.10"}
	if err := saveProtectionIntelSnapshot(prior, nil); err != nil {
		t.Fatal(err)
	}
	state := loadProtection()
	state.RuntimeEnabled = true
	state.Config = v2.ProtectionConfig{
		Revision:       1,
		Enabled:        true,
		RuntimeEnabled: true,
		Intel: &v2.ProtectionIntelConfig{
			Enabled:           true,
			SourceURL:         srv.URL + "/feed",
			SyncIntervalHours: 6,
		},
	}
	if err := saveProtection(state); err != nil {
		t.Fatal(err)
	}
	// Directory at .tmp blocks staging even when running as root.
	if err := os.Mkdir(protectionIntelListPath()+".tmp", 0o755); err != nil {
		t.Fatal(err)
	}

	res := ProtectionSyncIntel()
	if res.Status != v2.ProtectionStatusError {
		t.Fatalf("expected staging failure error, got %+v", res)
	}
	if _, commits, _ := readCounts(); commits != 0 {
		t.Fatalf("live nft must not change when snapshot staging fails, got commits=%d", commits)
	}
	v4, _, err := loadProtectionIntelSnapshot()
	if err != nil || strings.Join(v4, ",") != "192.0.2.10" {
		t.Fatalf("prior snapshot must remain intact: v4=%v err=%v", v4, err)
	}
	reports := PeekProtectionReports()
	if len(reports) == 0 || reports[len(reports)-1].Intel == nil || reports[len(reports)-1].Intel.LastError == "" {
		t.Fatalf("staging failure must enqueue error report, got %+v", reports)
	}
}

func TestIntelSyncSharedFetchTimeoutAndSingleflight(t *testing.T) {
	t.Run("shared fetch timeout across commit and feed", func(t *testing.T) {
		sha := "abcdef1234567890abcdef1234567890abcdef12"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(80 * time.Millisecond)
			if r.URL.Path == "/commits" {
				fmt.Fprintf(w, `[{"sha":"%s"}]`, sha)
				return
			}
			fmt.Fprintln(w, "192.0.2.1")
		}))
		defer srv.Close()

		prevClient := intelHTTPClient
		prevTimeout := intelFetchTimeout
		intelHTTPClient = srv.Client()
		intelFetchTimeout = 120 * time.Millisecond
		defer func() {
			intelHTTPClient = prevClient
			intelFetchTimeout = prevTimeout
		}()

		_, err := fetchProtectionIntel(srv.URL+"/feed/{commit}", srv.URL+"/commits", 1)
		if !errors.Is(err, context.DeadlineExceeded) && (err == nil || !strings.Contains(err.Error(), "deadline")) {
			t.Fatalf("expected shared context deadline exceeded, got %v", err)
		}
	})

	t.Run("concurrent sync coalesces on same revision", func(t *testing.T) {
		t.Setenv("AGENT_DATA_DIR", t.TempDir())
		resetProtectionLogTestState()
		_, _, _, _, _, _ = setupFakeNft(t)

		var hits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				close(started)
			}
			<-release
			fmt.Fprintln(w, "192.0.2.10")
		}))
		defer srv.Close()
		prevClient := intelHTTPClient
		intelHTTPClient = srv.Client()
		defer func() { intelHTTPClient = prevClient }()

		state := loadProtection()
		state.RuntimeEnabled = true
		state.Config = v2.ProtectionConfig{
			Revision:       1,
			Enabled:        true,
			RuntimeEnabled: true,
			Intel: &v2.ProtectionIntelConfig{
				Enabled:           true,
				SourceURL:         srv.URL + "/feed",
				SyncIntervalHours: 6,
			},
		}
		if err := saveProtection(state); err != nil {
			t.Fatal(err)
		}

		resCh := make(chan v2.ProtectionResultParams, 2)
		go func() { resCh <- ProtectionSyncIntel() }()
		<-started
		go func() { resCh <- ProtectionSyncIntel() }()
		time.Sleep(30 * time.Millisecond)
		close(release)

		r1 := <-resCh
		r2 := <-resCh
		if r1.Status != v2.ProtectionStatusOK || r2.Status != v2.ProtectionStatusOK {
			t.Fatalf("expected both coalesced calls ok, got %+v and %+v", r1, r2)
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("expected 1 upstream fetch for concurrent sync, got %d", got)
		}
	})
}

func TestIntelApplyPersistsBootBeforeKernel(t *testing.T) {
	raw, err := os.ReadFile("protection_intel_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	fn := text[strings.Index(text, "func applyProtectionIntelLocked("):]
	if end := strings.Index(fn, "\nfunc "); end > 0 {
		fn = fn[:end]
	}
	writeAt := strings.Index(fn, "os.WriteFile(boot")
	kernelAt := strings.Index(fn, `runCmdStdin(cmdTimeout, script, "nft", "-f", "-")`)
	if writeAt < 0 || kernelAt < 0 || writeAt > kernelAt {
		t.Fatal("boot rules must be written before the kernel table so a failed write cannot leave kernel and disk diverged")
	}
	if !strings.Contains(fn, "os.WriteFile(boot, prevBoot") {
		t.Fatal("a failed kernel submit must restore the previous boot rules")
	}
}
