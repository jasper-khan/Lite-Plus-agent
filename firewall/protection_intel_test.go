package firewall

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
