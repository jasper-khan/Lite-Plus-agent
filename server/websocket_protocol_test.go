package server

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"testing"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func TestV2PullCapabilitiesExcludeRemoteControl(t *testing.T) {
	for _, forbidden := range []string{"remote", "terminal", "files", "exec", "mcp_full"} {
		for _, capability := range v2BasePullCapabilities {
			if capability == forbidden {
				t.Fatalf("base pull capabilities must not include %q: %v", forbidden, v2BasePullCapabilities)
			}
		}
	}
	for _, required := range []string{"ping", "route", "message", "event", "config"} {
		found := false
		for _, capability := range v2BasePullCapabilities {
			if capability == required {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("pull capabilities missing %q: %v", required, v2BasePullCapabilities)
		}
	}
}

func TestV2PullAlwaysAdvertisesFirewallAndProtection(t *testing.T) {
	caps, versions := currentV2PullCapabilities()
	has := func(name string) bool {
		for _, c := range caps {
			if c == name {
				return true
			}
		}
		return false
	}
	for _, forbidden := range []string{"mcp_full", "remote", "files", "exec", "terminal"} {
		if has(forbidden) {
			t.Fatalf("pull capabilities must not advertise %q: %v", forbidden, caps)
		}
	}
	if _, ok := versions[v2.CapabilityMCPFull]; ok {
		t.Fatal("pull capability versions must not advertise mcp_full")
	}
	if !has(v2.CapabilityFirewall) || versions[v2.CapabilityFirewall] != v2.FirewallVersion {
		t.Fatalf("firewall capability missing or wrong version: caps=%v versions=%v", caps, versions)
	}
	if !has(v2.CapabilityServiceProtection) || versions[v2.CapabilityServiceProtection] != v2.ServiceProtectionVersion {
		t.Fatalf("service_protection capability missing or wrong version: caps=%v versions=%v", caps, versions)
	}
	payload := v2PullPayload(nil)
	if !bytes.Contains(payload, []byte(`"method":"agent.pull"`)) {
		t.Fatalf("pull payload missing agent.pull: %s", payload)
	}
}

func TestHandleWebSocketAdvertisesPullAfterConnect(t *testing.T) {
	source, err := os.ReadFile("websocket.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(source, []byte("advertiseV2PullCapabilities(conn)")) {
		t.Fatal("websocket connect must advertise pull capabilities")
	}
	if !bytes.Contains(source, []byte("if message.Method == \"\"")) {
		t.Fatal("websocket read loop must ignore pull RPC responses without a method")
	}
	if !bytes.Contains(source, []byte("setLiveWebSocket(conn)")) || !bytes.Contains(source, []byte("clearLiveWebSocket(s.conn)")) {
		t.Fatal("websocket session must publish the live peer for firewall watchdog")
	}
}

func TestRunV2PullLoopHasNoErrCh(t *testing.T) {
	fn := reflect.TypeOf(runV2PullLoop)
	if fn.NumIn() != 1 {
		t.Fatalf("runV2PullLoop should only take context, got %d params", fn.NumIn())
	}
	if fn.In(0) != reflect.TypeOf((*context.Context)(nil)).Elem() {
		t.Fatalf("runV2PullLoop argument = %s, want context.Context", fn)
	}
}
