package server

import (
	"os"
	"strings"
	"testing"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func TestProtectionCommandsStayOrderedExceptUpgrade(t *testing.T) {
	raw, err := os.ReadFile("protection.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "enqueueProtectionCommand") {
		t.Fatal("apply/ban/unban/snapshot must share one command queue")
	}
	if strings.Count(text, "go func()") != 2 {
		t.Fatal("only package install/upgrade and intel sync may leave the receive loop")
	}
	if !strings.Contains(text, "AckProtectionReports(sent)") {
		t.Fatal("flush must ack only the reports that were sent")
	}
	if strings.Contains(text, "KeepProtectionReports") {
		t.Fatal("replacing the whole report queue drops items enqueued during send")
	}
	if !strings.Contains(text, "default:") || !strings.Contains(text, "protection command queue full") {
		t.Fatal("full command queue must reject without blocking the websocket loop")
	}
	if !strings.Contains(text, "reportProtectionParamError") {
		t.Fatal("invalid protection params must still return a result")
	}
}

func TestProcessV2EventDispatchesSyncIntelAndForgetsUnknown(t *testing.T) {
	if _, ok := protectionMethodKind(v2.MethodAgentProtectionSyncIntel); !ok {
		t.Fatal("protectionMethodKind must recognize syncIntel")
	}
	wsRaw, err := os.ReadFile("websocket.go")
	if err != nil {
		t.Fatal(err)
	}
	wsText := string(wsRaw)
	for _, ident := range []string{
		"v2.MethodAgentProtectionPrecheck",
		"v2.MethodAgentProtectionUpgrade",
		"v2.MethodAgentProtectionApplyConfig",
		"v2.MethodAgentProtectionBan",
		"v2.MethodAgentProtectionUnban",
		"v2.MethodAgentProtectionGroupSnapshot",
		"v2.MethodAgentProtectionPreview",
		"v2.MethodAgentProtectionSyncIntel",
	} {
		if !strings.Contains(wsText, ident) {
			t.Fatalf("websocket.go missing dispatch for %s", ident)
		}
	}
	if !processV2Event(nil, v2.MethodAgentProtectionSyncIntel, "bad-params", "") {
		t.Fatal("direct syncIntel must be dispatched to processProtectionEvent")
	}
	if !processV2Event(nil, v2.MethodAgentProtectionSyncIntel, "bad-params", "evt-sync-1") {
		t.Fatal("pull syncIntel must be dispatched to processProtectionEvent")
	}
	if processV2Event(nil, "agent.protection.nonexistent", nil, "evt-unknown-1") {
		t.Fatal("unknown method first call must return false")
	}
	if processV2Event(nil, "agent.protection.nonexistent", nil, "evt-unknown-1") {
		t.Fatal("unknown method retry must not be falsely ACKed by dedup cache")
	}
}
