package firewall

import (
	"net/netip"
	"strings"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func parseRuleSource(source string) (netip.Addr, bool) {
	if source == "" {
		return netip.Addr{}, false
	}
	var addr netip.Addr
	if strings.Contains(source, "/") {
		pfx, err := netip.ParsePrefix(source)
		if err != nil {
			return netip.Addr{}, false
		}
		addr = pfx.Addr()
	} else {
		parsed, err := netip.ParseAddr(source)
		if err != nil {
			return netip.Addr{}, false
		}
		addr = parsed
	}
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return netip.Addr{}, false
	}
	return addr, true
}

func sourceFitsStack(source, stack string) bool {
	if source == "" {
		return true
	}
	if source != strings.TrimSpace(source) {
		return false
	}
	entries := splitSourceEntries(source)
	for _, entry := range entries {
		addr, ok := parseRuleSource(entry)
		if !ok || addr.Is6() != (stack == v2.FirewallStackV6) {
			return false
		}
	}
	return len(entries) > 0
}

// splitSourceEntries splits a comma (or whitespace) separated source list.
// A single entry yields a one-element slice; an empty source yields nil.
func splitSourceEntries(source string) []string {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil
	}
	return strings.FieldsFunc(source, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
}

func ruleAppliesToStack(rule v2.FirewallRule, stack string) bool {
	if stack != v2.FirewallStackV4 && stack != v2.FirewallStackV6 {
		return false
	}
	if !sourceFitsStack(rule.Source, stack) {
		return false
	}
	declared := strings.TrimSpace(rule.Stack)
	if declared == "" {
		return true
	}
	return declared == stack
}

func holeAppliesToStack(hole v2.FirewallHole, stack string) bool {
	return ruleAppliesToStack(v2.FirewallRule{
		Action:   v2.FirewallActionAllow,
		Protocol: hole.Protocol,
		Port:     hole.Port,
		Stack:    hole.Stack,
	}, stack)
}

func eachStackedRule(rule v2.FirewallRule, fn func(v2.FirewallRule)) {
	for _, stack := range []string{v2.FirewallStackV4, v2.FirewallStackV6} {
		if !stackAllowed(stack) || !ruleAppliesToStack(rule, stack) {
			continue
		}
		base := rule
		base.Stack = stack
		eachSourcedRule(base, fn)
	}
}

// eachSourcedRule fans a multi-entry source whitelist out to one callback per
// entry so every backend renders one rule per source.
func eachSourcedRule(rule v2.FirewallRule, fn func(v2.FirewallRule)) {
	entries := splitSourceEntries(rule.Source)
	if len(entries) == 0 {
		fn(rule)
		return
	}
	for _, entry := range entries {
		next := rule
		next.Source = entry
		fn(next)
	}
}

func persistWantsMarkedAllows(stack string) bool {
	state := loadPersist()
	if state == nil {
		return false
	}
	return intentWantsMarkedAllows(state.Intent, state.ListenHoles, stack)
}

// intentWantsMarkedAllows is true when apply would write a lite-plus: comment
// onto that family. A host with IPv6 but only IPv4 allows leaves ip6tables
// LITE_PLUS as lo/conntrack/icmpv6 — that chain is live, not flushed.
func intentWantsMarkedAllows(intent v2.FirewallIntent, holes []v2.FirewallHole, stack string) bool {
	if stack != v2.FirewallStackV4 && stack != v2.FirewallStackV6 {
		return false
	}
	for _, rule := range enabledRules(intent) {
		if strings.EqualFold(strings.TrimSpace(rule.Action), v2.FirewallActionDeny) {
			continue
		}
		if ruleAppliesToStack(rule, stack) {
			return true
		}
	}
	deny := (stack == v2.FirewallStackV4 && intent.DefaultDeny4) || (stack == v2.FirewallStackV6 && intent.DefaultDeny6)
	if !deny {
		return false
	}
	for _, hole := range liveHoles(intent, holes) {
		if holeAppliesToStack(hole, stack) {
			return true
		}
	}
	want := false
	eachKeepRule(intent, func(rule v2.FirewallRule) {
		if want || strings.EqualFold(strings.TrimSpace(rule.Action), v2.FirewallActionDeny) {
			return
		}
		if ruleAppliesToStack(rule, stack) {
			want = true
		}
	})
	return want
}
