//go:build linux

package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const protectionIntelHookPrio = -199

func protectionIntelApplyScript(ipv4, ipv6, whitelist []string) string {
	wl4, wl6, wl4CIDR, wl6CIDR := protectionWhitelistSplit(whitelist)
	var b strings.Builder
	b.WriteString("add table inet " + protectionIntelNftTable + "\n")
	b.WriteString("delete table inet " + protectionIntelNftTable + "\n")
	b.WriteString("table inet " + protectionIntelNftTable + " {\n")
	b.WriteString(protectionWhitelistBlock("wl4", "ipv4_addr", wl4))
	b.WriteString(protectionWhitelistBlock("wl6", "ipv6_addr", wl6))
	writeIntelSetBlock(&b, "intel4", "ipv4_addr", ipv4)
	if len(ipv6) > 0 {
		writeIntelSetBlock(&b, "intel6", "ipv6_addr", ipv6)
	}
	b.WriteString("  chain input {\n")
	b.WriteString(fmt.Sprintf("    type filter hook input priority %d; policy accept;\n", protectionIntelHookPrio))
	b.WriteString("    iif lo return\n")
	b.WriteString("    ct state established,related ct direction reply return\n")
	b.WriteString("    ip saddr @wl4 return\n")
	b.WriteString("    ip6 saddr @wl6 return\n")
	for _, cidr := range wl4CIDR {
		b.WriteString("    ip saddr " + cidr + " return\n")
	}
	for _, cidr := range wl6CIDR {
		b.WriteString("    ip6 saddr " + cidr + " return\n")
	}
	b.WriteString("    ip saddr @intel4 drop\n")
	if len(ipv6) > 0 {
		b.WriteString("    ip6 saddr @intel6 drop\n")
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

func writeIntelSetBlock(b *strings.Builder, name, typ string, elems []string) {
	b.WriteString("  set " + name + " {\n    type " + typ + "\n")
	if len(elems) > 0 {
		b.WriteString("    elements = {\n")
		const perLine = 12
		for i := 0; i < len(elems); i += perLine {
			end := i + perLine
			if end > len(elems) {
				end = len(elems)
			}
			b.WriteString("      " + strings.Join(elems[i:end], ", "))
			if end < len(elems) {
				b.WriteString(",\n")
			} else {
				b.WriteString("\n")
			}
		}
		b.WriteString("    }\n")
	}
	b.WriteString("  }\n")
}

func nftTableDefinitelyMissing(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "no such table")
}

func probeIntelTableLive() (bool, error) {
	if !lookPath("nft") {
		return false, nil
	}
	out, err := runCmd(cmdTimeout, "nft", "list", "table", "inet", protectionIntelNftTable)
	if err == nil {
		return strings.Contains(out, "table inet "+protectionIntelNftTable), nil
	}
	if nftTableDefinitelyMissing(err) {
		return false, nil
	}
	return false, err
}

func intelTableLive() bool {
	live, err := probeIntelTableLive()
	return err == nil && live
}

func applyProtectionIntelLocked(ipv4, ipv6, whitelist []string) error {
	if !lookPath("nft") || !privileged() {
		return fmt.Errorf("nft 运行时不可用")
	}
	script := protectionIntelApplyScript(ipv4, ipv6, whitelist)
	if err := nftSyntaxErr(script); err != nil {
		return fmt.Errorf("情报 nft -c 检查失败: %v", err)
	}
	boot := bootPath(protectionIntelBootFile)
	if err := os.MkdirAll(filepath.Dir(boot), 0o755); err != nil {
		return err
	}
	// Persist boot rules before touching the kernel: a failed write must not
	// leave the kernel on the new list while disk keeps the old one.
	prevBoot, prevErr := os.ReadFile(boot)
	if err := os.WriteFile(boot, []byte(script), 0o600); err != nil {
		return err
	}
	if _, err := runCmdStdin(cmdTimeout, script, "nft", "-f", "-"); err != nil {
		if prevErr == nil {
			_ = os.WriteFile(boot, prevBoot, 0o600)
		} else {
			_ = os.Remove(boot)
		}
		return fmt.Errorf("提交情报防护表失败: %v", err)
	}
	if st, err := os.Stat(nftablesDropinDir); err == nil && st.IsDir() {
		_ = os.WriteFile(protectionIntelDropin, []byte(script), 0o644)
	}
	return nil
}

func disableProtectionIntelLocked() error {
	if lookPath("nft") {
		live, listErr := probeIntelTableLive()
		if listErr != nil || live {
			if _, delErr := runCmd(cmdTimeout, "nft", "delete", "table", "inet", protectionIntelNftTable); delErr != nil && !nftTableDefinitelyMissing(delErr) {
				stillLive, recheckErr := probeIntelTableLive()
				if recheckErr != nil || stillLive {
					intelNeedsCleanup = true
					return fmt.Errorf("删除情报防护表失败: %v", delErr)
				}
			}
		}
	}
	var rmErr error
	for _, p := range []string{bootPath(protectionIntelBootFile), protectionIntelDropin} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && rmErr == nil {
			rmErr = err
		}
	}
	if rmErr != nil {
		intelNeedsCleanup = true
		return fmt.Errorf("清理情报持久化规则失败: %v", rmErr)
	}
	intelNeedsCleanup = false
	clearIntelAppliedMetaLocked()
	return nil
}
