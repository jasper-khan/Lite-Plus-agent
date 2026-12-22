package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
	"github.com/nuomiiiii/lite-agent/nodemgt/coreadapter"
	"github.com/spf13/cobra"
)

func validRuntimeConfig() *pkg_flags.Config {
	return &pkg_flags.Config{
		Interval:           3,
		ReconnectInterval:  5,
		InfoReportInterval: 5,
		MaxRetries:         3,
		ProtocolVersion:    2,
	}
}

func TestValidateRuntimeConfig(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*pkg_flags.Config)
		valid  bool
	}{
		{name: "defaults", valid: true},
		{name: "zero interval", mutate: func(c *pkg_flags.Config) { c.Interval = 0 }},
		{name: "zero reconnect interval", mutate: func(c *pkg_flags.Config) { c.ReconnectInterval = 0 }},
		{name: "zero info interval", mutate: func(c *pkg_flags.Config) { c.InfoReportInterval = 0 }},
		{name: "negative retries", mutate: func(c *pkg_flags.Config) { c.MaxRetries = -1 }},
		{name: "invalid month day", mutate: func(c *pkg_flags.Config) { c.MonthRotate = 32 }},
		{name: "invalid month time", mutate: func(c *pkg_flags.Config) { c.MonthRotateTime = "25:00:00" }},
		{name: "month time ok", mutate: func(c *pkg_flags.Config) { c.MonthRotateTime = "00:00:00" }, valid: true},
		{name: "invalid timezone", mutate: func(c *pkg_flags.Config) { c.MonthRotateTimezone = "Not/AZone" }},
		{name: "shanghai timezone", mutate: func(c *pkg_flags.Config) { c.MonthRotateTimezone = "Asia/Shanghai" }, valid: true},
		{name: "invalid protocol", mutate: func(c *pkg_flags.Config) { c.ProtocolVersion = 3 }},
		{name: "protocol v1 removed", mutate: func(c *pkg_flags.Config) { c.ProtocolVersion = 1 }},
		{name: "protocol 0 means 2", mutate: func(c *pkg_flags.Config) { c.ProtocolVersion = 0 }, valid: true},
		{name: "protocol 2 ok", mutate: func(c *pkg_flags.Config) { c.ProtocolVersion = 2 }, valid: true},
		{name: "ipv4 preferred", mutate: func(c *pkg_flags.Config) { c.PreferIPVersion = "4" }, valid: true},
		{name: "invalid preferred IP", mutate: func(c *pkg_flags.Config) { c.PreferIPVersion = "auto" }},
		{name: "Cloudflare Access credentials", mutate: func(c *pkg_flags.Config) {
			c.CFAccessClientID = "access-id"
			c.CFAccessClientSecret = "access-secret"
		}, valid: true},
		{name: "Cloudflare Access client ID only", mutate: func(c *pkg_flags.Config) { c.CFAccessClientID = "access-id" }},
		{name: "Cloudflare Access client secret only", mutate: func(c *pkg_flags.Config) { c.CFAccessClientSecret = "access-secret" }},
		{name: "empty udp probe", mutate: func(c *pkg_flags.Config) { c.NodemgtUDPProbe = "" }, valid: true},
		{name: "udp probe host port", mutate: func(c *pkg_flags.Config) { c.NodemgtUDPProbe = "127.0.0.1:3478" }, valid: true},
		{name: "invalid udp probe", mutate: func(c *pkg_flags.Config) { c.NodemgtUDPProbe = "not-a-host-port" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := validRuntimeConfig()
			if tt.mutate != nil {
				tt.mutate(config)
			}
			err := validateRuntimeConfig(config)
			if tt.valid && err != nil {
				t.Fatalf("validateRuntimeConfig() error = %v", err)
			}
			if !tt.valid && err == nil {
				t.Fatal("validateRuntimeConfig() expected an error")
			}
		})
	}
}

func TestRootCmdEnablesAutoUpdateByDefault(t *testing.T) {
	flag := RootCmd.PersistentFlags().Lookup("disable-auto-update")
	if flag == nil {
		t.Fatal("disable-auto-update flag is missing")
	}
	if flag.DefValue != "false" {
		t.Fatalf("disable-auto-update default = %q, want false", flag.DefValue)
	}
}

func TestRootRestoresFirewallBeforeAutoUpdate(t *testing.T) {
	raw, err := os.ReadFile("root.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	restore := strings.Index(text, "server.RestorePersistedFirewall()")
	watch := strings.Index(text, "go server.WatchPersistedFirewall()")
	update := strings.Index(text, "update.CheckAndUpdate()")
	if restore < 0 || watch < 0 || update < 0 {
		t.Fatal("startup must restore firewall and watch owned rules")
	}
	if restore > update || watch > update {
		t.Fatal("firewall must be restored before CheckAndUpdate so reboot is not a wait-then-deny window")
	}
}

func TestLoadEffectiveConfigPrecedence(t *testing.T) {
	tests := []struct {
		name      string
		fileValue bool
		envValue  string
		args      []string
		want      bool
	}{
		{
			name:      "explicit disable flag overrides config file",
			fileValue: false,
			args:      []string{"--disable-auto-update"},
			want:      true,
		},
		{
			name:      "config file keeps automatic updates enabled",
			fileValue: false,
			want:      false,
		},
		{
			name:      "environment enables automatic updates",
			fileValue: true,
			envValue:  "false",
			want:      false,
		},
		{
			name:      "explicit false flag overrides environment and config",
			fileValue: true,
			envValue:  "true",
			args:      []string{"--disable-auto-update=false"},
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "agent.json")
			contents := []byte(`{"disable_auto_update":false}`)
			if tt.fileValue {
				contents = []byte(`{"disable_auto_update":true}`)
			}
			if err := os.WriteFile(configPath, contents, 0o600); err != nil {
				t.Fatal(err)
			}

			t.Setenv("AGENT_CONFIG_FILE", "")
			t.Setenv("AGENT_DISABLE_AUTO_UPDATE", tt.envValue)
			config := &pkg_flags.Config{ConfigFile: configPath}
			command := &cobra.Command{Use: "test"}
			command.Flags().BoolVar(&config.DisableAutoUpdate, "disable-auto-update", false, "")
			command.Flags().StringVar(&config.ConfigFile, "config", configPath, "")
			if err := command.ParseFlags(tt.args); err != nil {
				t.Fatal(err)
			}
			if err := loadEffectiveConfig(command, config); err != nil {
				t.Fatal(err)
			}
			if config.DisableAutoUpdate != tt.want {
				t.Fatalf("DisableAutoUpdate = %v, want %v", config.DisableAutoUpdate, tt.want)
			}
		})
	}
}

func TestLegacyRemoteControlFlagsIgnored(t *testing.T) {
	pf := RootCmd.PersistentFlags()
	if !pf.ParseErrorsWhitelist.UnknownFlags {
		t.Fatal("UnknownFlags must stay enabled so legacy remote flags are ignored")
	}
	for _, name := range []string{"enable-remote-control", "disable-web-ssh"} {
		if pf.Lookup(name) != nil {
			t.Fatalf("flag --%s should no longer be registered", name)
		}
	}
	prevEndpoint, prevToken := flags.Endpoint, flags.Token
	endpointFlag, tokenFlag := pf.Lookup("endpoint"), pf.Lookup("token")
	prevEndpointChanged, prevTokenChanged := endpointFlag.Changed, tokenFlag.Changed
	t.Cleanup(func() {
		flags.Endpoint, flags.Token = prevEndpoint, prevToken
		endpointFlag.Changed, tokenFlag.Changed = prevEndpointChanged, prevTokenChanged
	})
	for _, args := range [][]string{
		{"--enable-remote-control=true"},
		{"--enable-remote-control=false"},
		{"--enable-remote-control", "-e", "https://example.com", "-t", "tok"},
		{"--disable-web-ssh"},
	} {
		if err := pf.Parse(args); err != nil {
			t.Fatalf("Parse(%v) error = %v", args, err)
		}
	}
	if flags.Endpoint != "https://example.com" || flags.Token != "tok" {
		t.Fatalf("unexpected endpoint/token after legacy flag: %q %q", flags.Endpoint, flags.Token)
	}
}

func TestLoadEffectiveConfigReadsLegacyAutoDiscoveryMarker(t *testing.T) {
	t.Setenv("AGENT_CONFIG_FILE", "")
	t.Setenv("AGENT_AUTO_DISCOVERY_KEY", "")
	t.Setenv("AGENT_TOKEN", "")

	configPath := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(configPath, []byte(`{"endpoint":"http://example","auto_discovery_key":"legacy-key"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config := &pkg_flags.Config{ConfigFile: configPath}
	command := &cobra.Command{Use: "test"}
	command.Flags().StringVar(&config.Token, "token", "", "")
	command.Flags().StringVar(&config.AutoDiscoveryKey, "auto-discovery", "", "")
	command.Flags().StringVar(&config.ConfigFile, "config", configPath, "")
	if err := command.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	if err := loadEffectiveConfig(command, config); err != nil {
		t.Fatal(err)
	}
	if config.Token != "" {
		t.Fatalf("JSON without token must leave Token empty, got %q", config.Token)
	}
	if config.AutoDiscoveryKey != "legacy-key" {
		t.Fatalf("JSON auto_discovery_key = %q", config.AutoDiscoveryKey)
	}

	t.Setenv("AGENT_AUTO_DISCOVERY_KEY", "env-key")
	config = &pkg_flags.Config{}
	command = &cobra.Command{Use: "test"}
	command.Flags().StringVar(&config.Token, "token", "", "")
	command.Flags().StringVar(&config.AutoDiscoveryKey, "auto-discovery", "", "")
	command.Flags().StringVar(&config.ConfigFile, "config", "", "")
	if err := command.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	if err := loadEffectiveConfig(command, config); err != nil {
		t.Fatal(err)
	}
	if config.AutoDiscoveryKey != "env-key" {
		t.Fatalf("AGENT_AUTO_DISCOVERY_KEY = %q", config.AutoDiscoveryKey)
	}
}

func TestLoadEffectiveConfigNodemgtUDPProbe(t *testing.T) {
	prev := coreadapter.UDPProbe()
	t.Cleanup(func() { _ = coreadapter.SetUDPProbe(prev) })

	configPath := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(configPath, []byte(`{"nodemgt_udp_probe":"10.0.0.1:3478"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_CONFIG_FILE", "")
	t.Setenv("AGENT_NODEMGT_UDP_PROBE", "")
	config := &pkg_flags.Config{ConfigFile: configPath}
	command := &cobra.Command{Use: "test"}
	command.Flags().StringVar(&config.NodemgtUDPProbe, "nodemgt-udp-probe", "", "")
	command.Flags().StringVar(&config.ConfigFile, "config", configPath, "")
	if err := command.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	if err := loadEffectiveConfig(command, config); err != nil {
		t.Fatal(err)
	}
	if config.NodemgtUDPProbe != "10.0.0.1:3478" {
		t.Fatalf("JSON nodemgt_udp_probe = %q", config.NodemgtUDPProbe)
	}
	if err := coreadapter.SetUDPProbe(config.NodemgtUDPProbe); err != nil {
		t.Fatal(err)
	}
	if coreadapter.UDPProbe() != "10.0.0.1:3478" {
		t.Fatalf("applied probe = %q", coreadapter.UDPProbe())
	}

	t.Setenv("AGENT_NODEMGT_UDP_PROBE", "127.0.0.1:9")
	config = validRuntimeConfig()
	config.ConfigFile = configPath
	command = &cobra.Command{Use: "test"}
	command.Flags().StringVar(&config.NodemgtUDPProbe, "nodemgt-udp-probe", "", "")
	command.Flags().StringVar(&config.ConfigFile, "config", configPath, "")
	if err := command.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	if err := loadEffectiveConfig(command, config); err != nil {
		t.Fatal(err)
	}
	if config.NodemgtUDPProbe != "127.0.0.1:9" {
		t.Fatalf("env should override JSON, got %q", config.NodemgtUDPProbe)
	}
	if err := validateRuntimeConfig(config); err != nil {
		t.Fatal(err)
	}
	if err := coreadapter.SetUDPProbe(config.NodemgtUDPProbe); err != nil {
		t.Fatal(err)
	}
	if coreadapter.UDPProbe() != "127.0.0.1:9" {
		t.Fatalf("applied env probe = %q", coreadapter.UDPProbe())
	}

	config.NodemgtUDPProbe = "bad"
	if err := validateRuntimeConfig(config); err == nil {
		t.Fatal("invalid host:port should fail validation")
	}
	if err := coreadapter.SetUDPProbe("also-bad"); err == nil {
		t.Fatal("invalid probe must not be applied")
	}
	if coreadapter.UDPProbe() != "127.0.0.1:9" {
		t.Fatalf("invalid probe changed current target to %q", coreadapter.UDPProbe())
	}
}
