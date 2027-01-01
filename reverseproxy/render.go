package reverseproxy

import (
	"fmt"
	"strconv"
	"strings"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

// Snapshot from abuseguard/assets/caddy/cloudflare-ips.fallback.
var DefaultCloudflareCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

func validQuotedPath(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c == '"' || c == '\\' || c == '$' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func RenderCaddyCommon(logPath string) (string, error) {
	if !validQuotedPath(logPath) {
		return "", fmt.Errorf("invalid caddy log path")
	}
	return fmt.Sprintf(`# Managed by Lite-Plus reverse proxy. Do not edit manually.
(liteplus_proxy_log) {
	log {
		output file "%s" {
			mode 0640
			roll_size 100MiB
			roll_uncompressed
			roll_keep 7
			roll_keep_for 168h
		}
		format json
	}
}
`, logPath), nil
}

func RenderCaddySite(site v2.ReverseProxySite, crtPath, keyPath string) (string, error) {
	domain, err := v2.NormalizeReverseProxyDomain(site.Domain)
	if err != nil {
		return "", err
	}
	upstream, err := v2.NormalizeReverseProxyUpstream(site.Upstream)
	if err != nil {
		return "", err
	}
	if !validQuotedPath(crtPath) || !validQuotedPath(keyPath) {
		return "", fmt.Errorf("invalid caddy cert path")
	}
	port := site.ListenPort
	if port == 0 {
		port = 443
	}
	var b strings.Builder
	b.WriteString("# Managed by Lite-Plus reverse proxy. Do not edit manually.\n")
	if port == 443 && site.RedirectHTTP {
		fmt.Fprintf(&b, "http://%s {\n\tredir https://%s{uri} 301\n}\n\n", domain, domain)
	}
	addr := "https://" + domain
	if port != 443 {
		addr = fmt.Sprintf("https://%s:%d", domain, port)
	}
	fmt.Fprintf(&b, "%s {\n\ttls \"%s\" \"%s\"\n\timport liteplus_proxy_log\n\treverse_proxy %s\n}\n", addr, crtPath, keyPath, upstream)
	return b.String(), nil
}

func EnsureCaddyfileImports(existing, commonPath, sitesGlob string) (string, bool) {
	commonLine := "import " + commonPath
	sitesLine := "import " + sitesGlob
	if strings.TrimSpace(existing) == "" {
		return "{\n\tauto_https off\n}\n\n" + commonLine + "\n" + sitesLine + "\n", true
	}
	lines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	hasCommon := false
	hasSites := false
	commonIdx := -1
	sitesIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == commonLine || trimmed == "import \""+commonPath+"\"" {
			hasCommon = true
			if commonIdx < 0 {
				commonIdx = i
			}
		}
		if trimmed == sitesLine || trimmed == "import \""+sitesGlob+"\"" {
			hasSites = true
			if sitesIdx < 0 {
				sitesIdx = i
			}
		}
	}
	if hasCommon && hasSites && commonIdx < sitesIdx {
		return existing, false
	}
	// If sites was imported before common, move common immediately above sites so the snippet is defined first.
	if hasCommon && hasSites && commonIdx > sitesIdx {
		cleaned := make([]string, 0, len(lines)+1)
		for i, line := range lines {
			if i == commonIdx {
				continue
			}
			if i == sitesIdx {
				cleaned = append(cleaned, commonLine)
			}
			cleaned = append(cleaned, line)
		}
		return strings.Join(cleaned, "\n"), true
	}
	if !hasCommon && hasSites {
		cleaned := make([]string, 0, len(lines)+1)
		for i, line := range lines {
			if i == sitesIdx {
				cleaned = append(cleaned, commonLine)
			}
			cleaned = append(cleaned, line)
		}
		return strings.Join(cleaned, "\n"), true
	}
	out := strings.TrimRight(existing, "\r\n") + "\n\n"
	if !hasCommon {
		out += commonLine + "\n"
	}
	if !hasSites {
		out += sitesLine + "\n"
	}
	return out, true
}

func RenderNginxCommon(logPath string, hasRealIP bool) (string, error) {
	if !validQuotedPath(logPath) {
		return "", fmt.Errorf("invalid nginx log path")
	}
	peerVar := "$remote_addr"
	if hasRealIP {
		peerVar = "$realip_remote_addr"
	}
	return fmt.Sprintf(`# Managed by Lite-Plus reverse proxy. Do not edit manually.
map $http_upgrade $liteplus_connection_upgrade {
    default upgrade;
    ''      close;
}

log_format liteplus_json escape=json
    '{"ts":$msec,"remote_addr":"$remote_addr","server_addr":"$server_addr",'
    '"server_port":$server_port,"host":"$host","method":"$request_method",'
    '"uri":"$request_uri","protocol":"$server_protocol","status":$status,'
    '"peer_addr":"%s"}';
`, peerVar), nil
}

func RenderNginxCloudflareSnippet(cidrs []string) string {
	var b strings.Builder
	b.WriteString("# Managed by Lite-Plus reverse proxy. Trust CF-Connecting-IP only from Cloudflare edge ranges.\n")
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr != "" {
			fmt.Fprintf(&b, "set_real_ip_from %s;\n", cidr)
		}
	}
	b.WriteString("real_ip_header CF-Connecting-IP;\n")
	b.WriteString("real_ip_recursive off;\n")
	return b.String()
}

func RenderNginxSite(site v2.ReverseProxySite, crtPath, keyPath, cfSnippetPath, logPath string, ipv6 bool) (string, error) {
	domain, err := v2.NormalizeReverseProxyDomain(site.Domain)
	if err != nil {
		return "", err
	}
	upstream, err := v2.NormalizeReverseProxyUpstream(site.Upstream)
	if err != nil {
		return "", err
	}
	if !validQuotedPath(crtPath) || !validQuotedPath(keyPath) || !validQuotedPath(logPath) {
		return "", fmt.Errorf("invalid nginx site path")
	}
	if site.DeployMode == v2.ReverseProxyDeployProxy && !validQuotedPath(cfSnippetPath) {
		return "", fmt.Errorf("invalid nginx cloudflare snippet path")
	}
	port := site.ListenPort
	if port == 0 {
		port = 443
	}
	sni := strings.ReplaceAll(domain, ".", `\.`)
	var b strings.Builder
	b.WriteString("# Managed by Lite-Plus reverse proxy. Do not edit manually.\n")
	if port == 443 && site.RedirectHTTP {
		b.WriteString("server {\n")
		b.WriteString("    listen 80;\n")
		if ipv6 {
			b.WriteString("    listen [::]:80;\n")
		}
		fmt.Fprintf(&b, "    server_name %s;\n", domain)
		fmt.Fprintf(&b, "    return 301 https://%s$request_uri;\n", domain)
		b.WriteString("}\n\n")
	}
	b.WriteString("server {\n")
	fmt.Fprintf(&b, "    listen %s ssl http2;\n", strconv.Itoa(port))
	if ipv6 {
		fmt.Fprintf(&b, "    listen [::]:%s ssl http2;\n", strconv.Itoa(port))
	}
	fmt.Fprintf(&b, "    server_name %s;\n", domain)
	fmt.Fprintf(&b, "    ssl_certificate \"%s\";\n", crtPath)
	fmt.Fprintf(&b, "    ssl_certificate_key \"%s\";\n", keyPath)
	b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
	if site.DeployMode == v2.ReverseProxyDeployProxy {
		fmt.Fprintf(&b, "    include \"%s\";\n", cfSnippetPath)
	}
	fmt.Fprintf(&b, "    access_log \"%s\" liteplus_json;\n", logPath)
	b.WriteString("    client_max_body_size 0;\n")
	b.WriteString("    if ($http_host = \"\") {\n")
	b.WriteString("        return 404;\n")
	b.WriteString("    }\n")
	fmt.Fprintf(&b, "    if ($host != %s) {\n", domain)
	b.WriteString("        return 404;\n")
	b.WriteString("    }\n")
	fmt.Fprintf(&b, "    if ($ssl_server_name !~* ^%s$) {\n", sni)
	b.WriteString("        return 404;\n")
	b.WriteString("    }\n")
	b.WriteString("    location / {\n")
	fmt.Fprintf(&b, "        proxy_pass http://%s;\n", upstream)
	b.WriteString("        proxy_http_version 1.1;\n")
	b.WriteString("        proxy_buffering off;\n")
	b.WriteString("        proxy_read_timeout 1h;\n")
	b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
	b.WriteString("        proxy_set_header Connection $liteplus_connection_upgrade;\n")
	b.WriteString("        proxy_set_header Host $http_host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Host $http_host;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func RenderNginxLogrotate(logPath, user, group string) string {
	if user == "" {
		user = "www-data"
	}
	if group == "" {
		group = "adm"
	}
	return fmt.Sprintf(`# Managed by Lite-Plus reverse proxy.
%s {
    daily
    rotate 7
    maxsize 100M
    missingok
    notifempty
    compress
    delaycompress
    create 0640 %s %s
    sharedscripts
    postrotate
        systemctl reload nginx >/dev/null 2>&1 || true
    endscript
}
`, logPath, user, group)
}
