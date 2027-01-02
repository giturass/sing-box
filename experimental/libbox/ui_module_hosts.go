package libbox

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/common/surgemodule"
	"github.com/sagernet/sing-box/option"
)

// Encrypted DNS servers named by hostname require an explicit resolver in
// sing-box. Use the base profile only, before any module servers are added.
func moduleDNSBootstrap(profile option.Options) *option.DomainResolveOptions {
	if route := profile.Route; route != nil && route.DefaultDomainResolver != nil && route.DefaultDomainResolver.Server != "" {
		return route.DefaultDomainResolver
	}
	// box.New assigns "0" to the first untagged server. Expansion also
	// inserts a local server at that index if the profile has no servers.
	tag := "0"
	if dns := profile.DNS; dns != nil {
		if dns.Final != "" {
			tag = dns.Final
		} else if len(dns.Servers) > 0 && dns.Servers[0].Tag != "" {
			tag = dns.Servers[0].Tag
		}
	}
	return &option.DomainResolveOptions{Server: tag}
}

func (p *surgeModule) parseHost(line string) error {
	pattern, value, found := strings.Cut(line, "=")
	pattern, value = strings.TrimSpace(pattern), strings.TrimSpace(value)
	if !found || value == "" {
		return fmt.Errorf("expected a host and address")
	}
	kind := "DOMAIN"
	if strings.ContainsAny(pattern, "*?") {
		kind = "DOMAIN-WILDCARD"
	}
	match, err := surgemodule.Domain(kind, pattern)
	if err != nil {
		return err
	}
	if strings.HasPrefix(strings.ToLower(value), "server:") {
		name := strings.TrimSpace(value[len("server:"):])
		tag, ok := p.dnsServers[name]
		if !ok {
			server, err := moduleResolver(name, p.dnsBootstrap)
			if err != nil {
				return err
			}
			if p.dnsServers == nil {
				p.dnsServers = map[string]string{}
			}
			tag = fmt.Sprintf("%s_dns_%d", moduleStorageNamespace(p.source.ID), len(p.dnsServers))
			server["tag"] = tag
			p.dnsServers[name] = tag
			p.add("dns", "servers", server)
		}
		match["server"] = tag
		p.add("dns", "rules", match)
		return nil
	}
	answers := map[string][]string{}
	for part := range strings.SplitSeq(value, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(part))
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("expected IP addresses or a server: resolver")
		}
		family := "A"
		if ip.Is6() {
			family = "AAAA"
		}
		// sing-box rewrites the wildcard record owner to the actual DNS question.
		answers[family] = append(answers[family], "*. 60 IN "+family+" "+ip.String())
	}
	// Answer both families authoritatively, including an empty response when
	// a mapping has no address in the requested family.
	for _, family := range []string{"A", "AAAA"} {
		rule := maps.Clone(match)
		rule["query_type"], rule["action"] = family, "predefined"
		if records := answers[family]; len(records) > 0 {
			rule["answer"] = records
		}
		p.add("dns", "rules", rule)
	}
	return nil
}

func moduleResolver(name string, bootstrap *option.DomainResolveOptions) (moduleObject, error) {
	switch strings.ToLower(name) {
	case "system", "syslib":
		return moduleObject{"type": "local"}, nil
	}
	if ip, err := netip.ParseAddr(name); err == nil && ip.Zone() == "" {
		return moduleObject{"type": "udp", "server": ip.String()}, nil
	}
	if !strings.Contains(name, "://") {
		name = "udp://" + name
	}
	u, err := url.Parse(name)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(u.Hostname(), ",%") || strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("invalid DNS server")
	}
	switch u.Scheme {
	case "udp", "tcp", "tls", "quic":
		if u.Path != "" {
			return nil, fmt.Errorf("unexpected DNS server path")
		}
	case "https", "h3":
	default:
		return nil, fmt.Errorf("unsupported DNS server scheme %q", u.Scheme)
	}
	server := moduleObject{"type": u.Scheme, "server": u.Hostname()}
	if _, err := netip.ParseAddr(u.Hostname()); err != nil {
		if u.Scheme == "udp" || u.Scheme == "tcp" {
			return nil, fmt.Errorf("expected an IP address for %s DNS", u.Scheme)
		}
		if _, err := surgemodule.Domain("DOMAIN", u.Hostname()); err != nil {
			return nil, err
		}
		if bootstrap != nil {
			server["domain_resolver"] = bootstrap
		}
	}
	if u.Path != "" {
		server["path"] = u.Path
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("invalid DNS server port")
		}
		server["server_port"] = port
	}
	return server, nil
}
