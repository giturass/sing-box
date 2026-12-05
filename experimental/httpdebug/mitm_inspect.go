package httpdebug

// MatchTarget uses the same ordered hostname, port and application rules as a
// TLS connection. A nil packages slice asks only about hostname/port coverage;
// callers must expose that application scope remains unknown in that case.
func (c *MITMConfig) MatchTarget(host string, port uint16, packages []string) bool {
	if c == nil {
		return false
	}
	copyConfig := *c
	if packages == nil {
		copyConfig.Packages = nil
	}
	return copyConfig.matches(Metadata{Host: host, Port: port, Protocol: "tls", Packages: packages})
}
