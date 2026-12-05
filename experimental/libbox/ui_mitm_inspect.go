package libbox

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/sagernet/sing-box/experimental/httpdebug"
)

// CheckUIMITMTarget inspects effective module contributions without preparing a
// service, loading a CA, or making any network requests.
func CheckUIMITMTarget(configContent, targetURL, packageNames string) (string, error) {
	ctx := baseContext(nil)
	content, err := effectiveModuleConfig(ctx, configContent)
	if err != nil {
		return "", err
	}
	options, err := parseConfig(ctx, content)
	if err != nil {
		return "", err
	}
	target, err := url.Parse(targetURL)
	if err != nil || target.Hostname() == "" || target.Scheme != "https" || target.User != nil || target.Opaque != "" {
		return "", fmt.Errorf("MITM coverage requires an HTTPS URL without credentials")
	}
	port := uint64(443)
	if target.Port() != "" {
		port, err = strconv.ParseUint(target.Port(), 10, 16)
		if err != nil || port == 0 {
			return "", fmt.Errorf("invalid HTTPS port")
		}
	}
	var packages []string
	if packageNames != "" {
		if err = json.Unmarshal([]byte(packageNames), &packages); err != nil || packages == nil {
			return "", fmt.Errorf("package names must be an array of strings")
		}
	}
	result := struct {
		Enabled           bool     `json:"enabled"`
		Matched           bool     `json:"matched"`
		PackageRestricted bool     `json:"packageRestricted"`
		Packages          []string `json:"packages"`
	}{Packages: []string{}}
	if options.Experimental != nil && options.Experimental.MITM != nil {
		config := (*httpdebug.MITMConfig)(options.Experimental.MITM)
		result.Enabled = config.Enabled
		result.Matched = config.MatchTarget(target.Hostname(), uint16(port), packages)
		result.PackageRestricted = len(config.Packages) > 0
		if config.Packages != nil {
			result.Packages = config.Packages
		}
	}
	encoded, err := json.Marshal(result)
	return string(encoded), err
}
