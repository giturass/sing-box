package rule

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestBboxRuleSetSurgeRefresh(t *testing.T) {
	for _, tc := range []struct{ format, text string }{
		{C.RuleSetFormatSurge, "# test\r\nDOMAIN,exact.test\r\nDOMAIN-SUFFIX,example.test\r\nIP-CIDR,192.0.2.0/24,no-resolve"},
		{C.RuleSetFormatSurgeDomain, "\ufeffexact.test\n.example.test\n"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			set := &RemoteRuleSet{ctx: context.Background(), logger: logger.NOP(), tag: "surge", options: option.RuleSet{Format: tc.format}}
			require.NoError(t, set.loadBytes([]byte(tc.text)))
			matches := func(name string) bool { return set.Match(&adapter.InboundContext{Domain: name}) }
			require.True(t, matches("exact.test"))
			require.False(t, matches("sub.exact.test"))
			require.True(t, matches("sub.example.test"))
			for _, invalid := range []string{"# empty", tc.text + "\nDOMAIN,bad.test,REJECT", "\xff"} {
				require.Error(t, set.loadBytes([]byte(invalid)))
				require.True(t, matches("exact.test"))
				require.False(t, matches("bad.test"))
			}
		})
	}
}
