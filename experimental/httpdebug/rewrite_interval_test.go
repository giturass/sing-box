package httpdebug

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRewriteMapLocalIntervalValidationForEverySource(t *testing.T) {
	sources := []string{`"data":"text"`, `"data_type":"text","data":"text"`, `"data_type":"base64","data":"eA=="`, `"data_type":"tiny-gif"`, `"data_type":"file","data":"asset.txt"`, `"resource":"asset"`}
	for _, source := range sources {
		for _, disabled := range []bool{false, true} {
			for _, interval := range []int64{-1, 0, 1, int64((1<<63 - 1) / time.Second), int64((1<<63-1)/time.Second) + 1} {
				t.Run(fmt.Sprintf("%s/disabled=%t/interval=%d", source, disabled, interval), func(t *testing.T) {
					content := fmt.Sprintf(`{"resources":{"asset":{"data_type":"text","data":"ok"}},"map_local":[{"pattern":".",%s,"disabled":%t,"update_interval":%d}]}`, source, disabled, interval)
					var config RewriteConfig
					err := json.Unmarshal([]byte(content), &config)
					valid := interval >= 0 && interval <= int64((1<<63-1)/time.Second)
					if (err == nil) != valid {
						t.Fatalf("valid=%t: %v", valid, err)
					}
					if !valid && !strings.Contains(err.Error(), "update_interval") {
						t.Fatalf("wrong validation: %v", err)
					}
				})
			}
		}
	}
}
