package agent

import (
	"encoding/json"
	"regexp"

	"github.com/mkilijanek/artex/diskguard"
)

// heavyCommandRE matches Bash commands that can write a lot of scratch data: bbot scans, headless
// browsers (playwright, chromium, chrome, firefox) and bulk downloads.
var heavyCommandRE = regexp.MustCompile(`(?:^|[\s;&|(/"'` + "`" + `])(?:bbot|playwright|chromium(?:-browser)?|google-chrome|chrome|firefox|wget|aria2c|yt-dlp|git\s+clone|docker\s+pull|curl\s[^|;&]*(?:-[a-zA-Z]*[Oo]\b|--output|--remote-name))(?:[\s;&|)"']|$)`)

// diskGate is the free-space pre-flight; tests replace it.
var diskGate = diskguard.GateDefault

// heavyToolRefusal returns a tool error message when a Bash call looks like a heavy tool and disk
// space is below the refuse threshold. It only applies with ARTEX_SANDBOX=off (the caller checks):
// required mode is bounded by the worker's tmpfs. A probe error never refuses (diskguard fails open).
func heavyToolRefusal(input json.RawMessage) string {
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &in) != nil || !heavyCommandRE.MatchString(in.Command) {
		return ""
	}
	return diskGate("a heavy tool (bbot, browser or large download)")
}
