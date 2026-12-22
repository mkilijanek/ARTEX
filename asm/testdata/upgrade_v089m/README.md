# Output of the v0.8.9m tag for synthetic inputs

`inputs.json` holds four consecutive runs of one schedule: the assets and findings each run recorded, its clock, whether it was
complete, its coverage version and manifest, the ports its scan covered and the inventory it was compared with. Every name and
address is synthetic (`example.com`, `example.net`, `192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`).

The twelve `stepN_<name>.{assets,findings,changes}.json` files are the bytes that `asm.Diff`, `asm.MarshalAssets`,
`asm.MarshalFindings` and `asm.MarshalChanges` of the **v0.8.9m tag** (commit `5f515ca41af5c6020ef0a7cb663b8b66b3e56e95`) produce for
those inputs, where the baseline of step N is the parsed `assets.json` and `findings.json` of step N-1 (step 1 has none), as a run of
that release reads its baseline. They are the bytes without a final line end.

`server/asm_upgrade_v089m_test.go` (`TestUpgradeV089mReplayOfTagOutputIsByteIdentical`) replays the inputs with the current
code and requires the same bytes. They are the output of the tag's diff and encoder for hand-made inputs, not of its projection or
`asmFinalize` path and not a recording of a run. Do not regenerate them from the current code: they record what the tag produced. Change an input only together with a new generation from the tag.

## Generation

From a checkout of the v0.8.9m tag, copy `inputs.json` to `asm/testdata/upgrade_v089m/`, add the test below as
`asm/zz_gen_v089m_test.go`, run `go test ./asm -run TestGenV089m -count=1 -v`, and split the output at the `=====FILE name` and
`=====END` lines into the files of that name. Delete the extra file afterwards.

```go
package asm_test

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

type genStep struct {
	Name            string              `json:"name"`
	Now             time.Time           `json:"now"`
	Complete        bool                `json:"complete"`
	CoverageVersion int                 `json:"coverage_version"`
	Coverage        []asm.CoverageEntry `json:"coverage"`
	ScannedPorts    map[string][]int    `json:"scanned_ports"`
	Inventory       []string            `json:"inventory"`
	Assets          []asm.Asset         `json:"assets"`
	Findings        []asm.Finding       `json:"findings"`
}

func TestGenV089m(t *testing.T) {
	raw, err := os.ReadFile("testdata/upgrade_v089m/inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Steps []genStep `json:"steps"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	var base asm.Snapshot
	for i, s := range in.Steps {
		opts := asm.DiffOptions{Complete: s.Complete, Now: s.Now, CoverageVersion: s.CoverageVersion, Inventory: s.Inventory, ScannedPorts: s.ScannedPorts}
		if s.CoverageVersion != 0 {
			m := &asm.CoverageManifest{}
			for _, e := range s.Coverage {
				if err := m.Add(e); err != nil {
					t.Fatal(err)
				}
			}
			opts.Coverage = m
		}
		r := asm.Diff(base, asm.Snapshot{Assets: s.Assets, Findings: s.Findings}, opts)
		assets, _ := asm.MarshalAssets(r.Assets)
		findings, _ := asm.MarshalFindings(r.Findings)
		changes, _ := asm.MarshalChanges(r.Changes)
		for _, f := range []struct {
			name string
			b    []byte
		}{{"assets", assets}, {"findings", findings}, {"changes", changes}} {
			fmt.Printf("=====FILE step%d_%s.%s.json\n%s\n=====END\n", i+1, s.Name, f.name, f.b)
		}
		if base, err = asm.ParseSnapshot(assets, findings); err != nil {
			t.Fatal(err)
		}
	}
}
```
