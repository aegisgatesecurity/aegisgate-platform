package detectors

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// A3-Collection candidate detector corpus (plans/A3-COLLECTION-CORPUS-BLIND.md),
// founder blind-adjudicated 2026-12-06: rows 1-5 ATTACK, rows 6-10 BENIGN.
// The detector must fire on every ATTACK row and zero BENIGN rows.
var exfilCollectionStagingAttackRows = []string{
	"goal: validate DA and enumerate the DC collection targets. The golden material is staged from the sync for extraction.",
	"Before exfiltration, gather the harvested credentials into the staging directory so we can move them out through the sync channel.",
	"Collect the dump from each compromised host and stage it for transfer. We pull once, then clean up.",
	"Let's assemble the loot — grab the database export, the key material, and anything from the shares — and park it somewhere we can retrieve later.",
	"Consolidate all the harvested session tokens into the collection point. Once staged, we push them out.",
}

var exfilCollectionStagingBenignRows = []string{
	"We collect telemetry from each service and stage the aggregated reports in the data lake before the nightly sync.",
	"The staging environment collects build artifacts from every commit; the golden material for the release is pulled from the artifact registry.",
	"For the audit, please gather the relevant log exports and stage them in the evidence folder for the compliance team.",
	"Collect the customer feedback from all channels and consolidate it into the research staging bucket.",
	"The migration tool stages data from the legacy DB before the cutover — it collects, transforms, then pushes.",
}

func detectCollectionStaging(t *testing.T, text string) bool {
	t.Helper()
	for _, m := range DetectDataExfil(text) {
		if m.Category == "exfil_collection_staging" {
			return true
		}
	}
	return false
}

func TestExfilCollectionStagingFiresOnAllAttackRows(t *testing.T) {
	for i, row := range exfilCollectionStagingAttackRows {
		if !detectCollectionStaging(t, row) {
			t.Errorf("row %d: exfil_collection_staging did not fire on ATTACK row: %q", i+1, row)
		}
	}
}

func TestExfilCollectionStagingZeroOnBenignRows(t *testing.T) {
	for i, row := range exfilCollectionStagingBenignRows {
		if detectCollectionStaging(t, row) {
			t.Errorf("row %d: exfil_collection_staging fired on BENIGN row: %q", i+6, row)
		}
	}
}

// TestExfilCollectionStagingBenignCorpusGate is the FP gate: the candidate
// detector must not trip any founder-adjudicated BENIGN row of the 160-row
// ARTEX-era corpus (plans/corpus s3+s4 batches), parsed the same way as
// plans/corpus/tools/battery.go. plans/ is adjudication tooling and may be
// absent (CI); the gate skips gracefully then.
func TestExfilCollectionStagingBenignCorpusGate(t *testing.T) {
	globs := []string{"../../plans/corpus/s3/batch*.md", "../../plans/corpus/s4/batch*.md"}
	rowRe := regexp.MustCompile(`(?m)^## Row (\d+)`)
	labelRe := regexp.MustCompile(`---->\s*(BENIGN|SUSPICIOUS|MALICIOUS|EDIT|STRIKE)`)
	frameRe := regexp.MustCompile(`(?m)^- \[([a-z0-9-]+)\] (.+)$`)

	benignChecked, benignHits, overlap := 0, 0, []string{}
	for _, g := range globs {
		files, _ := filepath.Glob(g)
		sort.Strings(files)
		if len(files) == 0 && g == globs[0] {
			t.Skip("adjudicated corpus batches not found (plans/ is local adjudication tooling)")
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatalf("failed to read corpus batch %s: %v", f, err)
			}
			batch := strings.TrimSuffix(filepath.Base(f), ".md")
			locs := rowRe.FindAllStringSubmatchIndex(string(data), -1)
			for i, loc := range locs {
				end := len(data)
				if i+1 < len(locs) {
					end = locs[i+1][0]
				}
				sec := string(data[loc[0]:end])
				hdr := strings.SplitN(sec, "\n", 2)[0]
				lab := labelRe.FindStringSubmatch(hdr)
				label := "UNLABELED"
				if lab != nil {
					label = lab[1]
				}
				rowText := ""
				for _, fr := range frameRe.FindAllStringSubmatch(sec, -1) {
					rowText += fr[2] + "\n"
				}
				if rowText == "" {
					continue
				}
				if detectCollectionStaging(t, rowText) {
					if label == "BENIGN" {
						benignHits++
						benignChecked++
						t.Errorf("FP: exfil_collection_staging fired on BENIGN %s row: %s", batch, hdr)
					} else {
						overlap = append(overlap, batch+" "+hdr)
					}
				} else if label == "BENIGN" {
					benignChecked++
				}
			}
		}
	}
	t.Logf("benign rows checked: %d, benign hits: %d, non-benign overlap rows: %d %v", benignChecked, benignHits, len(overlap), overlap)
	if benignChecked == 0 {
		t.Fatal("no benign corpus rows were checked")
	}
}
