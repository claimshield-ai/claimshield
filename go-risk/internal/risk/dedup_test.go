package risk

import (
	"strings"
	"testing"
)

// Same values as python-risk/tests/test_dedup.py: the engines must agree.
var goldenFingerprints = map[string]string{
	"professional_837.edi":  "5bcd755b8d54ba4cdb14665d322136495c9bfc7d61123901a1a5aeb9f3690f17",
	"institutional_837.edi": "7b05492da644e3a4590fbaab9453e245d74e75efd52a7659cb971630279e9897",
}

func firstFingerprint(edi, kind string) string { return ClaimFingerprints(edi, kind)[0].Fingerprint }

func TestGoldenFingerprintsMatchPython(t *testing.T) {
	for name, kind := range map[string]string{"professional_837.edi": "837P", "institutional_837.edi": "837I"} {
		if got := firstFingerprint(sample(t, name), kind); got != goldenFingerprints[name] {
			t.Errorf("%s: fingerprint %s, want %s", name, got, goldenFingerprints[name])
		}
	}
}

func TestFingerprintIgnoresClaimIDAndNumberFormat(t *testing.T) {
	edi := sample(t, "professional_837.edi")
	base := firstFingerprint(edi, "837P")
	variants := []string{
		strings.Replace(edi, "CLM*PROFCLM001*", "CLM*NEWPCN999*", 1),
		strings.Replace(strings.Replace(edi, "SV1*HC:99213*100*", "SV1*HC:99213*100.00*", 1), "CLM*PROFCLM001*150*", "CLM*PROFCLM001*150.0*", 1),
	}
	for i, v := range variants {
		if firstFingerprint(v, "837P") != base {
			t.Errorf("variant %d changed the fingerprint", i)
		}
	}
	if firstFingerprint(strings.Replace(edi, "HC:99213", "HC:99214", 1), "837P") == base {
		t.Error("procedure code change kept the fingerprint")
	}
}

func TestCanonicalNumber(t *testing.T) {
	for in, want := range map[string]string{"150": "150", "150.00": "150", "0150.0": "150", ".5": "0.5", "1.": "1",
		"": "", " 12 ": "12", "1E2": "1E2", "-5": "-5", "0": "0", "000": "0", "é": "é"} {
		if got := canonicalNumber(in); got != want {
			t.Errorf("canonicalNumber(%q) = %q, want %q", in, got, want)
		}
	}
}

type fakeLookup struct {
	seen  bool
	prior map[string]PriorClaim
}

func (f fakeLookup) InterchangeSeen(InterchangeKey) (bool, error) { return f.seen, nil }
func (f fakeLookup) PriorClaims([]string) (map[string]PriorClaim, error) {
	return f.prior, nil
}

func TestDuplicateFindings(t *testing.T) {
	edi := sample(t, "professional_837.edi")
	r, err := ProcessBatch(edi, "837P", "", "generic", nil, nil, false, fakeLookup{seen: true,
		prior: map[string]PriorClaim{goldenFingerprints["professional_837.edi"]: {ClaimID: "OLD1", ControlNumber: "000000009"}}})
	if err != nil {
		t.Fatal(err)
	}
	failed := failedRules(r)
	if !failed["X12.DUPLICATE.INTERCHANGE"] || !failed["CLAIM.DUPLICATE.EXACT"] || r["decision"].(M)["action"] != "REJECT" {
		t.Fatalf("expected duplicate rejection, got %v", failed)
	}
	if !has(r, func(f M) bool {
		return f["message"] == "Exact duplicate of claim OLD1 already received in interchange 000000009"
	}) {
		t.Error("missing prior-claim message")
	}
	off, _ := ProcessBatch(edi, "837P", "", "generic", nil, nil, false, nil)
	if mode := off["duplicateCheck"].(M)["mode"]; mode != "off" || failedRules(off)["CLAIM.DUPLICATE.EXACT"] {
		t.Errorf("off mode ran duplicate checks: %v", off["duplicateCheck"])
	}
	replacement := strings.Replace(edi, "*11:B:1*", "*11:B:7*", 1)
	rr, _ := ProcessBatch(replacement, "837P", "", "generic", nil, nil, false, fakeLookup{
		prior: map[string]PriorClaim{goldenFingerprints["professional_837.edi"]: {ClaimID: "OLD1"}}})
	if failedRules(rr)["CLAIM.DUPLICATE.EXACT"] {
		t.Error("replacement claim (frequency 7) was flagged")
	}
}
