package risk

// Port of python-risk/engine.py: basic 837 parse plus heuristic claim scoring.

import (
	"strings"
	"time"
)

var engineRequired = []string{"ISA", "GS", "ST", "BHT", "NM1", "CLM", "SE", "GE", "IEA"}

// parse837 mirrors parse_837 and returns the parsed segments plus structural errors.
func parse837(raw string) ([][]string, []string) {
	raw = pyStrip(raw)
	env, ok := readEnvelope(raw)
	if !ok {
		return [][]string{}, []string{"ISA envelope missing or too short"}
	}
	parsed := [][]string{}
	for _, part := range strings.Split(raw, env.term) {
		if t := pyStrip(part); t != "" {
			parsed = append(parsed, strings.Split(t, env.elem))
		}
	}
	errs := []string{}
	indexOf := func(tag string) int {
		for i, s := range parsed {
			if s[0] == tag {
				return i
			}
		}
		return -1
	}
	for _, tag := range engineRequired {
		if indexOf(tag) < 0 {
			errs = append(errs, "Missing required segment: "+tag)
		}
	}
	stAt, seAt := indexOf("ST"), indexOf("SE")
	if stAt >= 0 && seAt >= 0 {
		st, se := parsed[stAt], parsed[seAt]
		if len(st) > 2 && len(se) > 2 && st[2] != se[2] {
			errs = append(errs, "ST02 and SE02 control numbers differ")
		}
		if len(se) > 1 && (seAt < stAt || !isDigits(se[1]) || atoi(se[1]) != seAt-stAt+1) {
			errs = append(errs, "SE01 segment count mismatch")
		}
	}
	if stAt >= 0 {
		if st := parsed[stAt]; len(st) < 2 || st[1] != "837" {
			errs = append(errs, "Not an X12 837 transaction")
		}
	}
	return parsed, errs
}

// Evaluate mirrors engine.evaluate.
func Evaluate(raw string, history []string, tenant string) M {
	segments, errs := parse837(raw)
	var claim []string
	for _, s := range segments {
		if s[0] == "CLM" {
			claim = s
			break
		}
	}
	var claimID any
	if len(claim) > 1 {
		claimID = claim[1]
	}
	amount, hasAmount := 0.0, false
	if len(claim) > 2 {
		if f, ok := pyFloat(claim[2]); ok {
			amount, hasAmount = f, true
		} else {
			errs = append(errs, "CLM02 amount invalid")
		}
	}
	duplicate := false
	if id, _ := claimID.(string); id != "" {
		for _, h := range history {
			if h == id {
				duplicate = true
				break
			}
		}
	}
	highAmount := hasAmount && amount > 10000
	score := 0.1
	if duplicate {
		score += 0.65
	}
	if highAmount {
		score += 0.2
	}
	score = min(0.99, score)
	signals := []string{}
	if duplicate {
		signals = append(signals, "DUPLICATE_CLAIM_ID")
	}
	if highAmount {
		signals = append(signals, "HIGH_CLAIM_AMOUNT")
	}
	action := "ACCEPT"
	switch {
	case len(errs) > 0:
		action = "REJECT"
	case score >= 0.7:
		action = "QUARANTINE"
	case score >= 0.3:
		action = "REVIEW"
	}
	// Python hashes json.dumps(..., sort_keys=True) with default separators and ensure_ascii.
	context := PyJSON(M{"tenant": tenant, "ruleVersion": "demo-0.1", "modelVersion": "heuristic-0.1", "action": action}, false, true)
	status := "PASSED"
	if len(errs) > 0 {
		status = "FAILED"
	}
	return M{
		"transactionId":  claimID,
		"tenantId":       tenant,
		"validation":     M{"status": status, "errors": errs},
		"riskAssessment": M{"score": round3(score), "signals": signals, "modelVersion": "heuristic-0.1"},
		"decision":       M{"action": action},
		"audit":          M{"contextDigest": sha256Hex(context), "timestamp": pyISO(time.Now())},
		"segmentCount":   len(segments),
	}
}
