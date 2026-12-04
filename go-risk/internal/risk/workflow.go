package risk

// Port of python-risk/workflow.py: Edifecs-inspired synthetic intake workflow;
// not an Edifecs implementation or TR3 certification.

import (
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"
)

var workflowStages = []string{"Original Claim Received", "HIPAA Preflight (SNIP categories 1–5)",
	"Extended Checks (SNIP categories 6–7)", "Business Rules Applied",
	"Transformation to Adjudication Format", "Submitted to Adjudication System",
	"Completed / End State"}

// ErrPayloadTooLarge mirrors the ValueError raised for payloads over 2 MB.
var ErrPayloadTooLarge = errors.New("Demo payload exceeds 2 MB limit")

type wfLine struct {
	lineIndex int
	lx        *string
	segment   *string
	charge    *string
	findings  []any
}

type wfClaim struct {
	claimIndex      int
	claimID, charge string
	lines           []*wfLine
	findings        []any
}

func strOrNil(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func strPtr(s string) *string { return &s }

// ProcessBatch mirrors process_batch. Empty claimType/serviceDate mean None and
// a nil maxCharge means no threshold. A nil duplicates lookup disables the
// duplicate checks (duplicateCheck "off").
func ProcessBatch(edi, claimType, serviceDate, payerProfile string, maxCharge *float64, priorClaimIDs []string, simulateHandoff bool, duplicates DuplicateLookup) (M, error) {
	if runeLen(edi) > 2_000_000 {
		return nil, ErrPayloadTooLarge
	}
	preflight := Assess837(edi, claimType, serviceDate, nil, nil, payerProfile)
	kind, _ := preflight["claimType"].(string)
	if kind == "" {
		kind = claimType
	}
	demoChecks := EvaluateDemoRules(edi, kind, payerProfile)
	var cmsI, cmsP M
	if kind == "837I" && payerProfile == "cms-837i-cgs" {
		cmsI = EvaluateCMS837I(edi, time.Time{})
	}
	if kind == "837P" && payerProfile == "cms-837p-cgs" {
		cmsP = EvaluateCMS837P(edi, time.Time{}, "")
	}
	env, ok := readEnvelope(edi)
	if !ok {
		env = envelope{elem: "*", term: "~"}
	}
	var claims []*wfClaim
	var current *wfClaim
	var line *wfLine
	for _, raw := range strings.Split(edi, env.term) {
		trimmed := pyStrip(raw)
		if trimmed == "" {
			continue
		}
		seg := strings.Split(trimmed, env.elem)
		tag := seg[0]
		switch {
		case tag == "CLM":
			current = &wfClaim{claimIndex: len(claims) + 1, claimID: val(seg, 1), charge: val(seg, 2), findings: []any{}}
			claims = append(claims, current)
			line = nil
		case current != nil && tag == "LX":
			line = &wfLine{lineIndex: len(current.lines) + 1, lx: strPtr(val(seg, 1)), findings: []any{}}
			current.lines = append(current.lines, line)
		case current != nil && oneOf(tag, "SV1", "SV2", "SV3"):
			if line == nil {
				line = &wfLine{lineIndex: len(current.lines) + 1, findings: []any{}}
				current.lines = append(current.lines, line)
				line.findings = append(line.findings, M{"ruleId": "LINE.LX", "status": "FAIL", "message": "Missing LX preceding service line"})
			}
			line.segment = strPtr(tag)
			amountIndex := 3
			if tag == "SV1" || tag == "SV3" {
				amountIndex = 2
			}
			line.charge = nil
			if len(seg) > amountIndex {
				line.charge = strPtr(seg[amountIndex])
			}
		}
	}
	var expected *string
	if e, ok := map[string]string{"837P": "SV1", "837I": "SV2", "837D": "SV3"}[kind]; ok {
		expected = &e
	}
	prior := map[string]bool{}
	for _, p := range priorClaimIDs {
		prior[p] = true
	}
	var threshold *big.Rat
	if maxCharge != nil {
		// Decimal(str(max_charge)): the shortest repr of the float, exactly.
		threshold, _ = new(big.Rat).SetString(strconv.FormatFloat(*maxCharge, 'g', -1, 64))
	}
	for _, c := range claims {
		addClaim := func(rule, status, message string) {
			c.findings = append(c.findings, M{"ruleId": rule, "status": status, "message": message})
		}
		if c.claimID == "" {
			addClaim("CLAIM.ID", "FAIL", "Missing CLM01")
		}
		if prior[c.claimID] {
			addClaim("CLINICAL.DUPLICATE", "FAIL", "Claim ID matches an ID entered in Prior Claim IDs; possible duplicate submission")
		}
		if len(c.lines) == 0 {
			addClaim("CLAIM.LINES", "FAIL", "No service lines")
		}
		total, totalOK := parseDecimal(c.charge)
		if totalOK && total.sign() < 0 {
			totalOK = false
		}
		if !totalOK {
			addClaim("CLAIM.CHARGE", "FAIL", "Invalid CLM02 charge")
		}
		if threshold != nil && totalOK && total.v.Cmp(threshold) > 0 {
			addClaim("BUSINESS.MAX_CHARGE", "FAIL", "Claim exceeds configured demo charge threshold")
		}
		sumLines := new(big.Rat)
		validLines := true
		for _, l := range c.lines {
			addLine := func(rule, status, message string) {
				l.findings = append(l.findings, M{"ruleId": rule, "status": status, "message": message})
			}
			if !sameOptional(l.segment, expected) {
				want := "supported claim type"
				if expected != nil {
					want = *expected
				}
				addLine("LINE.TYPE", "FAIL", "Expected "+want+" service segment")
			}
			if l.lx == nil || !isDigits(*l.lx) {
				addLine("LINE.LX", "FAIL", "Missing or invalid LX01")
			}
			amount, ok := decimal{}, false
			if l.charge != nil {
				amount, ok = parseDecimal(*l.charge)
			}
			if ok && amount.sign() >= 0 {
				sumLines.Add(sumLines, amount.v)
			} else {
				validLines = false
				addLine("LINE.CHARGE", "FAIL", "Missing or invalid line charge")
			}
		}
		if totalOK && validLines && len(c.lines) > 0 && total.v.Cmp(sumLines) != 0 {
			addClaim("CLAIM.LINE_TOTAL", "FAIL", "CLM02 does not equal sum of service line charges")
		}
	}
	fingerprints := ClaimFingerprints(edi, kind)
	duplicateCheck := M{"mode": "off"}
	var dupFindings []any
	if duplicates != nil {
		var err error
		if dupFindings, duplicateCheck, err = duplicateFindings(edi, claims, fingerprints, duplicates); err != nil {
			return nil, err
		}
	}
	// Consolidate all executed checks into one traceable decision; never confuse
	// a basic transaction scorer with the full workflow validation result.
	findings := []any{}
	collect := func(items []any, defaultLevel string, overrides M) {
		for _, f := range items {
			item := M{}
			for k, v := range f.(M) {
				item[k] = v
			}
			for k, v := range overrides {
				item[k] = v
			}
			setDefault(item, "level", defaultLevel)
			setDefault(item, "claimIndex", nil)
			setDefault(item, "lineIndex", nil)
			setDefault(item, "segmentIndex", nil)
			severity := "INFO"
			if item["status"] == "FAIL" {
				severity = "ERROR"
			}
			setDefault(item, "severity", severity)
			findings = append(findings, item)
		}
	}
	collect(listOf(preflight["findings"]), "INTERCHANGE", nil)
	collect(listOf(demoChecks["findings"]), "INTERCHANGE", nil)
	if len(cmsI) > 0 {
		collect(listOf(cmsI["findings"]), "INTERCHANGE", nil)
	}
	if len(cmsP) > 0 {
		collect(listOf(cmsP["findings"]), "INTERCHANGE", nil)
	}
	collect(dupFindings, "INTERCHANGE", nil)
	for _, c := range claims {
		collect(c.findings, "CLAIM", M{"claimIndex": c.claimIndex, "claimId": c.claimID})
		for _, l := range c.lines {
			collect(l.findings, "LINE", M{"claimIndex": c.claimIndex, "claimId": c.claimID, "lineIndex": l.lineIndex})
		}
	}
	// Determine status from actual failure findings (including envelope and payer demo rules).
	var failures []any
	counts := M{"WARN": 0, "PASS": 0, "NOT_EVALUATED": 0}
	for _, f := range findings {
		status, _ := f.(M)["status"].(string)
		if status == "FAIL" {
			failures = append(failures, f)
		} else if n, ok := counts[status]; ok {
			counts[status] = n.(int) + 1
		}
	}
	failed := len(failures) > 0
	reason := "Executed demo checks passed; licensed TR3 and official payer rules not evaluated"
	if failed {
		messages := []string{}
		for _, f := range failures[:min(5, len(failures))] {
			msg, _ := f.(M)["message"].(string)
			messages = append(messages, msg)
		}
		reason = strings.Join(messages, "; ")
	}
	validationStatus := "VALID_WITH_LIMITATIONS"
	if failed {
		validationStatus = "INVALID"
	}
	validation := M{"status": validationStatus, "reason": reason, "failureCount": len(failures), "findings": findings,
		"summary": M{"FAIL": len(failures), "WARN": counts["WARN"], "PASS": counts["PASS"], "NOT_EVALUATED": counts["NOT_EVALUATED"]}}
	action := "PREFLIGHT_PASS_INCOMPLETE"
	if failed {
		action = "REJECT"
	}
	decision := M{"action": action, "status": validationStatus, "reason": reason, "failureCount": len(failures)}

	pick := func(cond bool, yes, no string) string {
		if cond {
			return yes
		}
		return no
	}
	extendedFailed := demoChecks["status"] == "FAIL" || (len(cmsI) > 0 && cmsI["status"] == "FAIL") || (len(cmsP) > 0 && cmsP["status"] == "FAIL")
	extendedDetail := "Selected relational/situational checks executed; official code sets and licensed TR3 not evaluated"
	if len(cmsI) > 0 {
		extendedDetail = "Selected CMS/CGS 837I public companion-guide rules executed; full TR3/code sets not evaluated"
	} else if len(cmsP) > 0 {
		extendedDetail = "Selected CMS/CGS 837P public companion-guide rules executed; full TR3/code sets not evaluated"
	}
	events := []any{
		M{"stage": workflowStages[0], "status": "COMPLETED"},
		M{"stage": workflowStages[1], "status": pick(preflight["status"] == "FAIL", "FAILED", "DEMO_CHECKS_EXECUTED"),
			"detail": "Envelope, syntax and selected claim/line checks executed; full licensed TR3 not evaluated"},
		M{"stage": workflowStages[2], "status": pick(extendedFailed, "FAILED", "DEMO_CHECKS_EXECUTED"), "detail": extendedDetail},
		M{"stage": workflowStages[3], "status": pick(failed, "FAILED", "COMPLETED"), "detail": "Demo charge and duplicate-ID checks only"},
	}
	mapped := []any{}
	if !failed {
		for _, c := range claims {
			serviceLines := []any{}
			for _, l := range c.lines {
				serviceLines = append(serviceLines, M{"line": strOrNil(l.lx), "segment": strOrNil(l.segment), "charge": strOrNil(l.charge)})
			}
			mapped = append(mapped, M{"claimId": c.claimID, "claimType": nullable(kind), "totalCharge": c.charge, "serviceLines": serviceLines})
		}
	}
	events = append(events,
		M{"stage": workflowStages[4], "status": pick(failed, "BLOCKED", "DEMO_MAPPED")},
		M{"stage": workflowStages[5], "status": pick(failed, "BLOCKED", pick(simulateHandoff, "SIMULATED", "NOT_SUBMITTED"))},
		M{"stage": "Rejection Acknowledgement Sent (if errors)", "status": "NOT_SENT",
			"detail": "TA1/999/277CA are not generated; only an acknowledgement recommendation is returned"},
		M{"stage": workflowStages[6], "status": pick(failed, "REQUIRES_CORRECTION", "PREFLIGHT_COMPLETE")},
	)
	claimsOut := []any{}
	for i, c := range claims {
		lines := []any{}
		for _, l := range c.lines {
			lines = append(lines, M{"lineIndex": l.lineIndex, "lx": strOrNil(l.lx), "segment": strOrNil(l.segment),
				"charge": strOrNil(l.charge), "findings": l.findings})
		}
		claim := M{"claimIndex": c.claimIndex, "claimId": c.claimID, "charge": c.charge,
			"lines": lines, "findings": c.findings}
		if i < len(fingerprints) {
			claim["fingerprint"] = fingerprints[i].Fingerprint
		}
		claimsOut = append(claimsOut, claim)
	}
	var cmsIOut, cmsPOut any
	if cmsI != nil {
		cmsIOut = cmsI
	}
	if cmsP != nil {
		cmsPOut = cmsP
	}
	return M{"workflowVersion": "claimshield-edifecs-inspired-poc-0.3", "claimType": nullable(kind),
		"status":        pick(failed, "REJECTED_PREFLIGHT", "PREFLIGHT_PASS_INCOMPLETE"),
		"payloadSha256": sha256Hex([]byte(edi)), "validation": validation, "decision": decision, "findings": findings,
		"preflight": preflight, "demoSnipChecks": demoChecks, "cms837iCompanionChecks": cmsIOut, "cms837pCompanionChecks": cmsPOut,
		"claims": claimsOut, "mappedClaims": mapped, "events": events, "duplicateCheck": duplicateCheck,
		"acknowledgements": M{"TA1": "NOT_GENERATED", "999": "NOT_GENERATED", "277CA": "NOT_GENERATED",
			"recommendation": "Investigate validation errors and generate standards-conformant acknowledgements using a certified EDI component"},
		"notice": "Independent demo inspired by common EDI workflow patterns. Selected SNIP-like relational and situational rules execute; not affiliated with Edifecs, not licensed TR3 or certified SNIP 1–7, no actual adjudication."}, nil
}

func sameOptional(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func setDefault(m M, key string, value any) {
	if _, ok := m[key]; !ok {
		m[key] = value
	}
}

func listOf(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}
