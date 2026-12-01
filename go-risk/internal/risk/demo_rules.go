package risk

// Port of python-risk/demo_rules.py: transparent, original demonstration rules.
// NOT a licensed TR3 or certified SNIP engine.

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	demoICD10Re   = regexp.MustCompile(`^[A-TV-Z][0-9][0-9AB][0-9A-Z]{0,4}$`)
	demoRevenueRe = regexp.MustCompile(`^[0-9]{4}$`)
	headerTags    = map[string]bool{"SE": true, "GE": true, "IEA": true, "ST": true, "GS": true, "ISA": true}
)

type demoLine struct {
	index int
	segs  []segment
}

type demoClaim struct {
	index int
	clm   []string
	segs  []segment
	lines []*demoLine
}

// EvaluateDemoRules mirrors evaluate_demo_rules. An empty kind means None.
func EvaluateDemoRules(edi, kind, payerProfile string) M {
	env, ok := readEnvelope(edi)
	if !ok {
		return M{"status": "NOT_EVALUATED", "findings": []any{}, "coverage": M{}, "notice": "Cannot parse interchange"}
	}
	segments := splitSegments(edi, env)
	findings := []any{}
	add := func(rule string, category int, level, status, message string, idx, line, claim any) {
		findings = append(findings, M{"ruleId": rule, "snipCategory": category, "level": level, "status": status,
			"severity": severityFor(status), "message": message, "segmentIndex": idx, "claimIndex": claim,
			"lineIndex": line, "source": "ClaimShield public demonstration rule (not licensed X12 TR3)"})
	}
	var claims []*demoClaim
	var current *demoClaim
	var line *demoLine
	for _, s := range segments {
		tag := s.el[0]
		if tag == "CLM" {
			current = &demoClaim{index: len(claims) + 1, clm: s.el}
			claims = append(claims, current)
			line = nil
		}
		if current != nil && !headerTags[tag] {
			current.segs = append(current.segs, s)
			if tag == "LX" {
				line = &demoLine{index: len(current.lines) + 1, segs: []segment{s}}
				current.lines = append(current.lines, line)
			} else if line != nil {
				line.segs = append(line.segs, s)
			}
		}
	}
	for _, c := range claims {
		n := c.index
		tags := map[string]bool{}
		for _, s := range c.segs {
			tags[s.el[0]] = true
		}
		if !tags["HI"] {
			add("DEMO.CLAIM.DIAGNOSIS_PRESENT", 2, "CLAIM", "FAIL", "HI diagnosis segment absent (demo rule)", nil, nil, n)
		}
		if kind == "837I" {
			if !tags["CL1"] {
				add("DEMO.I.CLAIM.CL1", 4, "CLAIM", "FAIL", "Institutional demo requires CL1 admission information", nil, nil, n)
			}
			hasStatement := false
			for _, s := range c.segs {
				if s.el[0] == "DTP" && len(s.el) > 1 && s.el[1] == "434" {
					hasStatement = true
				}
			}
			if !hasStatement {
				add("DEMO.I.CLAIM.STATEMENT_DATES", 4, "CLAIM", "FAIL", "Institutional demo requires DTP*434 statement dates", nil, nil, n)
			}
		}
		if kind == "837P" && tags["HI"] {
			add("DEMO.P.CLAIM.DIAGNOSIS", 4, "CLAIM", "PASS", "Professional claim diagnosis segment present", nil, nil, n)
		}
		hiCodes := 0
		for _, s := range c.segs {
			if s.el[0] != "HI" {
				continue
			}
			for _, v := range s.el[1:] {
				bits := strings.Split(v, ":")
				if len(bits) > 1 && (bits[0] == "ABK" || bits[0] == "ABF") {
					code := strings.ToUpper(strings.ReplaceAll(bits[1], ".", ""))
					hiCodes++
					if !demoICD10Re.MatchString(code) {
						add("DEMO.CODE.ICD10_FORMAT", 5, "CLAIM", "FAIL", "Diagnosis code does not match basic ICD-10-CM pattern", s.pos, nil, n)
					} else {
						add("DEMO.CODE.ICD10_FORMAT", 5, "CLAIM", "PASS", "Diagnosis code matches basic format; existence NOT verified", s.pos, nil, n)
					}
				}
			}
		}
		for _, l := range c.lines {
			ln := l.index
			var sv *segment
			for i := range l.segs {
				if oneOf(l.segs[i].el[0], "SV1", "SV2", "SV3") {
					sv = &l.segs[i]
					break
				}
			}
			if sv == nil {
				continue
			}
			idx, s := sv.pos, sv.el
			expected := map[string]string{"837P": "SV1", "837I": "SV2"}[kind]
			if expected != "" && s[0] != expected {
				add("DEMO.REL.LINE_TYPE", 3, "LINE", "FAIL", fmt.Sprintf("%s expects %s, found %s", kind, expected, s[0]), idx, ln, n)
			} else {
				add("DEMO.REL.LINE_TYPE", 3, "LINE", "PASS", "Service segment agrees with claim type", idx, ln, n)
			}
			hasServiceDate := false
			for _, x := range l.segs {
				if x.el[0] == "DTP" && len(x.el) > 1 && x.el[1] == "472" {
					hasServiceDate = true
				}
			}
			if !hasServiceDate {
				add("DEMO.SITUATIONAL.SERVICE_DATE", 4, "LINE", "WARN", "No DTP*472 service date on line; applicability depends on TR3/payer", idx, ln, n)
			} else {
				add("DEMO.SITUATIONAL.SERVICE_DATE", 4, "LINE", "PASS", "Service date segment supplied", idx, ln, n)
			}
			if s[0] == "SV1" {
				codefield := val(s, 1)
				if !strings.HasPrefix(codefield, "HC:") || len(codefield) == 3 {
					add("DEMO.CODE.PROCEDURE_FORMAT", 5, "LINE", "FAIL", "Professional demo expects SV101 with HC:procedure", idx, ln, n)
				} else {
					add("DEMO.CODE.PROCEDURE_FORMAT", 5, "LINE", "PASS", "Procedure qualifier present; CPT/HCPCS membership NOT verified", idx, ln, n)
				}
			}
			if s[0] == "SV2" {
				if !demoRevenueRe.MatchString(val(s, 1)) {
					add("DEMO.CODE.REVENUE_FORMAT", 5, "LINE", "FAIL", "Institutional SV201 revenue code must be four digits", idx, ln, n)
				} else {
					add("DEMO.CODE.REVENUE_FORMAT", 5, "LINE", "PASS", "Revenue code format valid; membership NOT verified", idx, ln, n)
				}
			}
			if s[0] == "SV1" && len(s) > 7 && s[7] != "" {
				badPointer := false
				for _, p := range strings.Split(s[7], ":") {
					if !isDigits(p) || atoi(p) < 1 || atoi(p) > hiCodes {
						badPointer = true
						break
					}
				}
				switch {
				case hiCodes == 0:
					add("DEMO.REL.DIAGNOSIS_POINTER", 3, "LINE", "FAIL", "Diagnosis pointers provided but no supported HI diagnosis found", idx, ln, n)
				case badPointer:
					add("DEMO.REL.DIAGNOSIS_POINTER", 3, "LINE", "FAIL", "SV107 diagnosis pointer is outside extracted diagnosis list", idx, ln, n)
				default:
					add("DEMO.REL.DIAGNOSIS_POINTER", 3, "LINE", "PASS", "Diagnosis pointers resolve within extracted diagnosis list", idx, ln, n)
				}
			}
		}
	}
	demoPayer := kind == "837P" && payerProfile == "demo-professional"
	// Demonstration-only SNIP-like category 6: an explicitly configured payer profile.
	// These are illustrative policies, not Medicare coverage determinations.
	if demoPayer {
		limit := mustDecimal("500")
		for _, c := range claims {
			pos := strings.Split(val(c.clm, 5), ":")[0]
			if pos == "11" {
				add("DEMO.PAYER.POS_11", 6, "CLAIM", "PASS", "Demo payer policy: office place of service 11 required", nil, nil, c.index)
			} else {
				add("DEMO.PAYER.POS_11", 6, "CLAIM", "FAIL", "Demo payer policy: expected place of service 11", nil, nil, c.index)
			}
			amount, valid := parseDecimal(val(c.clm, 2))
			status := "FAIL"
			if len(c.clm) > 2 && valid && amount.cmp(limit) <= 0 {
				status = "PASS"
			}
			add("DEMO.PAYER.MAX_CHARGE", 6, "CLAIM", status, "Demo payer maximum claim charge 500 checked", nil, nil, c.index)
		}
	}
	// Demonstration-only SNIP-like category 7: partner envelope alignment.
	if demoPayer {
		var isa, gs []string
		for _, s := range segments {
			if isa == nil && s.el[0] == "ISA" {
				isa = s.el
			}
			if gs == nil && s.el[0] == "GS" {
				gs = s.el
			}
		}
		if isa != nil && gs != nil && len(isa) > 8 && len(gs) > 3 {
			if pyStrip(isa[6]) == pyStrip(gs[2]) {
				add("DEMO.PARTNER.SENDER_MATCH", 7, "INTERCHANGE", "PASS", "GS02 matches ISA06", nil, nil, nil)
			} else {
				add("DEMO.PARTNER.SENDER_MATCH", 7, "INTERCHANGE", "FAIL", "GS02 does not match ISA06", nil, nil, nil)
			}
			if pyStrip(isa[8]) == pyStrip(gs[3]) {
				add("DEMO.PARTNER.RECEIVER_MATCH", 7, "INTERCHANGE", "PASS", "GS03 matches ISA08", nil, nil, nil)
			} else {
				add("DEMO.PARTNER.RECEIVER_MATCH", 7, "INTERCHANGE", "FAIL", "GS03 does not match ISA08", nil, nil, nil)
			}
		} else {
			add("DEMO.PARTNER.ENVELOPE", 7, "INTERCHANGE", "FAIL", "Cannot evaluate partner envelope alignment", nil, nil, nil)
		}
	}
	payerStatus := "NOT_EVALUATED"
	if demoPayer {
		payerStatus = "DEMO_EXECUTED"
	}
	coverage := M{
		"1": M{"status": "PARTIAL", "scope": "Envelope and basic syntax handled by existing preflight; not full TR3"},
		"2": M{"status": "PARTIAL", "scope": "Demo required diagnosis and claim/line presence; not full TR3"},
		"3": M{"status": "DEMO_EXECUTED", "scope": "Claim-line balancing in workflow; service type and diagnosis-pointer relations"},
		"4": M{"status": "DEMO_EXECUTED", "scope": "Selected 837I CL1/DTP434 and service-date situations"},
		"5": M{"status": "FORMAT_ONLY", "scope": "ICD-10, procedure qualifier and revenue format; no authoritative membership"},
		"6": M{"status": payerStatus, "scope": "Demo payer POS/charge policy only when demo-professional profile selected; no real benefit coverage dataset"},
		"7": M{"status": payerStatus, "scope": "Demo sender/receiver alignment only when demo-professional profile selected; no actual companion guide"},
	}
	summary := M{"PASS": 0, "FAIL": 0, "WARN": 0}
	for _, f := range findings {
		s := f.(M)["status"].(string)
		summary[s] = summary[s].(int) + 1
	}
	status := "DEMO_CHECKS_PASSED"
	if summary["FAIL"].(int) > 0 {
		status = "FAIL"
	}
	return M{"status": status, "findings": findings, "coverage": coverage, "summary": summary,
		"notice": "Original demo subset only; SNIP categories 1-7 and HIPAA TR3 compliance are NOT certified."}
}
