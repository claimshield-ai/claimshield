package risk

// Port of python-risk/cms_837i_cgs.py: selected public CMS/CGS August 2026 837I
// companion-guide checks (v10.0). Not a replacement for the licensed ASC X12
// 005010X223A2 TR3, code-set verification, enrollment or CMS acceptance testing.

import (
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	cms837IProfile   = "cms-837i-cgs"
	cms837IAuthority = "CMS/CGS Medicare FFS 837I Companion Guide v10.0 (August 2026)"
)

var (
	cms837IReceivers = map[string]bool{"15201": true, "15101": true, "15004": true}
	cms837INM1Loops  = map[string]string{"41": "1000A", "40": "1000B", "85": "2010AA", "IL": "2010BA", "PR": "2010BB", "71": "2310A", "72": "2310B", "ZZ": "2310C", "82": "2310D", "77": "2310E", "DN": "2310F"}
	cms837INM105Ents = map[string]bool{"41": true, "IL": true, "71": true, "72": true, "ZZ": true, "82": true, "DN": true}
	cms837IMaxUnits  = mustDecimal("999999.9")
	cms837IFutureDTP = map[string]bool{"472": true, "435": true, "096": true, "050": true, "573": true}
)

// EvaluateCMS837I mirrors evaluate_cms_837i. A zero asOf means today.
func EvaluateCMS837I(edi string, asOf time.Time) M {
	if asOf.IsZero() {
		asOf = today()
	}
	findings := []any{}
	add := cmsFinding("CMS837I.", cms837IAuthority, &findings)
	env, ok := readEnvelope(edi)
	if !ok {
		add("ISA", "FAIL", "Cannot parse ISA interchange header", nil, nil, nil, "")
		return M{"status": "FAIL", "findings": findings, "profile": cms837IProfile, "coverage": "SELECTED_PUBLIC_COMPANION_GUIDE_RULES"}
	}
	comp := env.comp
	segments := splitSegments(edi, env)
	future := func(s string) bool {
		d, ok := parseD8(s)
		return ok && d.After(asOf)
	}
	isaIdx, isa := firstSegment(segments, "ISA")
	gsIdx, gs := firstSegment(segments, "GS")
	stIdx, st := firstSegment(segments, "ST")
	bhtIdx, bht := firstSegment(segments, "BHT")
	// The Python version looks the index up with field[:3], which raises KeyError
	// for GS08 ('GS0'); the GS segment index is the evident intent.
	for _, c := range []struct {
		field, actual, expected string
		idx                     any
	}{
		{"ISA01", val(isa, 1), "00", isaIdx}, {"ISA03", val(isa, 3), "00", isaIdx},
		{"ISA14", val(isa, 14), "1", isaIdx}, {"GS08", val(gs, 8), "005010X223A2", gsIdx},
		{"BHT02", val(bht, 2), "00", bhtIdx}, {"BHT06", val(bht, 6), "CH", bhtIdx},
	} {
		if c.actual != c.expected {
			shown := c.actual
			if shown == "" {
				shown = "(missing)"
			}
			add(c.field, "FAIL", fmt.Sprintf("%s must be %s; received %s", c.field, c.expected, shown), c.idx, nil, nil, "")
		}
	}
	blanks := strings.Repeat(" ", 10)
	if val(isa, 2) != blanks {
		add("ISA02", "FAIL", "ISA02 must contain exactly ten blanks", isaIdx, nil, nil, "")
	}
	if val(isa, 4) != blanks {
		add("ISA04", "WARN", "ISA04 ordinarily contains ten blanks; guide says security information is ignored", isaIdx, nil, nil, "")
	}
	for _, f := range []struct{ field, actual string }{{"ISA05", val(isa, 5)}, {"ISA07", val(isa, 7)}} {
		if !oneOf(f.actual, "28", "ZZ") {
			add(f.field, "FAIL", f.field+" must be 28 or ZZ", isaIdx, nil, nil, "")
		}
	}
	if pyStrip(val(isa, 6)) != pyStrip(val(gs, 2)) {
		add("SENDER.GS", "FAIL", "ISA06 and GS02 submitter identifiers differ", gsIdx, nil, nil, "")
	}
	if pyStrip(val(isa, 8)) != pyStrip(val(gs, 3)) {
		add("RECEIVER.GS", "FAIL", "ISA08 and GS03 receiver identifiers differ", gsIdx, nil, nil, "")
	}
	if !cms837IReceivers[pyStrip(val(isa, 8))] {
		add("RECEIVER.MAC", "FAIL", "ISA08 must be configured MAC contract number (15201, 15101, or 15004)", isaIdx, nil, nil, "")
	}
	if gs04 := val(gs, 4); gs04 != "" {
		if d, ok := parseD8(gs04); !ok || d.After(asOf) {
			add("GS04", "FAIL", "GS04 must be valid and not in future", gsIdx, nil, nil, "")
		}
	}
	if st02 := val(st, 2); !isDigits(st02) || atoi(st02) <= 0 {
		add("ST02", "FAIL", "ST02 must be positive numeric", stIdx, nil, nil, "")
	}
	seen := map[string]bool{}
	for _, sg := range segments {
		idx, s := sg.pos, sg.el
		if s[0] == "ST" {
			if seen[val(s, 2)] {
				add("ST02.UNIQUE", "FAIL", "ST02 must be unique in transmission", idx, nil, nil, "")
			}
			seen[val(s, 2)] = true
		}
		if s[0] == "SE" && (!isDigits(val(s, 2)) || atoi(val(s, 2)) <= 0) {
			add("SE02", "FAIL", "SE02 must be greater than zero", idx, nil, nil, "")
		}
		if s[0] == "HL" && val(s, 3) == "23" {
			add("2000C", "FAIL", "Medicare requires subscriber and patient to be the same; 2000C patient HL not accepted", idx, nil, nil, "")
		}
		if s[0] == "CUR" {
			add("2000A.CUR", "FAIL", "Foreign currency CUR segment is not accepted by Medicare", idx, nil, nil, "")
		}
	}

	// Analyze hierarchical context to avoid treating every NM1, REF, SBR, or N4 alike.
	// Segment positions and line numbers use -1 for Python's None.
	loop, subSeq := "", ""
	claim, line, claimIndex := -1, -1, 0
	var otherSBR []string
	var claimLines []decimal
	var claimTotal *decimal
	otherAmtD := false
	claimOrNil := func() any {
		if claim >= 0 {
			return claimIndex
		}
		return nil
	}
	finishClaim := func() {
		if claim < 0 {
			return
		}
		if subSeq == "S" && !otherAmtD {
			add("2320.AMT.D", "FAIL", "Secondary Medicare claim requires 2320 AMT*D amount", claim, claimIndex, nil, "2320")
		}
		unique := map[string]bool{}
		for _, v := range otherSBR {
			unique[v] = true
		}
		if len(unique) != len(otherSBR) {
			add("2320.SBR01.UNIQUE", "FAIL", "Each 2320 SBR01 payer responsibility must be different", claim, claimIndex, nil, "2320")
		}
		if subSeq == "P" && claimTotal != nil && len(claimLines) > 0 && decimalSum(claimLines).Cmp(claimTotal.v) != 0 {
			add("CLM02.BALANCE", "FAIL", "Primary Medicare CLM02 must equal sum of SV203 amounts", claim, claimIndex, nil, "2300")
		}
		if len(claimLines) > 449 {
			add("2400.LINE_LIMIT", "FAIL", "Claim exceeds 449 service lines", claim, claimIndex, nil, "2400")
		}
	}
	zero := new(big.Rat)
	for _, sg := range segments {
		idx, s := sg.pos, sg.el
		tag := s[0]
		switch {
		case tag == "HL":
			if val(s, 3) == "22" {
				loop, subSeq = "2000B", ""
			} else if val(s, 3) == "20" {
				loop = "2000A"
			}
		case tag == "NM1":
			entity := val(s, 1)
			if l, ok := cms837INM1Loops[entity]; ok {
				loop = l
			}
			if entity == "41" && pyStrip(val(s, 9)) != pyStrip(val(isa, 6)) {
				add("1000A.SUBMITTER", "FAIL", "1000A NM109 must match ISA06 and GS02", idx, nil, nil, loop)
			}
			if entity == "40" && pyStrip(val(s, 9)) != pyStrip(val(isa, 8)) {
				add("1000B.RECEIVER", "FAIL", "1000B NM109 must match ISA08 and GS03", idx, nil, nil, loop)
			}
			if entity == "IL" {
				if val(s, 2) != "1" {
					add("2010BA.NM102", "FAIL", "Subscriber entity type NM102 must be 1", idx, nil, nil, loop)
				}
				if val(s, 8) != "MI" {
					add("2010BA.NM108", "FAIL", "Subscriber qualifier NM108 must be MI", idx, nil, nil, loop)
				}
				if !mbiRe.MatchString(val(s, 9)) {
					add("2010BA.MBI", "FAIL", "Subscriber MBI must match CMS 11-position Medicare Beneficiary Identifier format", idx, nil, nil, loop)
				}
			}
			if entity == "PR" && val(s, 8) != "PI" {
				add("2010BB.NM108", "FAIL", "Payer identification qualifier NM108 must be PI", idx, nil, nil, loop)
			}
			if cms837INM105Ents[entity] && val(s, 5) != "" && !startsWithLetter.MatchString(val(s, 5)) {
				add("NM105", "FAIL", "When NM105 is supplied, it must begin with an alphabetic character", idx, claimOrNil(), nil, loop)
			}
		case tag == "N4" && oneOf(loop, "2010AA", "2310E"):
			if fiveDigitZIP.MatchString(val(s, 3)) {
				add(loop+".ZIP4", "FAIL", "CMS guide calls for 9998 extension when ZIP+4 absent", idx, claimOrNil(), nil, loop)
			}
		case tag == "SBR":
			if claim < 0 {
				subSeq, loop = val(s, 1), "2000B"
				if !oneOf(subSeq, "P", "S", "T") {
					add("2000B.SBR01", "FAIL", "SBR01 must be P, S, or T", idx, nil, nil, loop)
				}
				if val(s, 2) != "18" {
					add("2000B.SBR02", "FAIL", "SBR02 must be 18", idx, nil, nil, loop)
				}
				if val(s, 9) != "MA" {
					add("2000B.SBR09", "FAIL", "SBR09 must be MA for Medicare 837I", idx, nil, nil, loop)
				}
			} else {
				loop = "2320"
				otherSBR = append(otherSBR, val(s, 1))
				if oneOf(val(s, 9), "MA", "MB") {
					add("2320.SBR09", "FAIL", "Other payer SBR09 must not be MA or MB", idx, claimIndex, nil, loop)
				}
			}
		case tag == "DMG" && loop == "2010BA":
			if future(val(s, 2)) {
				add("2010BA.DOB", "FAIL", "Subscriber birth date must not be future", idx, nil, nil, loop)
			}
		case tag == "REF":
			if loop == "2010BA" && val(s, 1) == "SY" {
				add("2010BA.REF.SY", "FAIL", "Subscriber secondary ID REF*SY is not accepted", idx, nil, nil, loop)
			}
			if loop == "2010BB" {
				add("2010BB.REF", "FAIL", "Payer secondary ID REF is not accepted", idx, nil, nil, loop)
			}
			if loop == "2310F" {
				add("2310F.REF", "FAIL", "Referring provider REF not accepted for non-VA contractor", idx, claimIndex, nil, loop)
			}
		case tag == "CLM":
			finishClaim()
			claim, claimIndex, line = idx, claimIndex+1, -1
			claimLines, otherSBR, otherAmtD, loop = nil, nil, false, "2300"
			claimTotal = nil
			if d, ok := parseDecimal(val(s, 2)); ok {
				claimTotal = &d
			}
			if runeLen(val(s, 1)) > 20 {
				add("CLM01.TRUNCATION", "WARN", "Medicare stores/returns only first 20 characters of CLM01", idx, claimIndex, nil, loop)
			}
		case tag == "CN1" && claim >= 0:
			add("2300.CN1", "FAIL", "CN1 contract segment is not accepted by Medicare", idx, claimIndex, nil, "2300")
		case tag == "LX" && claim >= 0:
			loop, line = "2400", -1
			if isDigits(val(s, 1)) {
				line = atoi(val(s, 1))
			}
			if line < 1 || line > 449 {
				add("2400.LX01", "FAIL", "LX01 must be integer 1–449", idx, claimIndex, max(line, 0), loop)
			}
		case tag == "SV2" && claim >= 0:
			loop = "2400"
			fee, feeOK := parseDecimal(val(s, 3))
			qty, qtyOK := parseDecimal(val(s, 5))
			qual := strings.Split(val(s, 2), comp)[0]
			if !oneOf(qual, "HC", "HP") {
				add("2400.SV202", "FAIL", "SV202-1 must be HC or HP", idx, claimIndex, opt(line), loop)
			}
			if !feeOK || fee.v.Cmp(zero) <= 0 || fee.places() > 2 {
				add("2400.SV203", "FAIL", "SV203 charge must be positive with at most two decimal places", idx, claimIndex, opt(line), loop)
			} else {
				claimLines = append(claimLines, fee)
			}
			if !qtyOK || qty.v.Cmp(zero) <= 0 || qty.cmp(cms837IMaxUnits) > 0 || qty.places() > 1 {
				add("2400.SV205", "FAIL", "SV205 must be >0 and <=999999.9 with at most one decimal place", idx, claimIndex, opt(line), loop)
			}
		case tag == "LIN" && claim >= 0:
			loop = "2410"
			if !elevenDigitNDC.MatchString(val(s, 3)) {
				add("2410.LIN03", "FAIL", "Drug NDC LIN03 must have exactly 11 digits", idx, claimIndex, opt(line), loop)
			}
		case tag == "CTP" && claim >= 0 && loop == "2410":
			qty, ok := parseDecimal(val(s, 4))
			if !ok || qty.v.Cmp(zero) <= 0 || qty.cmp(cmsMaxNDCUnits) > 0 || qty.places() > 3 {
				add("2410.CTP04", "FAIL", "Drug unit count CTP04 must be >0 and <=9999999.999, up to 3 decimals", idx, claimIndex, opt(line), loop)
			}
		case tag == "PWK" && claim >= 0 && !oneOf(val(s, 2), "BM", "FX", "FT", "EL"):
			add("2300.PWK02", "FAIL", "PWK02 must be BM, FX, FT, or EL", idx, claimIndex, nil, "2300")
		case tag == "AMT" && loop == "2320" && val(s, 1) == "D":
			otherAmtD = true
		case tag == "CAS" && loop == "2320" && subSeq == "P":
			add("2320.CAS", "FAIL", "2320 CAS must not be submitted when Medicare is primary", idx, claimIndex, nil, loop)
		case tag == "DTP" && claim >= 0:
			qualifier, format, raw := val(s, 1), val(s, 2), val(s, 3)
			if format == "D8" && cms837IFutureDTP[qualifier] && future(raw) {
				add("DATE.FUTURE", "FAIL", "DTP "+qualifier+" date must not be future, subject to guide exceptions", idx, claimIndex, opt(line), loop)
			}
		}
		if tag == "SE" {
			finishClaim()
			claim, line = -1, -1
		}
	}
	finishClaim()
	add("TRADING_PARTNER.ENROLLMENT", "NOT_EVALUATED", "Authorized submitter-to-provider enrollment relationship requires CMS/CGS external registration data", nil, nil, nil, "")
	add("CODESET.MEMBERSHIP", "NOT_EVALUATED", "ICD-10, HCPCS, revenue and provider code-set membership require effective-date authoritative reference files", nil, nil, nil, "")
	add("TR3.COMPLETE", "NOT_EVALUATED", "Full 005010X223A2 implementation-guide editing requires licensed TR3 rules", nil, nil, nil, "")
	return M{"status": failStatus(findings, "PASS_WITH_LIMITATIONS"), "profile": cms837IProfile, "guideVersion": "10.0",
		"findings": findings, "coverage": "SELECTED_PUBLIC_COMPANION_GUIDE_RULES"}
}
