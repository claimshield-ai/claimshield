package risk

// Port of python-risk/cms_837p_cgs.py: selected CMS/CGS Medicare FFS 837P public
// companion-guide v10.0 (Aug 2026) edits. Not ASC X12 005010X222A1 TR3 conformance,
// code-set membership, enrollment verification or certified CMS acceptance testing.

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

const (
	cms837PProfile   = "cms-837p-cgs"
	cms837PAuthority = "CMS/CGS Medicare FFS 837P Companion Guide v10.0 (August 2026)"
)

var (
	cms837PMACCodes   = map[string]bool{"15202": true, "15102": true, "15004": true, "15201": true, "15101": true}
	mbiRe             = regexp.MustCompile(`^[1-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9][0-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9][0-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y][0-9][0-9]$`)
	anesthesiaMods    = map[string]bool{"AA": true, "AD": true, "QK": true, "QS": true, "QX": true, "QY": true, "QZ": true}
	cms837PNonFuture  = map[string]bool{"431": true, "454": true, "453": true, "439": true, "484": true, "455": true, "471": true, "304": true, "435": true, "096": true, "050": true, "573": true, "472": true, "607": true, "463": true}
	startsWithLetter  = regexp.MustCompile(`^[A-Za-z]`)
	fiveDigitZIP      = regexp.MustCompile(`^[0-9]{5}$`)
	elevenDigitNDC    = regexp.MustCompile(`^[0-9]{11}$`)
	cms837PMaxCharge  = mustDecimal("99999.99")
	cms837PMaxUnits   = mustDecimal("9999.9")
	cmsMaxNDCUnits    = mustDecimal("9999999.999")
	cms837PNM1Loops   = map[string]string{"41": "1000A", "40": "1000B", "85": "2010AA", "IL": "2010BA", "PR": "2010BB", "DN": "2310A", "82": "2310B", "77": "2310C", "DQ": "2310D"}
	cms837PNM105Ents  = map[string]bool{"41": true, "IL": true, "85": true, "DN": true, "82": true, "DQ": true}
	attachmentTransit = []string{"BM", "FX", "EL", "FT"}
)

func cmsFinding(prefix, authority string, findings *[]any) func(rule, status, message string, idx, claim, line any, loop string) {
	return func(rule, status, message string, idx, claim, line any, loop string) {
		level := "INTERCHANGE"
		if line != nil {
			level = "LINE"
		} else if claim != nil {
			level = "CLAIM"
		}
		*findings = append(*findings, M{"ruleId": prefix + rule, "status": status, "severity": severityFor(status),
			"level": level, "message": message, "segmentIndex": idx, "claimIndex": claim, "lineIndex": line,
			"loopId": nullable(loop), "authority": authority})
	}
}

func firstSegment(segments []segment, tag string) (any, []string) {
	for _, s := range segments {
		if s.el[0] == tag {
			return s.pos, s.el
		}
	}
	return nil, nil
}

func failStatus(findings []any, pass string) string {
	for _, f := range findings {
		if f.(M)["status"] == "FAIL" {
			return "FAIL"
		}
	}
	return pass
}

// EvaluateCMS837P mirrors evaluate_cms_837p. A zero asOf means today;
// an empty lineOfBusiness means the Python default "part-b".
func EvaluateCMS837P(edi string, asOf time.Time, lineOfBusiness string) M {
	if asOf.IsZero() {
		asOf = today()
	}
	if lineOfBusiness == "" {
		lineOfBusiness = "part-b"
	}
	findings := []any{}
	add := cmsFinding("CMS837P.", cms837PAuthority, &findings)
	env, ok := readEnvelope(edi)
	if !ok {
		add("ISA", "FAIL", "Cannot parse ISA envelope", nil, nil, nil, "")
		return M{"status": "FAIL", "profile": cms837PProfile, "guideVersion": "10.0", "findings": findings, "coverage": "SELECTED_PUBLIC_COMPANION_GUIDE_RULES"}
	}
	comp := env.comp
	segments := splitSegments(edi, env)
	future := func(s string) bool {
		d, ok := parseD8(s)
		return ok && d.After(asOf)
	}
	isaIdx, isa := firstSegment(segments, "ISA")
	gsIdx, gs := firstSegment(segments, "GS")
	bhtIdx, bht := firstSegment(segments, "BHT")
	for _, c := range []struct {
		field, actual, expected string
		idx                     any
	}{
		{"ISA01", val(isa, 1), "00", isaIdx}, {"ISA03", val(isa, 3), "00", isaIdx},
		{"ISA14", val(isa, 14), "1", isaIdx}, {"GS08", val(gs, 8), "005010X222A1", gsIdx},
		{"BHT02", val(bht, 2), "00", bhtIdx}, {"BHT06", val(bht, 6), "CH", bhtIdx},
	} {
		if c.actual != c.expected {
			shown := c.actual
			if shown == "" {
				shown = "(missing)"
			}
			add(c.field, "FAIL", fmt.Sprintf("%s must equal %s; received %s", c.field, c.expected, shown), c.idx, nil, nil, "")
		}
	}
	if val(isa, 2) != strings.Repeat(" ", 10) {
		add("ISA02", "FAIL", "ISA02 must contain ten blanks", isaIdx, nil, nil, "")
	}
	if !oneOf(val(isa, 5), "27", "ZZ") {
		add("ISA05", "FAIL", "ISA05 must be 27 or ZZ for 837P CGS", isaIdx, nil, nil, "")
	}
	if !oneOf(val(isa, 7), "27", "ZZ") {
		add("ISA07", "FAIL", "ISA07 must be 27 or ZZ for 837P CGS", isaIdx, nil, nil, "")
	}
	if pyStrip(val(isa, 6)) != pyStrip(val(gs, 2)) {
		add("SENDER.GS", "FAIL", "ISA06 must match GS02", gsIdx, nil, nil, "")
	}
	if pyStrip(val(isa, 8)) != pyStrip(val(gs, 3)) {
		add("RECEIVER.GS", "FAIL", "ISA08 must match GS03", gsIdx, nil, nil, "")
	}
	if !cms837PMACCodes[pyStrip(val(isa, 8))] {
		add("RECEIVER.MAC", "FAIL", "Receiver must use a CGS MAC contract number in the guide", isaIdx, nil, nil, "")
	}
	if gs04 := val(gs, 4); gs04 != "" {
		if d, ok := parseD8(gs04); !ok || d.After(asOf) {
			add("GS04", "FAIL", "GS04 must not be future date", gsIdx, nil, nil, "")
		}
	}
	seenST := map[string]bool{}
	gsCount := 0
	for _, sg := range segments {
		idx, s := sg.pos, sg.el
		switch s[0] {
		case "ST":
			if seenST[val(s, 2)] {
				add("ST02.UNIQUE", "FAIL", "ST02 must be unique within the interchange", idx, nil, nil, "")
			}
			seenST[val(s, 2)] = true
			if val(s, 3) != "005010X222A1" {
				add("ST03", "FAIL", "ST03 must identify Professional 005010X222A1", idx, nil, nil, "")
			}
		case "HL":
			if val(s, 3) == "23" {
				add("2000C", "FAIL", "Medicare requires subscriber to be patient; patient HL 2000C not allowed", idx, nil, nil, "")
			}
		case "CUR":
			add("2000A.CUR", "FAIL", "Foreign currency CUR segment not accepted", idx, nil, nil, "")
		case "GS":
			gsCount++
		}
	}
	if gsCount > 1 {
		add("GS.MULTIPLE", "FAIL", "CGS requires one GS-GE functional group per ISA-IEA", gsIdx, nil, nil, "")
	}

	// Keep the segment loop context so claim, line and interchange findings remain traceable.
	// Segment positions use -1 for Python's None.
	loop := ""
	claim, claimIx, line, lineIndex := -1, 0, -1, -1
	primary := ""
	var total *decimal
	var charges []decimal
	var otherSBR []string
	otherAmtD, posRequiringAdmit, lineRefXZ := false, false, false
	claimDates := map[string]bool{}
	lineModifiers := map[string]bool{}
	claimOrNil := func(truthy bool) any {
		if truthy {
			return claimIx
		}
		return nil
	}
	lineOrNil := func(truthy bool) any {
		if truthy {
			return opt(lineIndex)
		}
		return nil
	}
	lineOrZero := func() int { return max(lineIndex, 0) } // Python: line_index or 0

	closeLine := func() {
		if claim >= 0 && line >= 0 && lineModifiers["J1"] && !lineRefXZ {
			add("2410.REF.XZ", "FAIL", "Modifier J1 on SV1 requires REF*XZ in the same service line", line, claimIx, opt(lineIndex), "2410")
		}
	}
	closeClaim := func() {
		if claim < 0 {
			return
		}
		closeLine()
		if primary == "P" && total != nil && len(charges) > 0 && decimalSum(charges).Cmp(total.v) != 0 {
			add("2300.CLM02.BALANCE", "FAIL", "Primary Medicare CLM02 must equal sum of SV102 line charges", claim, claimIx, nil, "2300")
		}
		if primary == "S" {
			if !oneOf("P", otherSBR...) {
				add("2320.SBR.P", "FAIL", "Secondary claim needs a 2320 SBR with SBR01=P", claim, claimIx, nil, "2320")
			}
			if !otherAmtD {
				add("2320.AMT.D", "FAIL", "Secondary claim requires 2320 AMT*D amount", claim, claimIx, nil, "2320")
			}
		}
		if posRequiringAdmit && !claimDates["435"] {
			add("2300.DTP435", "FAIL", "Service-line POS 21, 51, or 61 requires claim-level DTP*435", claim, claimIx, nil, "2300")
		}
	}
	zero := new(big.Rat)
	for _, sg := range segments {
		idx, s := sg.pos, sg.el
		tag := s[0]
		switch {
		case tag == "HL":
			if val(s, 3) == "20" {
				loop = "2000A"
			}
			if val(s, 3) == "22" {
				loop = "2000B"
				if val(s, 4) != "0" {
					add("2000B.HL04", "FAIL", "Subscriber HL04 must be 0", idx, nil, nil, "")
				}
			}
		case tag == "NM1":
			ent := val(s, 1)
			if l, ok := cms837PNM1Loops[ent]; ok {
				loop = l
			}
			if ent == "41" && pyStrip(val(s, 9)) != pyStrip(val(isa, 6)) {
				add("1000A.NM109", "FAIL", "Submitter NM109 must match ISA06 and GS02", idx, nil, nil, loop)
			}
			if ent == "40" && pyStrip(val(s, 9)) != pyStrip(val(isa, 8)) {
				add("1000B.NM109", "FAIL", "Receiver NM109 must match ISA08 and GS03", idx, nil, nil, loop)
			}
			if ent == "IL" {
				if val(s, 2) != "1" {
					add("2010BA.NM102", "FAIL", "Subscriber NM102 must equal 1", idx, nil, nil, loop)
				}
				if val(s, 8) != "MI" {
					add("2010BA.NM108", "FAIL", "Subscriber NM108 must equal MI", idx, nil, nil, loop)
				}
				if !mbiRe.MatchString(val(s, 9)) {
					add("2010BA.MBI", "FAIL", "Subscriber NM109 must meet 11-character MBI format", idx, nil, nil, loop)
				}
			}
			if ent == "PR" && val(s, 8) != "PI" {
				add("2010BB.NM108", "FAIL", "Payer NM108 must equal PI", idx, nil, nil, loop)
			}
			if cms837PNM105Ents[ent] && val(s, 5) != "" && !startsWithLetter.MatchString(val(s, 5)) {
				add("NM105", "FAIL", "When supplied, NM105 must start with a letter", idx, claimOrNil(claim >= 0), nil, loop)
			}
		case tag == "N4" && oneOf(loop, "2010AA", "2310C", "2420C"):
			if fiveDigitZIP.MatchString(val(s, 3)) {
				add(loop+".ZIP4", "FAIL", "When ZIP+4 absent, guide instructs use of 9998 extension", idx, claimOrNil(claim > 0), lineOrNil(loop == "2420C"), loop)
			}
		case tag == "SBR":
			if claim < 0 {
				loop = "2000B"
				primary = val(s, 1)
				if !oneOf(primary, "P", "S") {
					add("2000B.SBR01", "FAIL", "SBR01 must equal P or S", idx, nil, nil, loop)
				}
				if val(s, 2) != "18" {
					add("2000B.SBR02", "FAIL", "SBR02 must equal 18", idx, nil, nil, loop)
				}
				if val(s, 9) != "MB" {
					add("2000B.SBR09", "FAIL", "SBR09 must equal MB for Medicare Professional", idx, nil, nil, loop)
				}
			} else {
				loop = "2320"
				otherSBR = append(otherSBR, val(s, 1))
				if oneOf(val(s, 9), "MA", "MB") {
					add("2320.SBR09", "FAIL", "Other payer SBR09 must not equal MA or MB", idx, claimIx, nil, loop)
				}
			}
		case tag == "REF":
			if loop == "2010AA" {
				add("2010AA.REF", "FAIL", "Billing-provider REF not accepted by non-VA CGS", idx, nil, nil, loop)
			}
			if loop == "2010BA" && val(s, 1) == "SY" {
				add("2010BA.REF.SY", "FAIL", "Subscriber REF*SY not accepted", idx, nil, nil, loop)
			}
			if loop == "2010BB" {
				add("2010BB.REF", "FAIL", "Payer secondary REF not accepted", idx, nil, nil, loop)
			}
			if claim >= 0 && line >= 0 && val(s, 1) == "XZ" {
				lineRefXZ = true
			}
		case tag == "DMG" && loop == "2010BA":
			if future(val(s, 2)) {
				add("2010BA.DMG02", "FAIL", "Subscriber DOB cannot be future", idx, nil, nil, loop)
			}
		case tag == "CLM":
			closeClaim()
			claim, claimIx, line, lineIndex = idx, claimIx+1, -1, -1
			charges, otherSBR, otherAmtD = nil, nil, false
			claimDates, posRequiringAdmit, loop = map[string]bool{}, false, "2300"
			total = nil
			if d, ok := parseDecimal(val(s, 2)); ok {
				total = &d
			}
			if runeLen(val(s, 1)) > 20 {
				add("2300.CLM01", "WARN", "Only first 20 characters of CLM01 are stored/returned by Medicare", idx, claimIx, nil, loop)
			}
			if total == nil || total.sign() < 0 || total.cmp(cms837PMaxCharge) > 0 || total.places() > 2 {
				add("2300.CLM02", "FAIL", "CLM02 must be 0 through 99999.99 with at most 2 decimals", idx, claimIx, nil, loop)
			}
			frequency := ""
			if parts := strings.Split(val(s, 5), comp); len(parts) > 2 {
				frequency = parts[2]
			}
			if frequency != "1" {
				add("2300.CLM05-3", "FAIL", "CLM05-3 must equal 1 (original)", idx, claimIx, nil, loop)
			}
		case tag == "CN1" && claim >= 0:
			if line >= 0 {
				add("2400.CN1", "FAIL", "CN1 contract information not accepted", idx, claimIx, opt(lineIndex), loop)
			} else {
				add("2300.CN1", "FAIL", "CN1 contract information not accepted", idx, claimIx, nil, loop)
			}
		case tag == "HCP" && line >= 0:
			add("2400.HCP", "FAIL", "HCP line pricing/repricing segment not accepted", idx, claimIx, opt(lineIndex), loop)
		case tag == "LX" && claim >= 0:
			closeLine()
			line = idx
			lineIndex = 0
			if isDigits(val(s, 1)) {
				lineIndex = atoi(val(s, 1))
			}
			lineModifiers, lineRefXZ, loop = map[string]bool{}, false, "2400"
		case tag == "SV1" && claim >= 0:
			loop = "2400"
			procedure := strings.Split(val(s, 1), comp)
			lineModifiers = map[string]bool{}
			for i := 2; i < len(procedure) && i < 6; i++ {
				lineModifiers[procedure[i]] = true
			}
			pos := val(s, 5)
			if procedure[0] != "HC" {
				add("2400.SV101", "FAIL", "SV101-1 must be HC", idx, claimIx, lineOrZero(), loop)
			}
			fee, ok := parseDecimal(val(s, 2))
			if !ok || fee.v.Cmp(zero) <= 0 || fee.cmp(cms837PMaxCharge) > 0 || fee.places() > 2 {
				add("2400.SV102", "FAIL", "SV102 must be positive, at most 99999.99, and at most 2 decimals", idx, claimIx, lineOrZero(), loop)
			} else {
				charges = append(charges, fee)
			}
			expected := "UN"
			for m := range lineModifiers {
				if anesthesiaMods[m] {
					expected = "MJ"
				}
			}
			if val(s, 3) != expected {
				add("2400.SV103", "FAIL", "SV103 must be "+expected+" for these modifiers", idx, claimIx, lineOrZero(), loop)
			}
			qty, ok := parseDecimal(val(s, 4))
			if !ok || qty.v.Cmp(zero) <= 0 || qty.cmp(cms837PMaxUnits) > 0 || qty.places() > 1 {
				add("2400.SV104", "FAIL", "SV104 must be >0 and <=9999.9 with <=1 decimal", idx, claimIx, lineOrZero(), loop)
			}
			if oneOf(pos, "21", "51", "61") {
				posRequiringAdmit = true
			}
		case tag == "LIN" && line >= 0:
			loop = "2410"
			if val(s, 2) != "N4" {
				add("2410.LIN02", "FAIL", "NDC qualifier LIN02 must equal N4", idx, claimIx, opt(lineIndex), loop)
			}
			if !elevenDigitNDC.MatchString(val(s, 3)) {
				add("2410.LIN03", "FAIL", "NDC LIN03 must have exactly 11 digits", idx, claimIx, opt(lineIndex), loop)
			}
		case tag == "CTP" && line >= 0 && loop == "2410":
			qty, ok := parseDecimal(val(s, 4))
			if !ok || qty.v.Cmp(zero) <= 0 || qty.cmp(cmsMaxNDCUnits) > 0 || qty.places() > 3 {
				add("2410.CTP04", "FAIL", "NDC units CTP04 must be >0 and <=9999999.999 with <=3 decimals", idx, claimIx, opt(lineIndex), loop)
			}
		case tag == "PWK" && claim >= 0 && !oneOf(val(s, 2), attachmentTransit...):
			add("PWK02", "FAIL", "PWK02 attachment transport must be BM, FX, EL or FT", idx, claimIx, lineOrNil(line > 0), loop)
		case tag == "CAS" && claim >= 0 && loop == "2320" && primary == "P":
			add("2320.CAS", "FAIL", "CAS in 2320 is disallowed when Medicare is primary", idx, claimIx, nil, loop)
		case tag == "AMT" && loop == "2320" && val(s, 1) == "D":
			otherAmtD = true
		case tag == "DTP" && claim >= 0:
			qual, format, raw := val(s, 1), val(s, 2), val(s, 3)
			if line < 0 {
				claimDates[qual] = true
			}
			if format == "D8" && cms837PNonFuture[qual] && future(raw) {
				add("DTP.FUTURE", "FAIL", "DTP*"+qual+" date must not be future", idx, claimIx, lineOrNil(line > 0), loop)
			}
		case tag == "SE":
			closeClaim()
			claim, line = -1, -1
		}
	}
	closeClaim()
	add("TRADING_PARTNER.ENROLLMENT", "NOT_EVALUATED", "Approved submitter/provider and NPI enrollment relationship requires CGS registry data", nil, nil, nil, "")
	add("CODESET.MEMBERSHIP", "NOT_EVALUATED", "ICD-10, CPT/HCPCS, NDC, NPI registry and effective-date code-set membership need authoritative datasets", nil, nil, nil, "")
	add("TR3.COMPLETE", "NOT_EVALUATED", "Full X12 005010X222A1 TR3/situational compliance requires licensed rules", nil, nil, nil, "")
	if lineOfBusiness == "part-b" {
		add("DME.SPECIALIZED", "NOT_EVALUATED", "DME-specific CMN/FRM, modifiers and equipment classification require separate DME profile and catalogs", nil, nil, nil, "")
	}
	return M{"status": failStatus(findings, "PASS_WITH_LIMITATIONS"), "profile": cms837PProfile, "guideVersion": "10.0",
		"findings": findings, "coverage": "SELECTED_PUBLIC_COMPANION_GUIDE_RULES"}
}
