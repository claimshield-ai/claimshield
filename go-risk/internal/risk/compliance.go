package risk

// Port of python-risk/compliance.py: public-rule preflight, NOT licensed X12 TR3
// certification. No raw PHI is returned in findings.

import (
	"regexp"
	"strings"
)

var complianceProfiles = map[string]string{"837P": "005010X222A1", "837I": "005010X223A2"}

const complianceRuleset = "cms-hipaa-preflight-2026.10.1"

var icd10FormatRe = regexp.MustCompile(`^[A-TV-Z][0-9][0-9AB](?:\.?[0-9A-Z]{1,4})?$`)

// Assess837 mirrors assess_837. An empty claimType or serviceDate means None.
// validICD10 == nil means "no reference code-set supplied".
func Assess837(edi, claimType, serviceDate string, diagnosisCodes, validICD10 []string, payerProfile string) M {
	findings := []any{}
	add := func(code, status, severity, message, source string, location ...int) {
		item := M{"ruleId": code, "status": status, "severity": severity, "message": message, "authority": source}
		if len(location) > 0 {
			item["segmentIndex"] = location[0]
		}
		findings = append(findings, item)
	}
	digest := sha256Hex([]byte(edi))
	env, ok := readEnvelope(edi)
	if !ok {
		add("X12.ISA", "FAIL", "ERROR", "ISA interchange header missing or shorter than 106 characters", "X12 envelope")
		return complianceReport("", findings, digest, payerProfile)
	}
	if oneOf(env.elem, "\n", "\r", " ") || oneOf(env.term, "\n", "\r") || env.elem == env.term {
		add("X12.DELIMITERS", "FAIL", "ERROR", "Invalid or conflicting ISA element/segment separators", "X12 envelope")
		return complianceReport("", findings, digest, payerProfile)
	}
	var parsed [][]string
	for _, part := range strings.Split(edi, env.term) {
		if t := pyStrip(part); t != "" {
			parsed = append(parsed, strings.Split(t, env.elem))
		}
	}
	indexOf := func(tag string) int {
		for i, s := range parsed {
			if s[0] == tag {
				return i
			}
		}
		return -1
	}
	count := func(tag string) int {
		n := 0
		for _, s := range parsed {
			if s[0] == tag {
				n++
			}
		}
		return n
	}
	first := func(tag string) []string {
		if i := indexOf(tag); i >= 0 {
			return parsed[i]
		}
		return nil
	}
	for _, tag := range []string{"ISA", "GS", "ST", "BHT", "CLM", "SE", "GE", "IEA"} {
		if indexOf(tag) < 0 {
			add("X12.REQUIRED."+tag, "FAIL", "ERROR", "Missing "+tag+" segment", "X12 envelope / basic 837 structure")
		}
	}
	isa, gs, st, se, ge, iea := first("ISA"), first("GS"), first("ST"), first("SE"), first("GE"), first("IEA")
	kind := ""
	if st != nil {
		if len(st) < 2 || st[1] != "837" {
			add("X12.ST01", "FAIL", "ERROR", "ST01 must be 837", "X12 837 transaction")
		}
		st03 := val(st, 3)
		inferred := ""
		for _, k := range []string{"837P", "837I"} {
			if complianceProfiles[k] == st03 {
				inferred = k
				break
			}
		}
		kind = claimType
		if kind == "" {
			kind = inferred
		}
		if want, known := complianceProfiles[kind]; !known {
			add("X12.IMPLEMENTATION", "FAIL", "ERROR", "Cannot identify supported 837P/837I implementation version", "CMS 5010")
		} else if st03 != want {
			add("X12.IMPLEMENTATION", "FAIL", "ERROR", kind+" requires ST03="+want, "CMS 5010")
		} else {
			add("X12.IMPLEMENTATION", "PASS", "INFO", kind+" implementation identifier matches CMS 5010 baseline", "CMS 5010")
		}
		if gs != nil && (len(gs) < 2 || gs[1] != "HC") {
			add("X12.GS01", "FAIL", "ERROR", "GS01 must be HC for health care claim", "X12 functional group")
		}
		if se != nil {
			start, end := indexOf("ST"), indexOf("SE")
			if end < start || len(se) < 2 || !isDigits(se[1]) || atoi(se[1]) != end-start+1 {
				add("X12.SE01", "FAIL", "ERROR", "SE01 transaction segment count mismatch", "X12 envelope")
			}
			if len(st) < 3 || len(se) < 3 || st[2] != se[2] {
				add("X12.STSE.CONTROL", "FAIL", "ERROR", "ST02 and SE02 do not match", "X12 envelope")
			}
		}
		if gs != nil && ge != nil && (len(gs) < 7 || len(ge) < 3 || gs[6] != ge[2]) {
			add("X12.GSGE.CONTROL", "FAIL", "ERROR", "GS06 and GE02 do not match", "X12 envelope")
		}
		if isa != nil && iea != nil && (len(isa) < 14 || len(iea) < 3 || isa[13] != iea[2]) {
			add("X12.ISAIEA.CONTROL", "FAIL", "ERROR", "ISA13 and IEA02 do not match", "X12 envelope")
		}
		if ge != nil && len(ge) > 1 && isDigits(ge[1]) && atoi(ge[1]) != count("ST") {
			add("X12.GE01", "FAIL", "ERROR", "GE01 does not match ST transaction count", "X12 envelope")
		}
		if iea != nil && len(iea) > 1 && isDigits(iea[1]) && atoi(iea[1]) != count("GS") {
			add("X12.IEA01", "FAIL", "ERROR", "IEA01 does not match GS group count", "X12 envelope")
		}
		for idx, seg := range parsed {
			if seg[0] != "CLM" {
				continue
			}
			if len(seg) < 3 || seg[1] == "" {
				add("837.CLM01", "FAIL", "ERROR", "Claim submitter identifier missing", "837 basic claim structure", idx)
			}
			amount, valid := pyFloat(val(seg, 2))
			if len(seg) < 3 || !valid || amount < 0 {
				add("837.CLM02", "FAIL", "ERROR", "Claim total charge is missing or invalid", "837 basic claim structure", idx)
			}
		}
		if _, known := complianceProfiles[kind]; known {
			expected := "SV2"
			if kind == "837P" {
				expected = "SV1"
			}
			if indexOf(expected) < 0 {
				add("837.SERVICE.LINE", "WARN", "WARNING", "No "+expected+" service line found; verify claim structure against licensed TR3", "837 claim structure")
			}
		}
	} else {
		kind = claimType
	}
	if serviceDate != "" {
		if when, valid := parseISODate(serviceDate); valid {
			fy2027, _ := civilDate(2026, 10, 1)
			if !when.Before(fy2027) {
				add("ICD10.FY2027", "PASS", "INFO", "FY2027 ICD-10-CM code-set period selected for this date", "CMS FY2027 ICD-10")
			} else {
				add("ICD10.DATE", "PASS", "INFO", "Service date precedes FY2027; select the appropriate earlier code-set release", "CMS ICD-10")
			}
		} else {
			add("ICD10.DATE", "FAIL", "ERROR", "serviceDate must be YYYY-MM-DD", "CMS ICD-10")
		}
	} else {
		add("ICD10.DATE", "NOT_EVALUATED", "INFO", "Service/discharge date not supplied; code-set effective date cannot be confirmed", "CMS ICD-10")
	}
	var reference map[string]bool
	if validICD10 != nil {
		reference = map[string]bool{}
		for _, c := range validICD10 {
			reference[strings.ReplaceAll(strings.ToUpper(c), ".", "")] = true
		}
	}
	for _, code := range diagnosisCodes {
		upper := strings.ToUpper(code)
		switch {
		case !icd10FormatRe.MatchString(upper):
			add("ICD10.FORMAT", "FAIL", "ERROR", "Diagnosis code has invalid ICD-10-CM format", "CMS ICD-10-CM")
		case reference == nil:
			add("ICD10.MEMBERSHIP", "NOT_EVALUATED", "INFO", "Code existence/billability cannot be verified without an official effective-date code-set", "CMS ICD-10-CM")
		case !reference[strings.ReplaceAll(upper, ".", "")]:
			add("ICD10.MEMBERSHIP", "FAIL", "ERROR", "Diagnosis code not present in supplied reference code-set", "CMS ICD-10-CM")
		}
	}
	add("X12.TR3", "NOT_EVALUATED", "INFO", "Full loop, situational, syntax and semantic validation requires licensed X12 837 TR3 implementation", "ASC X12 TR3")
	add("CMS.PAYER", "NOT_EVALUATED", "INFO", payerProfile+" payer/MAC companion-guide edits have not been executed", "CMS Medicare FFS companion guides")
	add("HIPAA.SECURITY", "NOT_EVALUATED", "INFO", "Application HIPAA Security Rule compliance cannot be certified from an EDI payload", "45 CFR 164 Subpart C")
	return complianceReport(kind, findings, digest, payerProfile)
}

func complianceReport(kind string, findings []any, digest, payerProfile string) M {
	summary := M{"PASS": 0, "FAIL": 0, "WARN": 0, "NOT_EVALUATED": 0}
	for _, f := range findings {
		s := f.(M)["status"].(string)
		if n, ok := summary[s]; ok {
			summary[s] = n.(int) + 1
		}
	}
	status := "PREFLIGHT_PASS_INCOMPLETE"
	if summary["FAIL"].(int) > 0 {
		status = "FAIL"
	}
	return M{
		"ruleSetVersion": complianceRuleset,
		"claimType":      nullable(kind),
		"payerProfile":   payerProfile,
		"status":         status,
		"summary":        summary,
		"findings":       findings,
		"payloadSha256":  digest,
		"certification":  false,
		"notice":         "Partial public-rule preflight only; not X12 TR3 certification, Medicare adjudication, or HIPAA compliance attestation.",
	}
}
