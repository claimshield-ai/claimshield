package risk

// Port of python-risk/dedup.py (fingerprints and interchange key). Exact duplicate
// detection for X12 837 files: an interchange already received (same sender,
// receiver and ISA13), or a claim whose keyed content was already received or
// appears earlier in the same file. Fingerprints are HMAC-SHA-256 over a canonical
// form of the claim, so a registry stores no PHI. CLM01 is deliberately excluded.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sort"
	"strconv"
	"strings"
)

const (
	fingerprintVersion = "claim-fp-v1"
	defaultDedupKey    = "claimshield-demo-dedup-key" // demo only: set CLAIMSHIELD_DEDUP_KEY elsewhere
)

// InterchangeKey identifies an interchange: ISA05:ISA06, ISA07:ISA08 and ISA13.
type InterchangeKey struct {
	SenderID, ReceiverID, ControlNumber string
}

func (k *InterchangeKey) asMap() any {
	if k == nil {
		return nil
	}
	return M{"senderId": k.SenderID, "receiverId": k.ReceiverID, "controlNumber": k.ControlNumber}
}

// PriorClaim is where a fingerprint was first received.
type PriorClaim struct {
	ClaimID, ControlNumber string
}

// DuplicateLookup answers registry questions for one tenant. A nil lookup
// disables duplicate checks (duplicateCheck "off").
type DuplicateLookup interface {
	InterchangeSeen(key InterchangeKey) (bool, error)
	PriorClaims(fingerprints []string) (map[string]PriorClaim, error)
}

// ClaimFingerprint is one CLM segment's fingerprint and CLM05-3 frequency code.
type ClaimFingerprint struct {
	Fingerprint, FrequencyCode string
}

func isReplacement(code string) bool { return code == "7" || code == "8" }

func dedupEnvelope(edi string) envelope {
	if env, ok := readEnvelope(edi); ok {
		return env
	}
	return envelope{elem: "*", comp: ":", term: "~"}
}

// canonicalNumber turns "150", "150.00" and "0150.0" into "150".
func canonicalNumber(value string) string {
	s := pyStrip(value)
	whole, frac, _ := strings.Cut(s, ".")
	if whole+frac == "" {
		return s
	}
	for i := 0; i < len(whole+frac); i++ {
		if !isASCIIDigit((whole + frac)[i]) {
			return s
		}
	}
	whole = strings.TrimLeft(whole, "0")
	if whole == "" {
		whole = "0"
	}
	frac = strings.TrimRight(frac, "0")
	if frac != "" {
		return whole + "." + frac
	}
	return whole
}

func dedupHMAC(text []byte) string {
	key := os.Getenv("CLAIMSHIELD_DEDUP_KEY")
	if key == "" {
		key = defaultDedupKey
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(text)
	return hex.EncodeToString(mac.Sum(nil))
}

// InterchangeKeyOf returns the interchange key, or nil without a usable ISA13.
func InterchangeKeyOf(edi string) *InterchangeKey {
	for _, s := range splitSegments(edi, dedupEnvelope(edi)) {
		if s.el[0] != "ISA" {
			continue
		}
		control := pyStrip(val(s.el, 13))
		if control == "" {
			return nil
		}
		return &InterchangeKey{
			SenderID:      pyStrip(val(s.el, 5)) + ":" + pyStrip(val(s.el, 6)),
			ReceiverID:    pyStrip(val(s.el, 7)) + ":" + pyStrip(val(s.el, 8)),
			ControlNumber: control,
		}
	}
	return nil
}

type fpLine struct {
	date, revenue, qualifier, code, units, charge string
	modifiers                                     []string
}

type fpContext struct{ npi, member, patient, dob string }

type fpClaim struct {
	ctx                    fpContext
	total, frequency, date string
	lines                  []*fpLine
}

func serviceLine(tag string, seg []string, comp string) *fpLine {
	var revenue, procedure, charge, units string
	switch tag {
	case "SV2":
		revenue, procedure, charge, units = val(seg, 1), val(seg, 2), val(seg, 3), val(seg, 5)
	case "SV1":
		procedure, charge, units = val(seg, 1), val(seg, 2), val(seg, 4)
	default:
		procedure, charge, units = val(seg, 1), val(seg, 2), val(seg, 6)
	}
	parts := strings.Split(procedure, comp)
	modifiers := []string{}
	for i := 2; i < len(parts) && i < 6; i++ {
		if parts[i] != "" {
			modifiers = append(modifiers, parts[i])
		}
	}
	sort.Strings(modifiers)
	return &fpLine{revenue: revenue, qualifier: parts[0], code: val(parts, 1), modifiers: modifiers,
		units: canonicalNumber(units), charge: canonicalNumber(charge)}
}

// ClaimFingerprints returns one fingerprint per CLM segment, in file order.
func ClaimFingerprints(edi, claimType string) []ClaimFingerprint {
	env := dedupEnvelope(edi)
	var ctx fpContext
	var claims []*fpClaim
	var claim *fpClaim
	var line *fpLine
	for _, s := range splitSegments(edi, env) {
		seg := s.el
		tag := seg[0]
		switch {
		case tag == "HL":
			switch val(seg, 3) {
			case "20":
				ctx = fpContext{}
			case "22":
				ctx = fpContext{npi: ctx.npi}
			case "23":
				ctx.patient, ctx.dob = "", ""
			}
			claim, line = nil, nil
		case tag == "NM1" && claim == nil:
			switch val(seg, 1) {
			case "85":
				ctx.npi = val(seg, 9)
			case "IL":
				ctx.member = val(seg, 9)
			case "QC":
				ctx.patient = val(seg, 3) + "^" + val(seg, 4)
			}
		case tag == "DMG" && claim == nil:
			ctx.dob = val(seg, 2)
		case tag == "CLM":
			claim = &fpClaim{ctx: ctx, total: canonicalNumber(val(seg, 2)),
				frequency: val(strings.Split(val(seg, 5), env.comp), 2)}
			claims = append(claims, claim)
			line = nil
		case claim != nil && tag == "LX":
			line = nil
		case claim != nil && oneOf(tag, "SV1", "SV2", "SV3"):
			line = serviceLine(tag, seg, env.comp)
			claim.lines = append(claim.lines, line)
		case claim != nil && tag == "DTP" && oneOf(val(seg, 1), "472", "434"):
			if line == nil {
				claim.date = val(seg, 3)
			} else if val(seg, 1) == "472" {
				line.date = val(seg, 3)
			}
		}
	}
	out := make([]ClaimFingerprint, 0, len(claims))
	for _, c := range claims {
		lines := make([]string, 0, len(c.lines))
		for _, l := range c.lines {
			date := l.date
			if date == "" {
				date = c.date
			}
			lines = append(lines, string(Canonical([]any{date, l.revenue, l.qualifier, l.code,
				l.modifiers, l.units, l.charge})))
		}
		sort.Strings(lines)
		canonical := Canonical([]any{fingerprintVersion, claimType, c.ctx.npi, c.ctx.member,
			c.ctx.patient, c.ctx.dob, c.date, c.total, lines})
		out = append(out, ClaimFingerprint{Fingerprint: dedupHMAC(canonical), FrequencyCode: c.frequency})
	}
	return out
}

// duplicateFindings runs the checks for ProcessBatch: it appends claim findings in
// place and returns the interchange findings and the duplicateCheck summary.
func duplicateFindings(edi string, claims []*wfClaim, fps []ClaimFingerprint, lookup DuplicateLookup) ([]any, M, error) {
	key := InterchangeKeyOf(edi)
	seen := false
	var findings []any
	if key == nil {
		findings = append(findings, M{"ruleId": "X12.DUPLICATE.INTERCHANGE", "status": "NOT_EVALUATED",
			"message": "No ISA13 control number; interchange duplicate check not applied"})
	} else {
		var err error
		if seen, err = lookup.InterchangeSeen(*key); err != nil {
			return nil, nil, err
		}
		if seen {
			findings = append(findings, M{"ruleId": "X12.DUPLICATE.INTERCHANGE", "status": "FAIL",
				"message": "Interchange already received: sender " + key.SenderID + ", receiver " + key.ReceiverID + ", ISA13 " + key.ControlNumber})
		} else {
			findings = append(findings, M{"ruleId": "X12.DUPLICATE.INTERCHANGE", "status": "PASS",
				"message": "Interchange control number not previously received"})
		}
	}
	all := make([]string, len(fps))
	for i, fp := range fps {
		all[i] = fp.Fingerprint
	}
	prior, err := lookup.PriorClaims(all)
	if err != nil {
		return nil, nil, err
	}
	firstInFile := map[string]*wfClaim{}
	duplicates := 0
	for i, c := range claims {
		if i >= len(fps) {
			break
		}
		fp := fps[i]
		add := func(status, message string) {
			c.findings = append(c.findings, M{"ruleId": "CLAIM.DUPLICATE.EXACT", "status": status, "message": message})
		}
		if isReplacement(fp.FrequencyCode) {
			add("NOT_EVALUATED", "Frequency code "+fp.FrequencyCode+" (replacement or void); duplicate check not applied")
		} else if match, ok := prior[fp.Fingerprint]; ok {
			duplicates++
			add("FAIL", "Exact duplicate of claim "+match.ClaimID+" already received in interchange "+match.ControlNumber)
		} else if earlier, ok := firstInFile[fp.Fingerprint]; ok {
			duplicates++
			add("FAIL", "Exact duplicate of claim "+earlier.claimID+" (claim "+strconv.Itoa(earlier.claimIndex)+") earlier in this file")
		}
		if _, ok := firstInFile[fp.Fingerprint]; !ok {
			firstInFile[fp.Fingerprint] = c
		}
	}
	summary := M{"mode": "check", "interchange": key.asMap(), "duplicateInterchange": seen,
		"duplicateClaims": duplicates, "recorded": false}
	return findings, summary, nil
}
