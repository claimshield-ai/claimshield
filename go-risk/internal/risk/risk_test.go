package risk

// Go ports of python-risk/tests: compliance, engine, demo rules, CMS companion
// guides, workflow and investigation. Both engines must keep passing the same cases.

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func samplesDir(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for {
		candidate := filepath.Join(dir, "samples")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("samples folder not found")
		}
		dir = parent
	}
}

func sample(t *testing.T, name string) string {
	t.Helper()
	text, err := ReadText(filepath.Join(samplesDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func findings(result M) []M {
	var out []M
	for _, f := range result["findings"].([]any) {
		out = append(out, f.(M))
	}
	return out
}

func has(result M, test func(M) bool) bool {
	for _, f := range findings(result) {
		if test(f) {
			return true
		}
	}
	return false
}

func failedRules(result M) map[string]bool {
	out := map[string]bool{}
	for _, f := range findings(result) {
		if f["status"] == "FAIL" {
			out[f["ruleId"].(string)] = true
		}
	}
	return out
}

func rule(id, status string) func(M) bool {
	return func(f M) bool { return f["ruleId"] == id && (status == "" || f["status"] == status) }
}

func mustProcess(t *testing.T, edi, kind, profile string, prior []string, simulate bool) M {
	t.Helper()
	if profile == "" {
		profile = "generic"
	}
	r, err := ProcessBatch(edi, kind, "", profile, nil, prior, simulate, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// ---- test_compliance.py ----

func TestComplianceBasicDemoIsNotCertified(t *testing.T) {
	r := Assess837(pyStrip(sample(t, "synthetic_837.edi")), "", "2026-10-14", nil, nil, "generic")
	if r["certification"] != false || r["claimType"] != "837P" || r["summary"].(M)["NOT_EVALUATED"].(int) < 3 {
		t.Fatalf("unexpected report: %v", r)
	}
}

func TestComplianceChecks(t *testing.T) {
	base := pyStrip(sample(t, "synthetic_837.edi"))
	cases := []struct {
		name, edi, claimType, date string
		dx                         []string
		rule                       string
	}{
		{"bad control number", strings.Replace(base, "SE*5*0001", "SE*5*9999", 1), "", "", nil, "X12.STSE.CONTROL"},
		{"wrong implementation", base, "837I", "", nil, "X12.IMPLEMENTATION"},
		{"invalid service date", base, "", "2026-99-01", nil, "ICD10.DATE"},
		{"invalid diagnosis", base, "", "", []string{"bad!"}, "ICD10.FORMAT"},
	}
	for _, c := range cases {
		r := Assess837(c.edi, c.claimType, c.date, c.dx, nil, "generic")
		if !has(r, rule(c.rule, "FAIL")) {
			t.Errorf("%s: expected %s FAIL", c.name, c.rule)
		}
	}
}

func TestComplianceNoPHIEcho(t *testing.T) {
	r := Assess837(pyStrip(sample(t, "synthetic_837.edi"))+"SECRET_PERSON_NAME", "", "", nil, nil, "generic")
	if strings.Contains(string(Canonical(r)), "SECRET_PERSON_NAME") {
		t.Fatal("report echoes payload content")
	}
}

// ---- test_engine.py ----

func TestEngine(t *testing.T) {
	s := pyStrip(sample(t, "synthetic_837.edi"))
	if Evaluate("ST*837*0001~", nil, "demo-payer")["decision"].(M)["action"] != "REJECT" {
		t.Error("missing ISA should reject")
	}
	r := Evaluate(s, nil, "demo-payer")
	if r["validation"].(M)["status"] != "PASSED" || r["decision"].(M)["action"] != "ACCEPT" {
		t.Errorf("valid claim: %v", r)
	}
	r = Evaluate(s, []string{"CLAIM0001"}, "demo-payer")
	if r["decision"].(M)["action"] != "QUARANTINE" || !oneOf("DUPLICATE_CLAIM_ID", r["riskAssessment"].(M)["signals"].([]string)...) {
		t.Errorf("duplicate: %v", r)
	}
	r = Evaluate(strings.Replace(s, "SE*5*0001", "SE*6*0001", 1), nil, "demo-payer")
	if !oneOf("SE01 segment count mismatch", r["validation"].(M)["errors"].([]string)...) {
		t.Errorf("bad count: %v", r["validation"])
	}
}

// ---- test_demo_rules.py / test_workflow.py / test_professional_demo.py / test_decision_findings.py ----

func TestInstitutionalSelectedRulesExecute(t *testing.T) {
	r := mustProcess(t, sample(t, "institutional_837.edi"), "837I", "", nil, false)
	demo := r["demoSnipChecks"].(M)
	if demo["coverage"].(M)["4"].(M)["status"] != "DEMO_EXECUTED" || r["events"].([]any)[2].(M)["status"] != "DEMO_CHECKS_EXECUTED" {
		t.Fatalf("unexpected: %v", r["events"])
	}
	if has(demo, rule("DEMO.I.CLAIM.CL1", "PASS")) {
		t.Fatal("CL1 rule never reports PASS")
	}
}

func TestDemoRuleFailures(t *testing.T) {
	inst := sample(t, "institutional_837.edi")
	r := mustProcess(t, strings.Replace(inst, "CL1*1*1*01~", "", 1), "837I", "", nil, false)
	if r["status"] != "REJECTED_PREFLIGHT" || !has(r["demoSnipChecks"].(M), rule("DEMO.I.CLAIM.CL1", "FAIL")) {
		t.Error("missing CL1 should reject")
	}
	if !has(EvaluateDemoRules(strings.Replace(inst, "DTP*434*RD8*20261009-20261010~", "", 1), "837I", "generic"), rule("DEMO.I.CLAIM.STATEMENT_DATES", "FAIL")) {
		t.Error("missing statement date")
	}
	if !has(EvaluateDemoRules(strings.Replace(inst, "SV2*0450*", "SV2*ABC*", 1), "837I", "generic"), rule("DEMO.CODE.REVENUE_FORMAT", "FAIL")) {
		t.Error("bad revenue code")
	}
	d := EvaluateDemoRules(inst, "837I", "generic")
	if d["coverage"].(M)["6"].(M)["status"] != "NOT_EVALUATED" || d["coverage"].(M)["7"].(M)["status"] != "NOT_EVALUATED" || !strings.Contains(d["notice"].(string), "NOT certified") {
		t.Error("non-certification must be explicit")
	}
}

func TestWorkflow(t *testing.T) {
	inst := sample(t, "institutional_837.edi")
	r := mustProcess(t, inst, "837I", "", nil, true)
	if r["claimType"] != "837I" || len(r["claims"].([]any)) == 0 || len(r["events"].([]any)) == 0 || r["acknowledgements"].(M)["999"] != "NOT_GENERATED" {
		t.Errorf("unexpected workflow: %v", r["status"])
	}
	noLines := strings.Replace(strings.Replace(inst, "SV2*0450*HC:99284*2000*UN*1~", "", 1), "SV2*0300*HC:80053*500*UN*1~", "", 1)
	if mustProcess(t, noLines, "837I", "", nil, false)["status"] != "REJECTED_PREFLIGHT" {
		t.Error("missing service lines should reject")
	}
	dup := mustProcess(t, inst, "837I", "", []string{"INSTCLM001"}, false)
	found := false
	for _, c := range dup["claims"].([]any) {
		found = found || has(c.(M), rule("CLINICAL.DUPLICATE", ""))
	}
	if !found {
		t.Error("duplicate claim id not flagged")
	}
	if _, err := ProcessBatch(strings.Repeat("x", 2_000_001), "", "", "generic", nil, nil, false, nil); err != ErrPayloadTooLarge {
		t.Error("payload limit not enforced")
	}
}

func TestProfessionalDemo(t *testing.T) {
	pass := mustProcess(t, sample(t, "professional_837.edi"), "837P", "demo-professional", nil, false)
	cov := pass["demoSnipChecks"].(M)["coverage"].(M)
	if pass["status"] != "PREFLIGHT_PASS_INCOMPLETE" || cov["6"].(M)["status"] != "DEMO_EXECUTED" || cov["7"].(M)["status"] != "DEMO_EXECUTED" || len(failedRules(pass["demoSnipChecks"].(M))) != 0 {
		t.Errorf("professional pass sample: %v", pass["validation"].(M)["reason"])
	}
	if pass["validation"].(M)["status"] != "VALID_WITH_LIMITATIONS" || pass["decision"].(M)["failureCount"] != 0 {
		t.Error("passing demo must report VALID_WITH_LIMITATIONS")
	}
	fail := mustProcess(t, sample(t, "professional_837_demo_fail.edi"), "837P", "demo-professional", nil, false)
	failed := failedRules(fail["demoSnipChecks"].(M))
	for _, id := range []string{"DEMO.PAYER.POS_11", "DEMO.PARTNER.SENDER_MATCH", "DEMO.REL.DIAGNOSIS_POINTER"} {
		if !failed[id] {
			t.Errorf("expected %s to fail", id)
		}
	}
	if fail["status"] != "REJECTED_PREFLIGHT" || fail["decision"].(M)["action"] != "REJECT" || fail["decision"].(M)["failureCount"].(int) == 0 {
		t.Error("failing demo must reject")
	}
	levels := map[any]bool{}
	for _, f := range findings(fail) {
		if f["status"] == "FAIL" {
			levels[f["level"]] = true
		}
	}
	if !levels["INTERCHANGE"] || !levels["CLAIM"] || !levels["LINE"] {
		t.Errorf("failures must span all levels, got %v", levels)
	}
	generic := mustProcess(t, sample(t, "professional_837.edi"), "837P", "generic", nil, false)
	if generic["demoSnipChecks"].(M)["coverage"].(M)["6"].(M)["status"] != "NOT_EVALUATED" {
		t.Error("generic profile is not payer certified")
	}
}

// ---- test_cms_837i_cgs.py ----

func TestCMS837I(t *testing.T) {
	pass := EvaluateCMS837I(sample(t, "institutional_837_cms_cgs_pass.edi"), today())
	if pass["status"] != "PASS_WITH_LIMITATIONS" || !has(pass, rule("CMS837I.TR3.COMPLETE", "NOT_EVALUATED")) {
		t.Errorf("pass sample failed: %v", failedRules(pass))
	}
	fail := mustProcess(t, sample(t, "institutional_837_cms_cgs_fail.edi"), "837I", "cms-837i-cgs", nil, false)
	if fail["status"] != "REJECTED_PREFLIGHT" || fail["decision"].(M)["status"] != "INVALID" ||
		!has(fail, func(f M) bool { return f["ruleId"] == "CMS837I.2400.SV202" && f["level"] == "LINE" }) ||
		!has(fail, rule("CMS837I.2000B.SBR02", "")) {
		t.Error("fail sample findings by scope")
	}
	if mustProcess(t, sample(t, "institutional_837.edi"), "837I", "generic", nil, false)["cms837iCompanionChecks"] != nil {
		t.Error("generic profile must not run CMS checks")
	}
	wf := mustProcess(t, sample(t, "institutional_837_cms_cgs_pass.edi"), "837I", "cms-837i-cgs", nil, false)
	if wf["status"] != "PREFLIGHT_PASS_INCOMPLETE" || wf["cms837iCompanionChecks"].(M)["profile"] != "cms-837i-cgs" {
		t.Error("CMS 837I workflow should pass with limitations")
	}
}

// ---- test_cms_837p_cgs.py ----

func TestCMS837P(t *testing.T) {
	passEDI := sample(t, "professional_837_cms_cgs_pass.edi")
	pass := EvaluateCMS837P(passEDI, today(), "")
	if pass["status"] != "PASS_WITH_LIMITATIONS" || !has(pass, rule("CMS837P.TR3.COMPLETE", "NOT_EVALUATED")) {
		t.Errorf("pass sample failed: %v", failedRules(pass))
	}
	fail := mustProcess(t, sample(t, "professional_837_cms_cgs_fail.edi"), "837P", "cms-837p-cgs", nil, false)
	if fail["status"] != "REJECTED_PREFLIGHT" || fail["decision"].(M)["status"] != "INVALID" {
		t.Error("fail sample must reject")
	}
	for id, level := range map[string]string{"CMS837P.ISA03": "INTERCHANGE", "CMS837P.2300.CLM02.BALANCE": "CLAIM", "CMS837P.2400.SV104": "LINE"} {
		if !has(fail, func(f M) bool { return f["ruleId"] == id && f["level"] == level && f["status"] == "FAIL" }) {
			t.Errorf("expected %s at %s level", id, level)
		}
	}
	wf := mustProcess(t, passEDI, "837P", "cms-837p-cgs", nil, false)
	if wf["status"] != "PREFLIGHT_PASS_INCOMPLETE" || wf["cms837pCompanionChecks"].(M)["profile"] != "cms-837p-cgs" || wf["cms837iCompanionChecks"] != nil {
		t.Error("CMS 837P workflow should pass with limitations")
	}
	if mustProcess(t, sample(t, "professional_837.edi"), "837P", "demo-professional", nil, false)["cms837pCompanionChecks"] != nil {
		t.Error("other profiles unchanged")
	}

	situational := strings.ReplaceAll(strings.ReplaceAll(passEDI, "11:B:1", "11:B:7"), "SV1*HC:99213*100*UN*1", "SV1*HC:99213*100*UN*1*21")
	got := failedRules(EvaluateCMS837P(situational, today(), ""))
	if !got["CMS837P.2300.CLM05-3"] || !got["CMS837P.2300.DTP435"] {
		t.Errorf("frequency/admission situational: %v", got)
	}
	anesthesia := strings.ReplaceAll(passEDI, "HC:99213*100*UN*1", "HC:99213:AA*100*UN*1")
	if !failedRules(EvaluateCMS837P(anesthesia, today(), ""))["CMS837P.2400.SV103"] {
		t.Error("anesthesia modifier requires MJ units")
	}
	drug := strings.Replace(passEDI, "DTP*472*D8*20261020~", "LIN**N4*123~\nCTP****0~\nDTP*472*D8*20261020~", 1)
	got = failedRules(EvaluateCMS837P(drug, today(), ""))
	if !got["CMS837P.2410.LIN03"] || !got["CMS837P.2410.CTP04"] {
		t.Errorf("drug edits: %v", got)
	}
	j1 := strings.ReplaceAll(passEDI, "HC:99213*100", "HC:99213:J1*100")
	if !failedRules(EvaluateCMS837P(j1, today(), ""))["CMS837P.2410.REF.XZ"] {
		t.Error("J1 without REF*XZ must fail")
	}
	j1 = strings.ReplaceAll(j1, "SV1*HC:99213:J1*100*UN*1***1~", "SV1*HC:99213:J1*100*UN*1***1~\nREF*XZ*RX123~")
	if failedRules(EvaluateCMS837P(j1, today(), ""))["CMS837P.2410.REF.XZ"] {
		t.Error("J1 with REF*XZ must pass")
	}
}

// ---- test_investigation.py ----

func telemetry(t *testing.T, extra M) M {
	t.Helper()
	attributes := M{"claimId": "C1"}
	for k, v := range extra {
		attributes[k] = v
	}
	e, err := NormalizeEvent(M{"tenantId": "t1", "eventType": "API_ACCESS", "timestamp": "2026-10-10T12:00:00Z",
		"principalId": "service1", "resourceId": "claims-api", "attributes": attributes})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestInvestigation(t *testing.T) {
	if telemetry(t, M{"apiCallCount": 101})["eventId"] != telemetry(t, M{"apiCallCount": 101})["eventId"] {
		t.Error("event ids must be stable")
	}
	e := telemetry(t, M{"apiCallCount": 101})
	other := M{}
	for k, v := range e {
		other[k] = v
	}
	other["tenantId"] = "t2"
	i := Correlate([]M{e, other}, M{"tenantId": "t1", "transactionId": "C1", "decision": M{"action": "QUARANTINE"}})
	if len(i["linkedEvents"].([]any)) != 1 || i["cloudThreat"].(M)["score"].(float64) <= 0.3 {
		t.Error("cross-tenant isolation")
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := MakeBundle(i, priv, "")
	if !VerifyBundle(b, nil, nil) {
		t.Fatal("fresh bundle must verify")
	}
	b["payload"].(M)["explanation"].(M)["score"] = 0.01
	if VerifyBundle(b, nil, nil) {
		t.Error("tampered bundle must fail")
	}
	i = Correlate([]M{e}, M{"tenantId": "t1", "transactionId": "C1", "decision": M{}})
	if _, err := Counterfactual(i, M{"removeSignal": "high_api_velocity"}); err == nil {
		t.Error("counterfactual requires authorization")
	}
	cf, err := Counterfactual(i, M{"removeSignal": "high_api_velocity", "authorized": true})
	if err != nil || cf["after"].(float64) >= i["cloudThreat"].(M)["score"].(float64) {
		t.Errorf("counterfactual: %v %v", cf, err)
	}
	if _, err := NormalizeEvent(M{"tenantId": "t", "eventType": "x", "timestamp": "2026-10-10T12:00:00", "principalId": "p", "resourceId": "r"}); err == nil || err.Error() != "timestamp must have timezone" {
		t.Errorf("naive timestamp: %v", err)
	}
}

// ---- Python compatibility of the canonical encoding ----

func TestCanonicalMatchesPython(t *testing.T) {
	cases := map[string]any{
		`{"a":[1,0.3,true,null],"b":"é\n\u0001"}`: M{"b": "é\n\x01", "a": []any{1, 0.3, true, nil}},
		`0.0001`: 0.0001,
		`1e-05`:  0.00001,
		`1e+16`:  1e16,
		`100.0`:  100.0,
		`0.95`:   0.95,
	}
	for want, v := range cases {
		if got := string(Canonical(v)); got != want {
			t.Errorf("Canonical(%v) = %s, want %s", v, got, want)
		}
	}
	// json.dumps(..., sort_keys=True) default separators with ensure_ascii.
	want := "{\"a\": 1, \"t\": \"\\u00e9\\ud83d\\ude00\"}"
	if got := string(PyJSON(M{"t": "é\U0001F600", "a": 1}, false, true)); got != want {
		t.Errorf("ensure_ascii form = %s", got)
	}
}
