// Package api is the Go HTTP service equivalent to python-risk/api.py. It exposes
// the same routes, status codes and JSON shapes so the React dashboard and the
// .NET gateway can target either engine without changes.
package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"claimshield/gorisk/internal/registry"
	"claimshield/gorisk/internal/risk"
)

const (
	serviceVersion = "0.2.0"
	engineName     = "go"
)

var sampleTypes = map[string]string{"837P": "professional_837.edi", "837I": "institutional_837.edi", "837D": "dental_837.edi"}

// Server holds the in-memory demo state. Like the Python service, everything
// resets on restart.
type Server struct {
	samplesDir string
	priv       ed25519.PrivateKey
	pub        ed25519.PublicKey
	mux        *http.ServeMux

	mu             sync.Mutex
	eventOrder     []string
	events         map[string]risk.M
	incidents      map[string]risk.M
	bundles        map[string]risk.M
	latestByTenant map[string]risk.M
	bundleByHash   map[string]string

	registryMu sync.Mutex
	registry   *registry.Registry
}

// New creates a server reading samples from samplesDir. A fresh software-only
// Ed25519 demo key is generated per process, exactly as the Python service does.
func New(samplesDir string) (*Server, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if abs, err := filepath.Abs(samplesDir); err == nil {
		samplesDir = abs
	}
	if resolved, err := filepath.EvalSymlinks(samplesDir); err == nil {
		samplesDir = resolved
	}
	s := &Server{samplesDir: samplesDir, priv: priv, pub: pub, mux: http.NewServeMux(),
		events: map[string]risk.M{}, incidents: map[string]risk.M{}, bundles: map[string]risk.M{},
		latestByTenant: map[string]risk.M{}, bundleByHash: map[string]string{}}
	s.routes()
	return s, nil
}

// SamplesDir reports the resolved sample folder.
func (s *Server) SamplesDir() string { return s.samplesDir }

// PublicKey returns the raw 32-byte Ed25519 public key used for evidence.
func (s *Server) PublicKey() ed25519.PublicKey { return s.pub }

type handler func(r *http.Request) (any, error)

func (s *Server) handle(pattern string, h handler, noStore bool) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		result, err := h(r)
		if err != nil {
			var ae *apiError
			if !errors.As(err, &ae) {
				ae = &apiError{status: http.StatusInternalServerError, detail: "Internal Server Error"}
			}
			writeJSON(w, ae.status, risk.M{"detail": ae.detail})
			return
		}
		if noStore {
			w.Header().Set("Cache-Control", "no-store")
		}
		writeJSON(w, http.StatusOK, result)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// ServeHTTP answers unknown routes with FastAPI-style JSON instead of plain text.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if _, pattern := s.mux.Handler(r); pattern == "" {
		rec := &statusRecorder{header: http.Header{}}
		s.mux.ServeHTTP(rec, r)
		detail := "Not Found"
		if rec.status == http.StatusMethodNotAllowed {
			detail = "Method Not Allowed"
			w.Header().Set("Allow", rec.header.Get("Allow"))
		}
		writeJSON(w, max(rec.status, http.StatusNotFound), risk.M{"detail": detail})
		return
	}
	s.mux.ServeHTTP(w, r)
}

type statusRecorder struct {
	header http.Header
	status int
}

func (r *statusRecorder) Header() http.Header         { return r.header }
func (r *statusRecorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *statusRecorder) WriteHeader(status int)      { r.status = status }

func (s *Server) routes() {
	s.handle("GET /health", func(*http.Request) (any, error) {
		return risk.M{"status": "ok", "version": serviceVersion, "engine": engineName}, nil
	}, false)
	s.handle("GET /api/v1/samples/837", s.listSamples, true)
	s.handle("GET /api/v1/samples/837/file/{filename}", s.sampleFile, true)
	s.handle("GET /api/v1/samples/837/{claimType}", s.sampleByType, true)
	s.handle("POST /api/v1/compliance/837/evaluate", s.complianceEvaluate, false)
	s.handle("POST /api/v1/workflow/837/process", s.workflowProcess, false)
	s.handle("GET /api/v1/evidence/public-key", s.publicKey, false)
	s.handle("POST /api/v1/transactions/evaluate", s.assessTransaction, false)
	s.handle("POST /api/v1/telemetry/events", s.ingestEvent, false)
	s.handle("GET /api/v1/telemetry/events", s.listEvents, false)
	s.handle("POST /api/v1/incidents/correlate", s.correlateIncident, false)
	s.handle("GET /api/v1/incidents/{id}", s.getIncidentHandler, false)
	s.handle("GET /api/v1/incidents/{id}/timeline", s.timeline, false)
	s.handle("GET /api/v1/explanations/{id}", s.explanation, false)
	s.handle("POST /api/v1/counterfactuals/{id}/simulate", s.simulate, false)
	s.handle("POST /api/v1/evidence/{id}/bundles", s.createBundle, false)
	s.handle("GET /api/v1/evidence/{id}", s.getBundleHandler, false)
	s.handle("POST /api/v1/evidence/{id}/verify", s.verify, false)
	s.handle("GET /api/v1/demo/scenarios", s.demoScenarios, false)
	s.handle("POST /api/v1/demo/run/{id}", s.runDemo, false)
	s.handle("POST /api/v1/demo/verify-tamper/{id}", s.verifyTamper, false)
}

// ---- samples -----------------------------------------------------------------

var implementationVersionRe = regexp.MustCompile(`ST\*837\*[^*~]+\*(005010X22[234]A[12])`)

// sampleEntries enumerates only flat, regular .edi files in the samples folder.
func (s *Server) sampleEntries() []risk.M {
	entries := []risk.M{}
	dir, err := os.ReadDir(s.samplesDir)
	if err != nil {
		return entries
	}
	sort.SliceStable(dir, func(i, j int) bool { return strings.ToLower(dir[i].Name()) < strings.ToLower(dir[j].Name()) })
	for _, d := range dir {
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() || strings.ToLower(filepath.Ext(name)) != ".edi" {
			continue
		}
		text, err := risk.ReadText(filepath.Join(s.samplesDir, name))
		if err != nil {
			continue
		}
		head := text
		if utf8.RuneCountInString(head) > 12000 {
			head = string([]rune(head)[:12000])
		}
		var kind any
		if m := implementationVersionRe.FindStringSubmatch(head); m != nil {
			if k, ok := map[string]string{"005010X222A1": "837P", "005010X223A2": "837I", "005010X224A2": "837D"}[m[1]]; ok {
				kind = k
			}
		}
		if kind == nil {
			lower := strings.ToLower(name)
			switch {
			case strings.Contains(lower, "institutional") || strings.Contains(lower, "837i"):
				kind = "837I"
			case strings.Contains(lower, "dental") || strings.Contains(lower, "837d"):
				kind = "837D"
			case strings.Contains(lower, "professional") || strings.Contains(lower, "837p"):
				kind = "837P"
			}
		}
		entries = append(entries, risk.M{"claimType": kind, "filename": name, "available": true})
	}
	return entries
}

func (s *Server) sampleText(claimType string) (string, error) {
	filename, ok := sampleTypes[claimType]
	if !ok {
		return "", notFound("Unknown sample claim type")
	}
	path := filepath.Join(s.samplesDir, filename)
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", notFound("Sample unavailable: " + filename)
	}
	text, err := risk.ReadText(path)
	if err != nil {
		return "", notFound("Sample unavailable: " + filename)
	}
	return text, nil
}

func (s *Server) listSamples(*http.Request) (any, error) { return s.sampleEntries(), nil }

func (s *Server) sampleFile(r *http.Request) (any, error) {
	filename := r.PathValue("filename")
	// Allow only an actual enumerated file; never accept paths or arbitrary files.
	for _, e := range s.sampleEntries() {
		if e["filename"] == filename {
			text, err := risk.ReadText(filepath.Join(s.samplesDir, filename))
			if err != nil {
				return nil, notFound("EDI sample not found")
			}
			return risk.M{"filename": filename, "claimType": e["claimType"], "edi": text}, nil
		}
	}
	return nil, notFound("EDI sample not found")
}

func (s *Server) sampleByType(r *http.Request) (any, error) {
	claimType := r.PathValue("claimType")
	text, err := s.sampleText(claimType)
	if err != nil {
		return nil, err
	}
	var filename any
	if f, ok := sampleTypes[claimType]; ok {
		filename = f
	}
	return risk.M{"claimType": claimType, "filename": filename, "edi": text}, nil
}

// ---- claims ------------------------------------------------------------------

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Server) complianceEvaluate(r *http.Request) (any, error) {
	b, err := readBody(r)
	if err != nil {
		return nil, err
	}
	edi := b.str("edi", true, "")
	claimType := b.optStr("claimType")
	serviceDate := b.optStr("serviceDate")
	diagnosis := b.strList("diagnosisCodes")
	payer := b.str("payerProfile", false, "generic")
	if err := b.err(); err != nil {
		return nil, err
	}
	if claimType != nil && *claimType != "837P" && *claimType != "837I" {
		return nil, unprocessable("claimType must be 837P or 837I")
	}
	return risk.Assess837(edi, deref(claimType), deref(serviceDate), diagnosis, nil, payer), nil
}

func (s *Server) workflowProcess(r *http.Request) (any, error) {
	b, err := readBody(r)
	if err != nil {
		return nil, err
	}
	edi := b.str("edi", true, "")
	claimType := b.optStr("claimType")
	serviceDate := b.optStr("serviceDate")
	payer := b.str("payerProfile", false, "generic")
	maxCharge := b.optNonNegativeFloat("maxCharge")
	prior := b.strList("priorClaimIds")
	simulate := b.boolean("simulateHandoff", false)
	if err := b.err(); err != nil {
		return nil, err
	}
	if claimType != nil && *claimType != "837P" && *claimType != "837I" {
		return nil, unprocessable("Current workflow supports 837P and 837I; dental is not implemented")
	}
	tenant := b.str("tenantId", false, "demo-payer")
	mode := b.literal("duplicateCheck", "off", "off", "check", "record")
	if err := b.err(); err != nil {
		return nil, err
	}
	process := func(lookup risk.DuplicateLookup) (risk.M, error) {
		result, err := risk.ProcessBatch(edi, deref(claimType), deref(serviceDate), payer, maxCharge, prior, simulate, lookup)
		if errors.Is(err, risk.ErrPayloadTooLarge) {
			return nil, unprocessable(err.Error())
		}
		return result, err
	}
	if mode == "off" {
		return process(nil)
	}
	reg, err := s.duplicateRegistry()
	if err != nil {
		return nil, err
	}
	if mode == "check" {
		result, err := process(reg.Check(r.Context(), tenant))
		if err == nil {
			result["duplicateCheck"].(risk.M)["mode"] = mode
		}
		return result, err
	}
	tx, err := reg.Begin(r.Context(), tenant)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() // no-op after Commit
	result, err := process(tx)
	if err != nil {
		return nil, err
	}
	check := result["duplicateCheck"].(risk.M)
	check["mode"] = mode
	if result["decision"].(risk.M)["action"] != "REJECT" {
		var claims []registry.ClaimRecord
		for _, c := range result["claims"].([]any) {
			claim := c.(risk.M)
			if fp, ok := claim["fingerprint"].(string); ok {
				claims = append(claims, registry.ClaimRecord{Fingerprint: fp, ClaimID: claim["claimId"].(string)})
			}
		}
		if err := tx.Record(risk.InterchangeKeyOf(edi), result["payloadSha256"].(string), claims); err != nil {
			return nil, err
		}
		check["recorded"] = true
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

// duplicateRegistry opens the registry on first use, so requests with
// duplicateCheck "off" never touch the disk.
func (s *Server) duplicateRegistry() (*registry.Registry, error) {
	s.registryMu.Lock()
	defer s.registryMu.Unlock()
	if s.registry == nil {
		path := os.Getenv("CLAIMSHIELD_DEDUP_DB")
		if path == "" {
			path = "claimshield-dedup.sqlite"
		}
		reg, err := registry.Open(path)
		if err != nil {
			return nil, err
		}
		s.registry = reg
	}
	return s.registry, nil
}

func (s *Server) assessTransaction(r *http.Request) (any, error) {
	b, err := readBody(r)
	if err != nil {
		return nil, err
	}
	edi := b.str("edi", true, "")
	tenant := b.str("tenantId", false, "demo-payer")
	prior := b.strList("priorClaimIds")
	if err := b.err(); err != nil {
		return nil, err
	}
	return risk.Evaluate(edi, prior, tenant), nil
}

// ---- telemetry and incidents -------------------------------------------------

func (s *Server) ingestEvent(r *http.Request) (any, error) {
	b, err := readBody(r)
	if err != nil {
		return nil, err
	}
	raw := risk.M{}
	for _, f := range []string{"tenantId", "eventType", "timestamp", "principalId", "resourceId"} {
		raw[f] = b.str(f, true, "")
	}
	raw["attributes"] = b.dict("attributes")
	if err := b.err(); err != nil {
		return nil, err
	}
	event, err := risk.NormalizeEvent(raw)
	if err != nil {
		return nil, unprocessable(err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storeEvent(event)
	return event, nil
}

// storeEvent keeps Python dict semantics: re-inserting a key keeps its position.
func (s *Server) storeEvent(event risk.M) {
	id := event["eventId"].(string)
	if _, exists := s.events[id]; !exists {
		s.eventOrder = append(s.eventOrder, id)
	}
	s.events[id] = event
}

func (s *Server) allEvents() []risk.M {
	out := make([]risk.M, 0, len(s.eventOrder))
	for _, id := range s.eventOrder {
		out = append(out, s.events[id])
	}
	return out
}

func (s *Server) listEvents(r *http.Request) (any, error) {
	if !r.URL.Query().Has("tenantId") {
		return nil, unprocessable([]any{risk.M{"type": "missing", "loc": []any{"query", "tenantId"}, "msg": "Field required"}})
	}
	tenant := r.URL.Query().Get("tenantId")
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []any{}
	for _, e := range s.allEvents() {
		if e["tenantId"] == tenant {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Server) correlateIncident(r *http.Request) (any, error) {
	b, err := readBody(r)
	if err != nil {
		return nil, err
	}
	tenant := b.str("tenantId", true, "")
	transaction := b.optStr("transactionId")
	decision := b.dict("decision")
	if err := b.err(); err != nil {
		return nil, err
	}
	var transactionID any
	if transaction != nil {
		transactionID = *transaction
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result := risk.Correlate(s.allEvents(), risk.M{"tenantId": tenant, "transactionId": transactionID, "decision": decision})
	s.incidents[result["incidentId"].(string)] = result
	return result, nil
}

func (s *Server) incident(id string) (risk.M, error) {
	i, ok := s.incidents[id]
	if !ok {
		return nil, notFound("Incident not found")
	}
	return i, nil
}

func (s *Server) getIncidentHandler(r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.incident(r.PathValue("id"))
}

func (s *Server) timeline(r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.incident(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	events := append([]any(nil), i["linkedEvents"].([]any)...)
	sort.SliceStable(events, func(a, b int) bool {
		ta, _ := events[a].(risk.M)["timestamp"].(string)
		tb, _ := events[b].(risk.M)["timestamp"].(string)
		return ta < tb
	})
	return events, nil
}

func (s *Server) explanation(r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.incident(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return i["cloudThreat"], nil
}

func (s *Server) simulate(r *http.Request) (any, error) {
	b, err := readBody(r)
	if err != nil {
		return nil, err
	}
	signal := b.str("removeSignal", true, "")
	authorized := b.boolean("authorized", false)
	if err := b.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.incident(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	result, err := risk.Counterfactual(i, risk.M{"removeSignal": signal, "authorized": authorized})
	if err != nil {
		return nil, unprocessable(err.Error())
	}
	return result, nil
}

// ---- evidence ----------------------------------------------------------------

// recordBundle chains a new bundle to the tenant's previous one. Caller holds s.mu.
func (s *Server) recordBundle(incident risk.M) risk.M {
	tenant, _ := incident["tenantId"].(string)
	previousHash := ""
	if previous, ok := s.latestByTenant[tenant]; ok {
		previousHash = risk.BundleHash(previous)
	}
	bundle := risk.MakeBundle(risk.DeepCopy(incident).(risk.M), s.priv, previousHash)
	id := bundle["bundleId"].(string)
	s.bundles[id] = bundle
	s.bundleByHash[risk.BundleHash(bundle)] = id
	s.latestByTenant[tenant] = bundle
	return bundle
}

// verification mirrors verification_result. Caller holds s.mu.
func (s *Server) verification(bundle risk.M) risk.M {
	payload, _ := bundle["payload"].(risk.M)
	previousHash, _ := payload["previousBundleHash"].(string)
	var previousID any
	var previous risk.M
	if previousHash != "" {
		if id, ok := s.bundleByHash[previousHash]; ok {
			previousID = id
			previous = s.bundles[id]
		}
	}
	contentValid := risk.VerifyBundle(bundle, s.pub, nil)
	chainValid := previousHash == "" || (previous != nil && risk.VerifyBundle(bundle, s.pub, previous))
	return risk.M{"valid": contentValid && chainValid, "contentValid": contentValid, "chainValid": chainValid,
		"previousBundleId": previousID, "mode": "Ed25519-PUBLIC-KEY", "publicKeyFingerprint": bundle["publicKeyFingerprint"]}
}

func (s *Server) publicKey(*http.Request) (any, error) {
	fingerprint := sha256.Sum256(s.pub)
	return risk.M{"algorithm": "Ed25519", "publicKey": base64.StdEncoding.EncodeToString(s.pub),
		"publicKeyFingerprint": hex.EncodeToString(fingerprint[:])}, nil
}

func (s *Server) bundle(id string) (risk.M, error) {
	b, ok := s.bundles[id]
	if !ok {
		return nil, notFound("Bundle not found")
	}
	return b, nil
}

func (s *Server) createBundle(r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.incident(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.recordBundle(i), nil
}

func (s *Server) getBundleHandler(r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bundle(r.PathValue("id"))
}

func (s *Server) verify(r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.bundle(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.verification(b), nil
}

// ---- guided demo -------------------------------------------------------------

type scenario struct {
	id, label, story string
	duplicateCurrent bool
	signals          risk.M
}

// A single, repeatable, synthetic client presentation journey. The professional
// sample is read on every request so an updated file is never frozen at startup.
var demoScenarios = []scenario{
	{id: "compromised-api", label: "Compromised API credential + duplicate claim", duplicateCurrent: true,
		signals: risk.M{"apiCallCount": 165, "failedLogins": 7, "unusualRegion": true},
		story:   "Unusual API access is correlated with a repeated synthetic claim identifier."},
	{id: "legitimate", label: "Legitimate healthcare claim",
		signals: risk.M{"apiCallCount": 8, "failedLogins": 0, "unusualRegion": false},
		story:   "Normal activity illustrates the lower-risk processing path."},
	{id: "credential-abuse", label: "Cloud credential abuse without duplicate claim",
		signals: risk.M{"apiCallCount": 180, "failedLogins": 9, "unusualRegion": true, "permissionChange": true},
		story:   "Cloud threat indicators may be severe even when the claim is not a duplicate."},
}

// asMap reproduces the Python scenario dict, including its optional keys.
func (sc scenario) asMap() risk.M {
	m := risk.M{"label": sc.label, "signals": risk.DeepCopy(sc.signals), "story": sc.story}
	if sc.duplicateCurrent {
		m["duplicateCurrentClaim"] = true
	} else {
		m["prior"] = []any{}
	}
	return m
}

func (s *Server) demoScenarios(*http.Request) (any, error) {
	out := []any{}
	for _, sc := range demoScenarios {
		out = append(out, risk.M{"id": sc.id, "label": sc.label, "story": sc.story})
	}
	return out, nil
}

var firstClaimRe = regexp.MustCompile(`(?:^|~)\s*CLM\*([^*~]+)`)

func (s *Server) runDemo(r *http.Request) (any, error) {
	id := r.PathValue("id")
	var sc *scenario
	for i := range demoScenarios {
		if demoScenarios[i].id == id {
			sc = &demoScenarios[i]
		}
	}
	if sc == nil {
		return nil, notFound("Unknown synthetic scenario")
	}
	const tenant = "client-demo-synthetic"
	edi, err := s.sampleText("837P")
	if err != nil {
		return nil, err
	}
	match := firstClaimRe.FindStringSubmatch(edi)
	if match == nil {
		return nil, unprocessable("Professional sample has no CLM01 claim identifier")
	}
	prior := []string{}
	if sc.duplicateCurrent {
		prior = []string{match[1]}
	}
	assessed := risk.Evaluate(edi, prior, tenant)
	attributes := risk.M{"claimId": assessed["transactionId"]}
	for k, v := range sc.signals {
		attributes[k] = v
	}
	event, err := risk.NormalizeEvent(risk.M{"tenantId": tenant, "eventType": "API_ACCESS",
		"timestamp": "2026-10-10T12:00:00Z", "principalId": "synthetic-provider-api",
		"resourceId": "claims-ingress", "attributes": attributes})
	if err != nil {
		return nil, err
	}
	incident := risk.Correlate([]risk.M{event}, risk.M{"tenantId": tenant,
		"transactionId": assessed["transactionId"], "decision": assessed["decision"]})

	s.mu.Lock()
	defer s.mu.Unlock()
	bundle := s.recordBundle(incident)
	verification := s.verification(bundle)
	s.storeEvent(event)
	s.incidents[incident["incidentId"].(string)] = incident

	scenarioOut := sc.asMap()
	scenarioOut["id"] = sc.id
	priorOut := make([]any, len(prior))
	for i, p := range prior {
		priorOut[i] = p
	}
	scenarioOut["priorClaimIds"] = priorOut
	return risk.M{"scenario": scenarioOut, "claim": assessed, "incident": incident, "evidence": bundle,
		"verification": verification, "demoOnly": true,
		"limitations": []any{"Synthetic data", "Rule-based scoring, not trained AI",
			"Ed25519 software-only demo signing, not hardware-rooted; independently pin public key",
			"Quarantine is a recommendation, not enforced routing"}}, nil
}

func (s *Server) verifyTamper(r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	original, err := s.bundle(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	altered := risk.DeepCopy(original).(risk.M)
	altered["payload"].(risk.M)["explanation"].(risk.M)["score"] = 0.0
	return risk.M{"originalValid": risk.VerifyBundle(original, s.pub, nil),
		"tamperedValid": risk.VerifyBundle(altered, s.pub, nil),
		"explanation":   "Changing signed evidence invalidates the public-key signature and Merkle proof."}, nil
}
