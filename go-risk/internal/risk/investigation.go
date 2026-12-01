package risk

// Port of python-risk/investigation.py: synthetic-only, deterministic investigation
// pipeline; no PHI or production security claims.
//
// Evidence bundles are byte-for-byte compatible with the Python engine: the same
// canonical JSON, SHA-256 digests, Merkle tree and Ed25519 signature, so
// tools/verify_evidence.py verifies bundles produced by either engine.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

var telemetryRequired = []string{"tenantId", "eventType", "timestamp", "principalId", "resourceId"}

var telemetryAttributes = map[string]bool{"claimId": true, "ipCategory": true, "apiCallCount": true,
	"failedLogins": true, "unusualRegion": true, "permissionChange": true, "transactionId": true}

// NormalizeEvent mirrors normalize_event. Errors correspond to Python ValueErrors.
func NormalizeEvent(raw M) (M, error) {
	var missing []string
	for _, k := range telemetryRequired {
		if !pyTruthy(raw[k]) {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return nil, errors.New("Missing telemetry fields: " + strings.Join(missing, ", "))
	}
	tsRaw, ok := raw["timestamp"].(string)
	if !ok {
		return nil, errors.New("timestamp must be a string")
	}
	ts, aware, err := parseISODateTime(strings.ReplaceAll(tsRaw, "Z", "+00:00"))
	if err != nil {
		return nil, err
	}
	if !aware {
		return nil, errors.New("timestamp must have timezone")
	}
	event := M{}
	for _, k := range telemetryRequired {
		event[k] = raw[k]
	}
	event["timestamp"] = pyISO(ts)
	attributes := M{}
	if src, ok := raw["attributes"].(M); ok {
		for k, v := range src {
			if telemetryAttributes[k] {
				attributes[k] = v
			}
		}
	}
	event["attributes"] = attributes
	event["eventId"] = Digest(event)[:24]
	return event, nil
}

func attrs(e M) M {
	a, _ := e["attributes"].(M)
	return a
}

// ThreatScore mirrors threat_score; contributions keep Python's insertion order.
func ThreatScore(events []M) M {
	anyEvent := func(test func(M) bool) bool {
		for _, e := range events {
			if test(attrs(e)) {
				return true
			}
		}
		return false
	}
	greater := func(a M, key string, limit float64, orEqual bool) bool {
		n, ok := pyNumber(a[key])
		if !ok {
			return false
		}
		if orEqual {
			return n >= limit
		}
		return n > limit
	}
	type contribution struct {
		name  string
		value float64
	}
	var ordered []contribution
	if anyEvent(func(a M) bool { return pyTruthy(a["unusualRegion"]) }) {
		ordered = append(ordered, contribution{"unusual_region", 0.30})
	}
	if anyEvent(func(a M) bool { return greater(a, "apiCallCount", 100, false) }) {
		ordered = append(ordered, contribution{"high_api_velocity", 0.35})
	}
	if anyEvent(func(a M) bool { return greater(a, "failedLogins", 5, true) }) {
		ordered = append(ordered, contribution{"failed_logins", 0.20})
	}
	if anyEvent(func(a M) bool { return pyTruthy(a["permissionChange"]) }) {
		ordered = append(ordered, contribution{"permission_change", 0.25})
	}
	contributions := M{}
	names := []string{}
	sum := 0.0
	for _, c := range ordered {
		contributions[c.name] = c.value
		names = append(names, c.name)
		sum += c.value
	}
	score := round3(min(0.99, 0.05+sum))
	label := "LOW"
	if score >= 0.7 {
		label = "HIGH"
	} else if score >= 0.3 {
		label = "MEDIUM"
	}
	indicators := strings.Join(names, ", ")
	if indicators == "" {
		indicators = "none"
	}
	return M{"score": score, "label": label, "featureContributions": contributions, "modelId": "transparent-rule-demo-v0.2",
		"explanation": "Risk indicators: " + indicators + ". This is a rule-based demonstration, not SHAP/LIME."}
}

// pyEqual mirrors Python == for the identifier values compared during correlation.
func pyEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		return as == bs
	}
	if aok || bok {
		return false
	}
	an, aok := pyNumber(a)
	bn, bok := pyNumber(b)
	return aok && bok && an == bn
}

// Correlate mirrors correlate.
func Correlate(events []M, decision M) M {
	tenant, claim := decision["tenantId"], decision["transactionId"]
	matched := []M{}
	for _, e := range events {
		a := attrs(e)
		if pyEqual(e["tenantId"], tenant) && (pyEqual(a["claimId"], claim) || pyEqual(a["transactionId"], claim)) {
			matched = append(matched, e)
		}
	}
	ids := []any{}
	linked := []any{}
	for _, e := range matched {
		ids = append(ids, e["eventId"])
		linked = append(linked, e)
	}
	claimDecision, ok := decision["decision"]
	if !ok {
		claimDecision = M{}
	}
	return M{"incidentId": "INC-" + strings.ToUpper(Digest(M{"tenant": tenant, "claim": claim, "events": ids})[:12]),
		"tenantId": tenant, "transactionId": claim, "linkedEvents": linked, "cloudThreat": ThreatScore(matched),
		"claimDecision": claimDecision, "correlationBasis": "explicit tenant and claim identifier match; not causal proof"}
}

var counterfactualSignals = map[string]bool{"high_api_velocity": true, "unusual_region": true, "failed_logins": true, "permission_change": true}

// Counterfactual mirrors counterfactual. Errors correspond to Python ValueErrors.
func Counterfactual(incident M, change M) (M, error) {
	key, _ := change["removeSignal"].(string)
	if !counterfactualSignals[key] {
		return nil, errors.New("Unsupported counterfactual")
	}
	if !pyTruthy(change["authorized"]) {
		return nil, errors.New("Counterfactual requires authorized policy feasibility confirmation")
	}
	threat, _ := incident["cloudThreat"].(M)
	before, _ := pyNumber(threat["score"])
	contributions, _ := threat["featureContributions"].(M)
	delta, _ := pyNumber(contributions[key])
	return M{"removedSignal": key, "before": threat["score"], "after": round3(max(0.05, before-delta)),
		"feasibility": "caller-attested only; no permission-graph solver", "simulationOnly": true}, nil
}

// merkleNodes mirrors merkle_nodes: an ordered binary SHA-256 tree that
// duplicates the last node on odd levels. ok is false where Python would raise.
func merkleNodes(linkedEvents, cloudThreat, claimDecision any) (M, bool) {
	events, ok := linkedEvents.([]any)
	if !ok {
		return nil, false
	}
	leaves := []any{}
	for _, raw := range events {
		e, ok := raw.(M)
		if !ok {
			return nil, false
		}
		ref, ok := e["eventId"]
		if !ok {
			return nil, false
		}
		leaves = append(leaves, M{"type": "event", "ref": ref, "hash": Digest(e)})
	}
	leaves = append(leaves, M{"type": "risk", "ref": "risk", "hash": Digest(cloudThreat)},
		M{"type": "decision", "ref": "decision", "hash": Digest(claimDecision)})
	level := make([][]byte, 0, len(leaves))
	for _, l := range leaves {
		h, _ := hex.DecodeString(l.(M)["hash"].(string))
		level = append(level, h)
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			h := sha256.New()
			h.Write([]byte{0x01})
			h.Write(level[i])
			h.Write(level[i+1])
			next = append(next, h.Sum(nil))
		}
		level = next
	}
	return M{"leaves": leaves, "root": hex.EncodeToString(level[0])}, true
}

// BundleHash is the digest of the complete preceding signed bundle.
func BundleHash(bundle M) string { return Digest(bundle) }

// MakeBundle mirrors make_bundle. previousHash == "" means None (genesis bundle).
func MakeBundle(incident M, key ed25519.PrivateKey, previousHash string) M {
	provenance, _ := merkleNodes(incident["linkedEvents"], incident["cloudThreat"], incident["claimDecision"])
	payload := M{"schemaVersion": "0.3-ed25519-demo", "incidentId": incident["incidentId"],
		"tenantId": incident["tenantId"], "transactionId": incident["transactionId"],
		"evidence":   M{"linkedEvents": DeepCopy(incident["linkedEvents"]), "claimDecision": DeepCopy(incident["claimDecision"])},
		"provenance": provenance, "explanation": DeepCopy(incident["cloudThreat"]),
		"previousBundleHash": nullable(previousHash), "issuedAt": pyISO(time.Now()),
		"signingMode": "ED25519-SOFTWARE-DEMO"}
	public := key.Public().(ed25519.PublicKey)
	fingerprint := sha256.Sum256(public)
	return M{"bundleId": "EVB-" + strings.ToUpper(Digest(payload)[:16]), "payload": payload,
		"signature":             base64.StdEncoding.EncodeToString(ed25519.Sign(key, Canonical(payload))),
		"publicKey":             base64.StdEncoding.EncodeToString(public),
		"publicKeyFingerprint":  hex.EncodeToString(fingerprint[:]),
		"verificationAlgorithm": "Ed25519"}
}

// strictBase64 mirrors base64.b64decode(..., validate=True).
func strictBase64(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok || strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil
}

// VerifyBundle mirrors verify_bundle. publicKey == nil means "not pinned";
// previous == nil means no predecessor was supplied.
func VerifyBundle(bundle M, publicKey []byte, previous M) bool {
	payload, ok := bundle["payload"].(M)
	if !ok {
		return false
	}
	keyBytes, ok := strictBase64(bundle["publicKey"])
	if !ok || len(keyBytes) != ed25519.PublicKeySize || (publicKey != nil && string(keyBytes) != string(publicKey)) {
		return false
	}
	fingerprint := sha256.Sum256(keyBytes)
	if fp, _ := bundle["publicKeyFingerprint"].(string); fp != hex.EncodeToString(fingerprint[:]) {
		return false
	}
	signature, ok := strictBase64(bundle["signature"])
	if !ok || !ed25519.Verify(ed25519.PublicKey(keyBytes), Canonical(payload), signature) {
		return false
	}
	if id, _ := bundle["bundleId"].(string); id != "EVB-"+strings.ToUpper(Digest(payload)[:16]) {
		return false
	}
	evidence, ok := payload["evidence"].(M)
	if !ok {
		return false
	}
	linked, hasLinked := evidence["linkedEvents"]
	decision, hasDecision := evidence["claimDecision"]
	explanation, hasExplanation := payload["explanation"]
	provenance, hasProvenance := payload["provenance"]
	if !hasLinked || !hasDecision || !hasExplanation || !hasProvenance {
		return false
	}
	rebuilt, ok := merkleNodes(linked, explanation, decision)
	if !ok || string(Canonical(rebuilt)) != string(Canonical(provenance)) {
		return false
	}
	previousHash, hasPrevious := payload["previousBundleHash"]
	if !hasPrevious {
		return false
	}
	if previous != nil {
		if !VerifyBundle(previous, publicKey, nil) {
			return false
		}
		prevPayload, _ := previous["payload"].(M)
		if !pyEqual(prevPayload["tenantId"], payload["tenantId"]) {
			return false
		}
		if h, _ := previousHash.(string); h != BundleHash(previous) {
			return false
		}
	} else if previousHash != nil {
		// Verify signature and contents; continuity must be checked separately.
		if h, ok := previousHash.(string); !ok || runeLen(h) != 64 {
			return false
		}
	}
	return true
}
