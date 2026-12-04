package api

// Minimal request validation that mirrors the pydantic models in python-risk/api.py,
// including FastAPI's 422 error shape: {"detail": [{"type", "loc", "msg"}]}.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"claimshield/gorisk/internal/risk"
)

const maxBodyBytes = 16 << 20 // EDI payloads are limited to 2M characters downstream

type apiError struct {
	status int
	detail any
}

func (e *apiError) Error() string { return http.StatusText(e.status) }

func notFound(detail string) error { return &apiError{status: http.StatusNotFound, detail: detail} }
func unprocessable(detail any) error {
	return &apiError{status: http.StatusUnprocessableEntity, detail: detail}
}

func decodeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, io.ErrUnexpectedEOF
	}
	return normalize(v), nil
}

// normalize converts map[string]any produced by encoding/json into risk.M.
func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := risk.M{}
		for k, x := range t {
			m[k] = normalize(x)
		}
		return m
	case []any:
		for i, x := range t {
			t[i] = normalize(x)
		}
		return t
	}
	return v
}

// body is a decoded JSON object plus accumulated pydantic-style errors.
type body struct {
	fields risk.M
	errs   []any
}

func readBody(r *http.Request) (*body, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBodyBytes))
	if err != nil {
		return nil, &apiError{status: http.StatusRequestEntityTooLarge, detail: "Request body too large"}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, unprocessable([]any{risk.M{"type": "missing", "loc": []any{"body"}, "msg": "Field required"}})
	}
	v, err := decodeJSON(raw)
	if err != nil {
		return nil, unprocessable([]any{risk.M{"type": "json_invalid", "loc": []any{"body", 0}, "msg": "JSON decode error"}})
	}
	fields, ok := v.(risk.M)
	if !ok {
		return nil, unprocessable([]any{risk.M{"type": "model_attributes_type", "loc": []any{"body"},
			"msg": "Input should be a valid dictionary or object to extract fields from"}})
	}
	return &body{fields: fields}, nil
}

func (b *body) fail(field, typ, msg string) {
	b.errs = append(b.errs, risk.M{"type": typ, "loc": []any{"body", field}, "msg": msg})
}

// err returns the accumulated validation error, if any.
func (b *body) err() error {
	if len(b.errs) == 0 {
		return nil
	}
	return unprocessable(b.errs)
}

// str reads a required (or defaulted) non-null string field.
func (b *body) str(field string, required bool, def string) string {
	v, present := b.fields[field]
	if !present {
		if required {
			b.fail(field, "missing", "Field required")
		}
		return def
	}
	s, ok := v.(string)
	if !ok {
		b.fail(field, "string_type", "Input should be a valid string")
	}
	return s
}

// optStr reads a `str | None` field; nil means None.
func (b *body) optStr(field string) *string {
	v, present := b.fields[field]
	if !present || v == nil {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		b.fail(field, "string_type", "Input should be a valid string")
		return nil
	}
	return &s
}

func (b *body) strList(field string) []string {
	v, present := b.fields[field]
	if !present {
		return []string{}
	}
	items, ok := v.([]any)
	if !ok {
		b.fail(field, "list_type", "Input should be a valid list")
		return []string{}
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			b.fail(field, "string_type", "Input should be a valid string")
			continue
		}
		out = append(out, s)
	}
	return out
}

// optNonNegativeFloat reads `float | None = Field(default=None, ge=0)`.
func (b *body) optNonNegativeFloat(field string) *float64 {
	v, present := b.fields[field]
	if !present || v == nil {
		return nil
	}
	var f float64
	switch t := v.(type) {
	case json.Number:
		parsed, err := t.Float64()
		if err != nil {
			b.fail(field, "float_parsing", "Input should be a valid number")
			return nil
		}
		f = parsed
	case string:
		parsed, err := json.Number(strings.TrimSpace(t)).Float64()
		if err != nil {
			b.fail(field, "float_parsing", "Input should be a valid number, unable to parse string as a number")
			return nil
		}
		f = parsed
	default:
		b.fail(field, "float_type", "Input should be a valid number")
		return nil
	}
	if !(f >= 0) {
		b.fail(field, "greater_than_equal", "Input should be greater than or equal to 0")
		return nil
	}
	return &f
}

// boolean reads a bool field using pydantic's lax coercions.
func (b *body) boolean(field string, def bool) bool {
	v, present := b.fields[field]
	if !present {
		return def
	}
	switch t := v.(type) {
	case bool:
		return t
	case json.Number:
		if t == "0" || t == "0.0" {
			return false
		}
		if t == "1" || t == "1.0" {
			return true
		}
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "0", "off", "f", "false", "n", "no":
			return false
		case "1", "on", "t", "true", "y", "yes":
			return true
		}
	}
	b.fail(field, "bool_parsing", "Input should be a valid boolean")
	return def
}

func (b *body) dict(field string) risk.M {
	v, present := b.fields[field]
	if !present {
		return risk.M{}
	}
	m, ok := v.(risk.M)
	if !ok {
		b.fail(field, "dict_type", "Input should be a valid dictionary")
		return risk.M{}
	}
	return m
}

// literal reads a `Literal[...]` string field with a default.
func (b *body) literal(field, def string, allowed ...string) string {
	v, present := b.fields[field]
	if !present {
		return def
	}
	if s, ok := v.(string); ok {
		for _, a := range allowed {
			if s == a {
				return s
			}
		}
	}
	quoted := make([]string, len(allowed))
	for i, a := range allowed {
		quoted[i] = "'" + a + "'"
	}
	msg := "Input should be " + quoted[0]
	if n := len(quoted); n > 1 {
		msg = "Input should be " + strings.Join(quoted[:n-1], ", ") + " or " + quoted[n-1]
	}
	b.fail(field, "literal_error", msg)
	return def
}
