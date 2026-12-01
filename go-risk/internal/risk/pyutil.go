package risk

// Helpers that reproduce the exact Python semantics the original engine relies on
// (str.strip, str.isdigit, Decimal, float(), strptime, json.dumps). Matching them
// keeps findings, payload digests and evidence signatures identical across engines.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// M is the Go stand-in for a Python dict. Responses are built from M values so
// field names, null handling and canonical hashing match the Python engine.
type M = map[string]any

// pyIsSpace matches Python's str.isspace, which also treats \x1c-\x1f as whitespace.
func pyIsSpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

func pyStrip(s string) string { return strings.TrimFunc(s, pyIsSpace) }

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

// isDigits mirrors str.isdigit for ASCII input: non-empty and all digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

// atoi converts a string already checked with isDigits. Values beyond int range
// saturate, which keeps every count/range comparison false as in Python.
func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return math.MaxInt
	}
	return n
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

// opt converts a -1 sentinel into JSON null (Python None).
func opt(i int) any {
	if i < 0 {
		return nil
	}
	return i
}

// nullable converts "" into JSON null (Python None).
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func severityFor(status string) string {
	switch status {
	case "FAIL":
		return "ERROR"
	case "WARN":
		return "WARNING"
	}
	return "INFO"
}

func oneOf(s string, options ...string) bool {
	for _, o := range options {
		if s == o {
			return true
		}
	}
	return false
}

// ---- X12 envelope ---------------------------------------------------------

type envelope struct{ elem, comp, term string }

// readEnvelope returns ISA04 (element), ISA16 (component) and the segment
// terminator using code-point positions, exactly like edi[3]/edi[104]/edi[105].
func readEnvelope(edi string) (envelope, bool) {
	if !strings.HasPrefix(edi, "ISA") {
		return envelope{}, false
	}
	head := edi
	if len(head) > 106*utf8.UTFMax {
		head = head[:106*utf8.UTFMax]
	}
	rs := []rune(head)
	if len(rs) < 106 {
		return envelope{}, false
	}
	return envelope{elem: string(rs[3]), comp: string(rs[104]), term: string(rs[105])}, true
}

// segment keeps the position from enumerate(edi.split(terminator)).
type segment struct {
	pos int
	el  []string
}

func splitSegments(edi string, env envelope) []segment {
	out := []segment{}
	for i, part := range strings.Split(edi, env.term) {
		if t := pyStrip(part); t != "" {
			out = append(out, segment{pos: i, el: strings.Split(t, env.elem)})
		}
	}
	return out
}

func val(el []string, i int) string {
	if i >= 0 && i < len(el) {
		return el[i]
	}
	return ""
}

// ---- Decimal ---------------------------------------------------------------

// decimal mirrors Python's decimal.Decimal for finite values; exponent is
// Decimal.as_tuple().exponent so "-exponent" is the number of decimal places.
type decimal struct {
	v        *big.Rat
	exponent int
}

var decimalRe = regexp.MustCompile(`^([+-]?)(\d+(?:_\d+)*)?(?:\.(\d+(?:_\d+)*)?)?(?:[eE]([+-]?\d+(?:_\d+)*))?$`)

// parseDecimal accepts what Decimal(str) accepts, except NaN/Infinity and
// absurd exponents, which the callers all treat as invalid anyway.
func parseDecimal(s string) (decimal, bool) {
	m := decimalRe.FindStringSubmatch(pyStrip(s))
	if m == nil {
		return decimal{}, false
	}
	intPart := strings.ReplaceAll(m[2], "_", "")
	frac := strings.ReplaceAll(m[3], "_", "")
	if intPart == "" && frac == "" {
		return decimal{}, false
	}
	exp := 0
	if m[4] != "" {
		e, err := strconv.Atoi(strings.ReplaceAll(m[4], "_", ""))
		if err != nil || e > 4000 || e < -4000 {
			return decimal{}, false
		}
		exp = e
	}
	exponent := exp - len(frac)
	n, ok := new(big.Int).SetString(intPart+frac, 10)
	if !ok {
		return decimal{}, false
	}
	if m[1] == "-" {
		n.Neg(n)
	}
	r := new(big.Rat).SetInt(n)
	p := exponent
	if p < 0 {
		p = -p
	}
	scale := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(p)), nil))
	if exponent >= 0 {
		r.Mul(r, scale)
	} else {
		r.Quo(r, scale)
	}
	return decimal{v: r, exponent: exponent}, true
}

func mustDecimal(s string) decimal {
	d, ok := parseDecimal(s)
	if !ok {
		panic("invalid decimal constant " + s)
	}
	return d
}

func (d decimal) cmp(o decimal) int { return d.v.Cmp(o.v) }
func (d decimal) sign() int         { return d.v.Sign() }
func (d decimal) places() int       { return -d.exponent }

func decimalSum(ds []decimal) *big.Rat {
	total := new(big.Rat)
	for _, d := range ds {
		total.Add(total, d.v)
	}
	return total
}

// ---- float() ---------------------------------------------------------------

// pyFloat mirrors Python's float(str): surrounding whitespace, inf/nan, digit
// underscores and overflow to infinity are accepted; hex literals are not.
func pyFloat(s string) (float64, bool) {
	s = pyStrip(s)
	if s == "" || strings.ContainsAny(s, "xX") {
		return 0, false
	}
	if strings.Contains(s, "_") {
		for i := 0; i < len(s); i++ {
			if s[i] == '_' && (i == 0 || i == len(s)-1 || !isASCIIDigit(s[i-1]) || !isASCIIDigit(s[i+1])) {
				return 0, false
			}
		}
		s = strings.ReplaceAll(s, "_", "")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		var ne *strconv.NumError
		if errors.As(err, &ne) && ne.Err == strconv.ErrRange {
			return f, true
		}
		return 0, false
	}
	return f, true
}

// round3 matches Python's correctly rounded round(x, 3).
func round3(x float64) float64 {
	f, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', 3, 64), 64)
	return f
}

// ---- dates -----------------------------------------------------------------

func civilDate(y, mo, d int) (time.Time, bool) {
	if y < 1 || mo < 1 || mo > 12 || d < 1 {
		return time.Time{}, false
	}
	t := time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC)
	if t.Year() != y || int(t.Month()) != mo || t.Day() != d {
		return time.Time{}, false
	}
	return t, true
}

func today() time.Time {
	now := time.Now()
	t, _ := civilDate(now.Year(), int(now.Month()), now.Day())
	return t
}

// The regular expression datetime.strptime builds for '%Y%m%d'.
var strptimeD8 = regexp.MustCompile(`^(\d{4})(1[0-2]|0[1-9]|[1-9])(3[01]|[12]\d|0[1-9]|[1-9]| [1-9])$`)

func parseD8(s string) (time.Time, bool) {
	m := strptimeD8.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false
	}
	return civilDate(atoi(m[1]), atoi(m[2]), atoi(strings.TrimSpace(m[3])))
}

var isoDateRe = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})$|^(\d{4})(\d{2})(\d{2})$`)

// parseISODate mirrors date.fromisoformat for calendar dates (YYYY-MM-DD, YYYYMMDD).
func parseISODate(s string) (time.Time, bool) {
	m := isoDateRe.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false
	}
	if m[1] != "" {
		return civilDate(atoi(m[1]), atoi(m[2]), atoi(m[3]))
	}
	return civilDate(atoi(m[4]), atoi(m[5]), atoi(m[6]))
}

var isoDateTimeRe = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})(?:.(\d{2})(?::?(\d{2})(?::?(\d{2})(?:[.,](\d+))?)?)?(?:([+-])(\d{2})(?::?(\d{2})(?::?(\d{2})(?:\.(\d+))?)?)?)?)?$`)

// parseISODateTime mirrors datetime.fromisoformat for the extended ISO forms the
// API accepts. aware reports whether a UTC offset was present.
func parseISODateTime(s string) (t time.Time, aware bool, err error) {
	bad := fmt.Errorf("Invalid isoformat string: '%s'", s)
	m := isoDateTimeRe.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false, bad
	}
	day, ok := civilDate(atoi(m[1]), atoi(m[2]), atoi(m[3]))
	if !ok {
		return time.Time{}, false, bad
	}
	num := func(x string) int {
		if x == "" {
			return 0
		}
		return atoi(x)
	}
	h, mi, sec := num(m[4]), num(m[5]), num(m[6])
	if h > 23 || mi > 59 || sec > 59 {
		return time.Time{}, false, bad
	}
	frac := m[7]
	if len(frac) > 6 {
		frac = frac[:6]
	}
	micro := 0
	if frac != "" {
		micro = atoi(frac + strings.Repeat("0", 6-len(frac)))
	}
	t = day.Add(time.Duration(h)*time.Hour + time.Duration(mi)*time.Minute +
		time.Duration(sec)*time.Second + time.Duration(micro)*time.Microsecond)
	if m[8] == "" {
		return t, false, nil
	}
	offset := time.Duration(num(m[9]))*time.Hour + time.Duration(num(m[10]))*time.Minute + time.Duration(num(m[11]))*time.Second
	if num(m[10]) > 59 || num(m[11]) > 59 || offset >= 24*time.Hour {
		return time.Time{}, false, bad
	}
	if m[8] == "+" {
		t = t.Add(-offset)
	} else {
		t = t.Add(offset)
	}
	return t, true, nil
}

// pyISO mirrors datetime.isoformat() for an aware UTC datetime.
func pyISO(t time.Time) string {
	t = t.UTC()
	s := t.Format("2006-01-02T15:04:05")
	if us := t.Nanosecond() / 1000; us != 0 {
		s += fmt.Sprintf(".%06d", us)
	}
	return s + "+00:00"
}

// ---- truthiness and numbers ------------------------------------------------

func pyTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case int:
		return t != 0
	case float64:
		return t != 0
	case json.Number:
		f, err := t.Float64()
		return err != nil || f != 0
	case M:
		return len(t) > 0
	case []any:
		return len(t) > 0
	}
	return true
}

func pyNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	case int:
		return float64(t), true
	case float64:
		return t, true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	}
	return 0, false
}

// ---- json.dumps --------------------------------------------------------------

// PyJSON reproduces json.dumps(v, sort_keys=True) with either compact
// separators (',', ':') or the defaults (', ', ': '), and ensure_ascii on or off.
func PyJSON(v any, compact, ensureASCII bool) []byte {
	var b bytes.Buffer
	writePy(&b, v, compact, ensureASCII)
	return b.Bytes()
}

// Canonical is json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=False).
func Canonical(v any) []byte { return PyJSON(v, true, false) }

// Digest is the hex SHA-256 of Canonical(v).
func Digest(v any) string { return sha256Hex(Canonical(v)) }

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func writePy(b *bytes.Buffer, v any, compact, ascii bool) {
	itemSep, keySep := ", ", ": "
	if compact {
		itemSep, keySep = ",", ":"
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		pyQuote(b, t, ascii)
	case int:
		b.WriteString(strconv.Itoa(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case float64:
		b.WriteString(pyFloatRepr(t))
	case json.Number:
		b.WriteString(pyNumberRepr(t))
	case M:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // UTF-8 byte order equals Python's code-point order
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(itemSep)
			}
			pyQuote(b, k, ascii)
			b.WriteString(keySep)
			writePy(b, t[k], compact, ascii)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				b.WriteString(itemSep)
			}
			writePy(b, x, compact, ascii)
		}
		b.WriteByte(']')
	case []string:
		items := make([]any, len(t))
		for i, x := range t {
			items[i] = x
		}
		writePy(b, items, compact, ascii)
	case []M:
		items := make([]any, len(t))
		for i, x := range t {
			items[i] = x
		}
		writePy(b, items, compact, ascii)
	default:
		raw, err := json.Marshal(t)
		if err != nil {
			b.WriteString("null")
			return
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if dec.Decode(&generic) != nil {
			b.WriteString("null")
			return
		}
		writePy(b, generic, compact, ascii)
	}
}

func pyQuote(b *bytes.Buffer, s string, ascii bool) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 || (ascii && r > 0x7e) {
				if r > 0xffff {
					r -= 0x10000
					fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
				} else {
					fmt.Fprintf(b, `\u%04x`, r)
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

var jsonIntRe = regexp.MustCompile(`^-?\d+$`)

// pyNumberRepr renders a JSON number the way Python re-serialises it after
// json.loads: integers stay exact, everything else becomes a float repr.
func pyNumberRepr(n json.Number) string {
	s := string(n)
	if jsonIntRe.MatchString(s) {
		if i, ok := new(big.Int).SetString(s, 10); ok {
			return i.String()
		}
	}
	f, _ := pyFloat(s)
	return pyFloatRepr(f)
}

// pyFloatRepr mirrors Python's repr(float) as used by json.dumps.
func pyFloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	exp, _ := strconv.Atoi(sci[strings.IndexByte(sci, 'e')+1:])
	// Python switches to scientific notation below 1e-4 and from 1e16 upwards.
	if exp >= -4 && exp < 16 {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.ContainsAny(s, ".") {
			s += ".0"
		}
		return s
	}
	return sci
}

// DeepCopy mirrors copy.deepcopy for decoded JSON values.
func DeepCopy(v any) any {
	switch t := v.(type) {
	case M:
		n := make(M, len(t))
		for k, x := range t {
			n[k] = DeepCopy(x)
		}
		return n
	case []any:
		n := make([]any, len(t))
		for i, x := range t {
			n[i] = DeepCopy(x)
		}
		return n
	case []M:
		n := make([]any, len(t))
		for i, x := range t {
			n[i] = DeepCopy(x)
		}
		return n
	case []string:
		return append([]string(nil), t...)
	}
	return v
}

// ReadText mirrors Path.read_text(encoding='utf-8-sig'): strips a UTF-8 BOM and
// applies universal-newline translation (\r\n and \r become \n).
func ReadText(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n"), nil
}
