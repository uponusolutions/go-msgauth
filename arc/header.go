package arc

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
)

func parseInstance(value string) (int, error) {
	instance, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid instance value: %w", err)
	}
	if instance < 1 || instance > MaximumSets {
		return 0, fmt.Errorf("instance must be between 1 and %d", MaximumSets)
	}
	return instance, nil
}

// splitInstanceTag splits the value of an AMS or AS header field into its
// instance value and the remaining tag-list. It is a variable so that tests
// can run draft test vectors, which don't place the instance tag first.
var splitInstanceTag = splitLeadingInstanceTag

// formatSignatureHeader formats an AMS or AS header field with the instance
// tag first, as required by RFC 8617, Sections 4.1.2 and 4.1.3. It is a
// variable so that tests can reproduce draft test vectors, which sort all tags
// by name.
var formatSignatureHeader = func(name string, params map[string]string) string {
	return dkim.FormatHeaderParamsWithFirst(name, params, "i")
}

// splitLeadingInstanceTag splits the value of an ARC header field into its
// instance value and the remainder, as defined by the ABNF of RFC 8617,
// Sections 3.9 and 4.1:
//
//	instance = [CFWS] %s"i" [CFWS] "=" [CFWS] position
//	position = 1*2DIGIT
//	arc-info = instance [CFWS] ";" ...
func splitLeadingInstanceTag(value string) (instance int, rest string, err error) {
	s := skipCFWS(value)
	if !strings.HasPrefix(s, "i") {
		return 0, "", fmt.Errorf("missing leading i= tag")
	}
	s = skipCFWS(s[1:])
	if !strings.HasPrefix(s, "=") {
		return 0, "", fmt.Errorf("missing leading i= tag")
	}
	s = skipCFWS(s[1:])
	digits := 0
	for digits < len(s) && s[digits] >= '0' && s[digits] <= '9' {
		digits++
	}
	if digits == 0 || digits > 2 {
		return 0, "", fmt.Errorf("invalid instance value %q", s[:digits])
	}
	instance, err = parseInstance(s[:digits])
	if err != nil {
		return 0, "", err
	}
	s = skipCFWS(s[digits:])
	if !strings.HasPrefix(s, ";") {
		return 0, "", fmt.Errorf("missing semicolon after i= tag")
	}
	return instance, s[1:], nil
}

// skipCFWS skips leading folding whitespace and comments (RFC 5322, Section
// 3.2.2). An unterminated comment consumes the whole string.
func skipCFWS(s string) string {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case depth > 0 && ch == '\\':
			i++ // quoted-pair
		case ch == '(':
			depth++
		case depth > 0 && ch == ')':
			depth--
		case depth > 0 || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
		default:
			return s[i:]
		}
	}
	return ""
}

func splitAAR(value string) (instance int, payload string, err error) {
	instance, payload, err = splitLeadingInstanceTag(value)
	if err != nil {
		return 0, "", err
	}
	payload = strings.TrimSpace(payload)
	if payload == "" {
		return 0, "", fmt.Errorf("ARC-Authentication-Results has empty authres payload")
	}
	return instance, payload, nil
}

func parseAAR(value string) (instance int, identifier string, results []authres.Result, err error) {
	instance, payload, err := splitAAR(value)
	if err != nil {
		return 0, "", nil, err
	}
	identifier, results, err = authres.Parse(payload)
	if err != nil {
		return 0, "", nil, fmt.Errorf("invalid authres payload: %w", err)
	}
	if identifier == "" {
		return 0, "", nil, fmt.Errorf("ARC-Authentication-Results missing authserv-id")
	}
	return instance, identifier, results, nil
}

// headerPicker selects header fields covered by a signature. Repeated fields
// are picked from the bottom of the header upwards, as in DKIM (RFC 6376,
// Section 5.4.2).
type headerPicker struct {
	h      dkim.Header
	picked map[string]int
}

func newHeaderPicker(h dkim.Header) *headerPicker {
	return &headerPicker{h: h, picked: make(map[string]int)}
}

func (p *headerPicker) Pick(name string) string {
	name = strings.ToLower(name)
	at := p.picked[name]
	for _, v := range slices.Backward(p.h) {
		fieldName, _ := dkim.ParseHeaderField(v)
		if !strings.EqualFold(fieldName, name) {
			continue
		}
		if at == 0 {
			p.picked[name]++
			return v
		}
		at--
	}
	return ""
}

// checkTagList checks that the tags following the instance tag of an AMS or AS
// header field follow the strict tag-list syntax of RFC 6376, Section 3.2,
// which dkim.ParseHeaderParams doesn't enforce:
//
//	tag-list  =  tag-spec *( ";" tag-spec ) [ ";" ]
//	tag-spec  =  [FWS] tag-name [FWS] "=" [FWS] tag-value [FWS]
//	tag-name  =  ALPHA *ALNUMPUNC
//	tag-value =  [ tval *( 1*(WSP / FWS) tval ) ]
func checkTagList(field string) error {
	_, value := dkim.ParseHeaderField(field)
	_, tagList, err := splitInstanceTag(value)
	if err != nil {
		return err
	}
	specs := strings.Split(tagList, ";")
	for i, spec := range specs {
		if i == len(specs)-1 && strings.TrimSpace(spec) == "" {
			// trailing semicolon
			break
		}
		name, value, ok := strings.Cut(spec, "=")
		if !ok {
			return fmt.Errorf("malformed tag-spec %q", spec)
		}
		if !isTagName(strings.TrimSpace(name)) {
			return fmt.Errorf("invalid tag name %q", strings.TrimSpace(name))
		}
		for _, ch := range value {
			isWSP := ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'
			isValChar := ch >= 0x21 && ch <= 0x7e && ch != ';'
			if !isWSP && !isValChar {
				return fmt.Errorf("invalid character in value of tag %q", strings.TrimSpace(name))
			}
		}
	}
	return nil
}

func isTagName(s string) bool {
	for i, ch := range s {
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		if !isAlpha && (i == 0 || (ch < '0' || ch > '9') && ch != '_') {
			return false
		}
	}
	return s != ""
}
