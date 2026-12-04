package dkim

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"slices"
	"sort"
	"strings"
)

const crlf = "\r\n"

// Header is a message header, stored as a list of raw header fields. Each field
// includes its trailing CRLF and any folding whitespace.
type Header []string

// ReadHeader reads a message header from r, up to and including the empty line
// separating it from the body.
func ReadHeader(r *bufio.Reader) (h Header, err error) {
	tr := textproto.NewReader(r)

	var field strings.Builder
	flush := func() {
		if field.Len() > 0 {
			h = append(h, field.String())
			field.Reset()
		}
	}
	defer flush()
	for {
		l, err := tr.ReadLine()
		if err != nil {
			return h, fmt.Errorf("failed to read header: %v", err)
		}

		if len(l) == 0 {
			break
		}
		if l[0] != ' ' && l[0] != '\t' {
			// Not a continuation line: start a new field
			flush()
		}
		field.WriteString(l)
		field.WriteString(crlf)
	}

	return h, nil
}

func writeHeader(w io.Writer, h Header) error {
	for _, kv := range h {
		if _, err := w.Write([]byte(kv)); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte(crlf))
	return err
}

func foldHeaderField(kv string) string {
	buf := bytes.NewBufferString(kv)

	line := make([]byte, 75) // 78 - len("\r\n\s")
	first := true
	var fold strings.Builder
	for len, err := buf.Read(line); err != io.EOF; len, err = buf.Read(line) {
		if first {
			first = false
		} else {
			fold.WriteString("\r\n ")
		}
		fold.Write(line[:len])
	}

	return fold.String() + crlf
}

// ParseHeaderField splits a raw header field into its name and its value, with
// surrounding whitespace removed.
func ParseHeaderField(s string) (string, string) {
	key, value, _ := strings.Cut(s, ":")
	return strings.TrimSpace(key), strings.TrimSpace(value)
}

// ParseHeaderParams parses a DKIM tag-list, such as the value of a
// DKIM-Signature header field, into a map of tag names to values.
func ParseHeaderParams(s string) (map[string]string, error) {
	pairs := strings.Split(s, ";")
	params := make(map[string]string)
	for _, s := range pairs {
		key, value, ok := strings.Cut(s, "=")
		if !ok {
			if strings.TrimSpace(s) == "" {
				continue
			}
			return params, errors.New("dkim: malformed header params")
		}

		trimmedKey := strings.TrimSpace(key)
		_, present := params[trimmedKey]
		if present {
			return params, errors.New("dkim: duplicate tag name")
		}
		params[trimmedKey] = strings.TrimSpace(value)
	}
	return params, nil
}

// formatHeaderParams formats a parameterized header field with tags sorted by
// name. The b tag, when present, is always emitted last and folded.
func formatHeaderParams(headerFieldName string, params map[string]string) string {
	keys, bvalue, bfound := sortParams(params)
	return formatSortedHeaderParams(headerFieldName, params, keys, bvalue, bfound)
}

// FormatHeaderParamsWithFirst formats a parameterized header field. The tag
// named first is emitted first, followed by the other tags sorted by name. The b
// tag, when present, is always emitted last and folded. This is useful for
// DKIM-derived protocols whose grammar requires a leading tag.
func FormatHeaderParamsWithFirst(headerFieldName string, params map[string]string, first string) string {
	keys, bvalue, bfound := sortParams(params)
	for i, key := range keys {
		if key == first {
			copy(keys[1:i+1], keys[:i])
			keys[0] = first
			break
		}
	}
	return formatSortedHeaderParams(headerFieldName, params, keys, bvalue, bfound)
}

func formatSortedHeaderParams(headerFieldName string, params map[string]string, keys []string, bvalue string, bfound bool) string {
	var s strings.Builder
	s.WriteString(headerFieldName)
	s.WriteString(":")
	var line string

	for _, k := range keys {
		v := params[k]
		nextLength := 3 + len(line) + len(v) + len(k)
		if nextLength > 75 {
			s.WriteString(line)
			s.WriteString(crlf)
			line = ""
		}
		line = fmt.Sprintf("%v %v=%v;", line, k, v)
	}

	if line != "" {
		s.WriteString(line)
	}

	if bfound {
		bField := foldHeaderField(" b=" + bvalue)
		s.WriteString(crlf)
		s.WriteString(bField)
	}

	return s.String()
}

func sortParams(params map[string]string) ([]string, string, bool) {
	keys := make([]string, 0, len(params))
	bfound := false
	var bvalue string
	for k := range params {
		if k == "b" {
			bvalue = params["b"]
			bfound = true
		} else {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, bvalue, bfound
}

type headerPicker struct {
	h      Header
	picked map[string]int
}

func newHeaderPicker(h Header) *headerPicker {
	return &headerPicker{
		h:      h,
		picked: make(map[string]int),
	}
}

func (p *headerPicker) Pick(key string) string {
	key = strings.ToLower(key)

	at := p.picked[key]
	for _, kv := range slices.Backward(p.h) {
		k, _ := ParseHeaderField(kv)

		if !strings.EqualFold(k, key) {
			continue
		}

		if at == 0 {
			p.picked[key]++
			return kv
		}
		at--
	}

	return ""
}
