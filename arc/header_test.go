package arc

import (
	"reflect"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
)

func TestParseAAR(t *testing.T) {
	value := "i=2; mx.example; spf=pass smtp.mailfrom=example.org; " +
		"arc=pass header.oldest-pass=0"

	instance, identifier, results, err := parseAAR(value)
	if err != nil {
		t.Fatalf("parseAAR() failed: %v", err)
	}
	if instance != 2 {
		t.Errorf("instance = %d, want 2", instance)
	}
	if identifier != "mx.example" {
		t.Errorf("identifier = %q, want %q", identifier, "mx.example")
	}
	want := []authres.Result{
		&authres.SPFResult{Value: authres.ResultPass, From: "example.org"},
		&authres.ARCResult{Value: authres.ResultPass, OldestPass: 0},
	}
	if !reflect.DeepEqual(results, want) {
		t.Errorf("results = %#v, want %#v", results, want)
	}
}

func TestCollectSetsKeepsMalformedAARPayload(t *testing.T) {
	headers := dkim.Header{
		"ARC-Authentication-Results: i=1; mx.example; dkim=fail reason=\"unterminated\r\n",
		"ARC-Message-Signature: i=1; a=rsa-sha256;\r\n",
		"ARC-Seal: i=1; cv=none;\r\n",
	}

	chain, err := collectSets(headers)
	if err != nil {
		t.Fatalf("collectSets() failed: %v", err)
	}
	if len(chain.sets) != 1 || chain.sets[0].aar != headers[0] {
		t.Fatalf("collectSets() did not preserve malformed AAR: %#v", chain.sets)
	}
	if chain.sets[0].authservID != "" || chain.sets[0].authResults != nil {
		t.Errorf("malformed AAR unexpectedly produced parsed metadata: %#v", chain.sets[0])
	}
}

func TestSplitLeadingInstanceTag(t *testing.T) {
	tests := []struct {
		value    string
		instance int
		rest     string
		ok       bool
	}{
		{"i=1; a=rsa-sha256", 1, " a=rsa-sha256", true},
		{" i = 50 ;cv=none", 50, "cv=none", true},
		{"(comment) i\r\n =(nested (comment)) 2 (x\\)y) ; d=example.org", 2, " d=example.org", true},
		{"i=07; a=rsa-sha256", 7, " a=rsa-sha256", true},
		{"a=rsa-sha256; i=1;", 0, "", false},
		{"I=1; a=rsa-sha256", 0, "", false},
		{"i=0; a=rsa-sha256", 0, "", false},
		{"i=51; a=rsa-sha256", 0, "", false},
		{"i=001; a=rsa-sha256", 0, "", false},
		{"i=; a=rsa-sha256", 0, "", false},
		{"i=1 a=rsa-sha256", 0, "", false},
		{"i=1", 0, "", false},
		{"(unterminated i=1;", 0, "", false},
	}
	for _, test := range tests {
		instance, rest, err := splitLeadingInstanceTag(test.value)
		if test.ok != (err == nil) {
			t.Errorf("splitLeadingInstanceTag(%q) error = %v, want ok = %v", test.value, err, test.ok)
			continue
		}
		if instance != test.instance || rest != test.rest {
			t.Errorf("splitLeadingInstanceTag(%q) = %d, %q, want %d, %q", test.value, instance, rest, test.instance, test.rest)
		}
	}
}

func TestCollectSetsRequiresLeadingInstanceTag(t *testing.T) {
	headers := dkim.Header{
		"ARC-Authentication-Results: i=1; mx.example; none\r\n",
		"ARC-Message-Signature: a=rsa-sha256; i=1;\r\n",
		"ARC-Seal: i=1; cv=none;\r\n",
	}
	if _, err := collectSets(headers); err == nil || !strings.Contains(err.Error(), "leading i= tag") {
		t.Errorf("collectSets() error = %v, want missing leading i= tag", err)
	}

	headers[1] = "ARC-Message-Signature: i=1; a=rsa-sha256; i=1;\r\n"
	if _, err := collectSets(headers); err == nil || !strings.Contains(err.Error(), "duplicate i= tag") {
		t.Errorf("collectSets() error = %v, want duplicate i= tag", err)
	}
}
