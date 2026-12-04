package arc

import (
	"bufio"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// The validation vectors in testdata/valimail are converted from ValiMail's ARC
// validation test suite:
// https://github.com/ValiMail/arc_test_suite/blob/f137dcb9d6d5baeef1310024ce9ccca94a9a92c8/tests/arc-draft-validation-tests.yml
// Copyright 2017 ValiMail Inc.; source licensed under the MIT License, see
// testdata/valimail/LICENSE.txt.
//
// The YAML documents were converted to JSON without changing their content,
// so that the tests don't need a YAML parser.

// AI assistance disclosure: Claude Code (Claude Opus 5.5) converted the cited
// ValiMail YAML vectors to JSON and wrote this test harness.

type valimailSuite struct {
	Description string            `json:"description"`
	TXTRecords  map[string]string `json:"txt-records"`
	Tests       []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Message     string `json:"message"`
		CV          string `json:"cv"`
	} `json:"tests"`
}

// valimailDeviations lists vectors whose expectation follows the draft
// implementation the suite was generated with, rather than RFC 8617.
var valimailDeviations = map[string]ChainValidation{
	// The AMS has no c= tag, but was signed with relaxed header
	// canonicalization. RFC 8617, Section 4.1.2 keeps the DKIM-Signature
	// semantics, so the default is simple/simple (RFC 6376, Section 3.5).
	"ams_fields_c_na": ChainValidationFail,
}

func lookupTXTFromMap(records map[string]string) func(domain string) ([]string, error) {
	return func(domain string) ([]string, error) {
		record, ok := records[domain]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: domain, IsNotFound: true}
		}
		return []string{record}, nil
	}
}

// leadingInstanceTag matches AMS and AS values whose instance tag comes first,
// as required by RFC 8617. The vectors don't contain comments.
var leadingInstanceTag = regexp.MustCompile(`^\s*i\s*=\s*[0-9]{1,2}\s*;`)

// hasDraftTagOrder reports whether an AMS or AS of message doesn't start with
// the instance tag, which was allowed by the drafts.
func hasDraftTagOrder(message string) bool {
	h, err := dkim.ReadHeader(bufio.NewReader(strings.NewReader(message)))
	if err != nil {
		return false
	}
	for _, field := range h {
		name, value := dkim.ParseHeaderField(field)
		if !strings.EqualFold(name, arcMessageSignatureHeader) && !strings.EqualFold(name, arcSealHeader) {
			continue
		}
		if !leadingInstanceTag.MatchString(value) {
			return true
		}
	}
	return false
}

// splitAnyInstanceTag replaces splitInstanceTag for the draft vectors, which
// may place the instance tag anywhere in the tag-list.
func splitAnyInstanceTag(value string) (int, string, error) {
	specs := strings.Split(value, ";")
	for i, spec := range specs {
		name, instance, ok := strings.Cut(spec, "=")
		if ok && strings.TrimSpace(name) == "i" {
			rest := append(specs[:i:i], specs[i+1:]...)
			n, err := parseInstance(strings.TrimSpace(instance))
			return n, strings.Join(rest, ";"), err
		}
	}
	return 0, "", fmt.Errorf("missing i= tag")
}

func TestVerifyValiMail(t *testing.T) {
	b, err := os.ReadFile("testdata/valimail/arc-draft-validation-tests.json")
	if err != nil {
		t.Fatal(err)
	}
	var suites []valimailSuite
	if err := json.Unmarshal(b, &suites); err != nil {
		t.Fatal(err)
	}

	// Most vectors place the instance tag after other tags, which violates the
	// ABNF of RFC 8617. With the RFC tag order, these chains must fail. To
	// keep the coverage of all other checks, the vectors are also validated
	// with the draft tag order.
	modes := []struct {
		name       string
		split      func(string) (int, string, error)
		draftOrder ChainValidation
	}{
		{"rfc8617", splitLeadingInstanceTag, ChainValidationFail},
		{"draft", splitAnyInstanceTag, ""},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			previousSplit := splitInstanceTag
			splitInstanceTag = mode.split
			defer func() { splitInstanceTag = previousSplit }()

			for _, suite := range suites {
				t.Run(suite.Description, func(t *testing.T) {
					options := &VerifyOptions{LookupTXT: lookupTXTFromMap(suite.TXTRecords)}
					for _, test := range suite.Tests {
						t.Run(test.Name, func(t *testing.T) {
							message := strings.ReplaceAll(test.Message, "\n", "\r\n")
							want := ChainValidation(strings.ToLower(test.CV))
							if want == "" {
								// The draft leaves the result for a chain whose
								// latest AS reports cv=fail open. RFC 8617,
								// Section 5.2, step 2 requires fail.
								want = ChainValidationFail
							}
							if cv, ok := valimailDeviations[test.Name]; ok {
								want = cv
							}
							if mode.draftOrder != "" && hasDraftTagOrder(message) {
								want = mode.draftOrder
							}

							verif, err := VerifyWithOptions(strings.NewReader(message), options)
							if err != nil {
								if want == ChainValidationNone && !strings.Contains(message, "\r\n\r\n") {
									// dkim.ReadHeader requires the empty line
									// terminating the header, like dkim.Verify.
									t.Skipf("message without header terminator: %v", err)
								}
								t.Fatalf("VerifyWithOptions() failed: %v", err)
							}
							if verif.ChainValidation != want {
								t.Errorf("%s: cv = %q, want %q (err: %v)", test.Description, verif.ChainValidation, want, verif.Err)
							}
							if (verif.ChainValidation == ChainValidationFail) != (verif.Err != nil) {
								t.Errorf("cv = %q with err = %v", verif.ChainValidation, verif.Err)
							}
						})
					}
				})
			}
		})
	}
}

func valimailTXTRecords(t *testing.T) map[string]string {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(&testPrivateKey(t).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"dummy._domainkey.example.org": "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(b),
	}
}

func verifyMessage(t *testing.T, message string, records map[string]string) *Verification {
	t.Helper()
	verif, err := VerifyWithOptions(strings.NewReader(message), &VerifyOptions{
		LookupTXT: lookupTXTFromMap(records),
	})
	if err != nil {
		t.Fatalf("VerifyWithOptions() failed: %v", err)
	}
	return verif
}

func assertVerification(t *testing.T, verif *Verification, cv ChainValidation, instance, oldestPass int) {
	t.Helper()
	if verif.ChainValidation != cv {
		t.Errorf("cv = %q, want %q (err: %v)", verif.ChainValidation, cv, verif.Err)
	}
	if verif.Instance != instance {
		t.Errorf("instance = %d, want %d", verif.Instance, instance)
	}
	if verif.OldestPass != oldestPass {
		t.Errorf("oldest-pass = %d, want %d", verif.OldestPass, oldestPass)
	}
}

func TestVerifySealedChain(t *testing.T) {
	key := testPrivateKey(t)
	records := valimailTXTRecords(t)

	assertVerification(t, verifyMessage(t, baseMessage, records), ChainValidationNone, 0, 0)

	first, _, err := sealMessage(t, baseMessage, key, "", 12345)
	if err != nil {
		t.Fatalf("first Seal() failed: %v", err)
	}
	verif := verifyMessage(t, first, records)
	assertVerification(t, verif, ChainValidationPass, 1, 0)

	second, _, err := sealMessage(t, first, key, verif.ChainValidation, 12346)
	if err != nil {
		t.Fatalf("second Seal() failed: %v", err)
	}
	assertVerification(t, verifyMessage(t, second, records), ChainValidationPass, 2, 0)

	t.Run("modified_body", func(t *testing.T) {
		modified := strings.Replace(second, "test message", "modified message", 1)
		verif := verifyMessage(t, modified, records)
		assertVerification(t, verif, ChainValidationFail, 2, 0)
		if verif.Err == nil || !strings.Contains(verif.Err.Error(), "instance 2") {
			t.Errorf("err = %v, want failure of the latest AMS", verif.Err)
		}
	})

	t.Run("modified_seal", func(t *testing.T) {
		verif := verifyMessage(t, corruptLatestSeal(second), records)
		assertVerification(t, verif, ChainValidationFail, 2, 0)
	})

	t.Run("failed_chain", func(t *testing.T) {
		failed, _, err := sealMessage(t, corruptLatestSeal(first), key, ChainValidationFail, 12346)
		if err != nil {
			t.Fatalf("Seal() failed: %v", err)
		}
		verif := verifyMessage(t, failed, records)
		assertVerification(t, verif, ChainValidationFail, 2, 0)
	})
}

func TestVerifyOldestPass(t *testing.T) {
	key := testPrivateKey(t)
	records := valimailTXTRecords(t)

	first, _, err := sealMessage(t, baseMessage, key, "", 12345)
	if err != nil {
		t.Fatalf("first Seal() failed: %v", err)
	}
	// An intermediary modifies a signed header field, breaking AMS 1, and then
	// seals the message again.
	modified := strings.Replace(first, "Subject: Example 1", "Subject: [list] Example 1", 1)
	second, _, err := sealMessage(t, modified, key, ChainValidationPass, 12346)
	if err != nil {
		t.Fatalf("second Seal() failed: %v", err)
	}
	third, _, err := sealMessage(t, second, key, ChainValidationPass, 12347)
	if err != nil {
		t.Fatalf("third Seal() failed: %v", err)
	}

	assertVerification(t, verifyMessage(t, second, records), ChainValidationPass, 2, 2)
	assertVerification(t, verifyMessage(t, third, records), ChainValidationPass, 3, 2)
}

func TestVerifyEd25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]string{
		"ed._domainkey.example.com": "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub),
	}

	var output strings.Builder
	err = Seal(&output, strings.NewReader(baseMessage), &SealOptions{
		Domain:                    "example.com",
		Selector:                  "ed",
		Signer:                    priv,
		AMSHeaderCanonicalization: dkim.CanonicalizationRelaxed,
		AMSBodyCanonicalization:   dkim.CanonicalizationSimple,
	})
	if err != nil {
		t.Fatalf("Seal() failed: %v", err)
	}
	assertVerification(t, verifyMessage(t, output.String(), records), ChainValidationPass, 1, 0)
}

func TestVerifyExpiredSignature(t *testing.T) {
	key := testPrivateKey(t)
	records := valimailTXTRecords(t)

	previousNow := now
	defer func() { now = previousNow }()
	now = func() time.Time { return time.Unix(12345, 0) }

	var output strings.Builder
	err := Seal(&output, strings.NewReader(baseMessage), &SealOptions{
		Domain:     "example.org",
		Selector:   "dummy",
		Signer:     key,
		Expiration: time.Unix(20000, 0),
	})
	if err != nil {
		t.Fatalf("Seal() failed: %v", err)
	}
	assertVerification(t, verifyMessage(t, output.String(), records), ChainValidationPass, 1, 0)

	now = func() time.Time { return time.Unix(20001, 0) }
	assertVerification(t, verifyMessage(t, output.String(), records), ChainValidationFail, 1, 0)
}

func TestVerifyTempFail(t *testing.T) {
	key := testPrivateKey(t)
	sealed, _, err := sealMessage(t, baseMessage, key, "", 12345)
	if err != nil {
		t.Fatalf("Seal() failed: %v", err)
	}

	verif, err := VerifyWithOptions(strings.NewReader(sealed), &VerifyOptions{
		LookupTXT: func(domain string) ([]string, error) {
			return nil, &net.DNSError{Err: "server misbehaving", Name: domain, IsTemporary: true}
		},
	})
	if err != nil {
		t.Fatalf("VerifyWithOptions() failed: %v", err)
	}
	if verif.ChainValidation != ChainValidationFail {
		t.Errorf("cv = %q, want %q", verif.ChainValidation, ChainValidationFail)
	}
	if !IsTempFail(verif.Err) {
		t.Errorf("IsTempFail(%v) = false, want true", verif.Err)
	}
}
