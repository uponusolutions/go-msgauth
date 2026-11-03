package arc

import (
	"bufio"
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// The signing vectors in testdata/valimail are converted from ValiMail's ARC
// signing test suite:
// https://github.com/ValiMail/arc_test_suite/blob/f137dcb9d6d5baeef1310024ce9ccca94a9a92c8/tests/arc-draft-sign-tests.yml
// Copyright 2017 ValiMail Inc.; source licensed under the MIT License, see
// testdata/valimail/LICENSE.txt.
//
// The YAML documents were converted to JSON without changing their content,
// so that the tests don't need a YAML parser. The "tests" mappings became
// lists, with the mapping key stored as "name".

// AI assistance disclosure: Claude Code (Claude Opus 5.5) converted the cited
// ValiMail YAML vectors to JSON and wrote this test harness.

const valimailSignTestsPath = "testdata/valimail/arc-draft-sign-tests.json"

type valimailSignSuite struct {
	Description string            `json:"description"`
	Domain      string            `json:"domain"`
	Selector    string            `json:"sel"`
	PrivateKey  string            `json:"privatekey"`
	TXTRecords  map[string]string `json:"txt-records"`
	Tests       []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Message     string `json:"message"`
		Timestamp   int64  `json:"t"`
		SigHeaders  string `json:"sig-headers"`
		AuthservID  string `json:"srv-id"`
		AS          string `json:"AS"`
		AMS         string `json:"AMS"`
		AAR         string `json:"AAR"`
	} `json:"tests"`
}

func loadValiMailSignSuites(t *testing.T) []valimailSignSuite {
	t.Helper()
	b, err := os.ReadFile(valimailSignTestsPath)
	if err != nil {
		t.Fatal(err)
	}
	var suites []valimailSignSuite
	if err := json.Unmarshal(b, &suites); err != nil {
		t.Fatal(err)
	}
	return suites
}

func parsePrivateKey(t *testing.T, s string) *rsa.PrivateKey {
	t.Helper()
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		t.Fatal("failed to decode ValiMail test key")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse ValiMail test key: %v", err)
	}
	return key
}

// testPrivateKey returns the RSA key shared by all ValiMail suites.
func testPrivateKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	return parsePrivateKey(t, loadValiMailSignSuites(t)[0].PrivateKey)
}

// formatDraftSignatureHeader replaces formatSignatureHeader for the draft
// vectors, which sort all AMS and AS tags by name, including b=.
func formatDraftSignatureHeader(name string, params map[string]string) string {
	keys := slices.Sorted(maps.Keys(params))
	tags := make([]string, len(keys))
	for i, k := range keys {
		tags[i] = k + "=" + params[k]
	}
	return name + ": " + strings.Join(tags, ";\r\n\t") + "\r\n"
}

// parseTags parses a tag-list regardless of the position of the instance tag,
// removing all whitespace from the values.
func parseTags(t *testing.T, value string) map[string]string {
	t.Helper()
	params, err := dkim.ParseHeaderParams(value)
	if err != nil {
		t.Fatalf("failed to parse tag-list %q: %v", value, err)
	}
	for k, v := range params {
		params[k] = compactTagValue(v)
	}
	return params
}

func assertTags(t *testing.T, field, gotValue, wantValue string, ignore ...string) {
	t.Helper()
	got, want := parseTags(t, gotValue), parseTags(t, wantValue)
	for _, k := range ignore {
		delete(got, k)
		delete(want, k)
	}
	if !maps.Equal(got, want) {
		t.Errorf("%s tags differ\ngot:  %v\nwant: %v", field, got, want)
	}
}

func assertAAR(t *testing.T, got, want string) {
	t.Helper()
	gotInstance, gotID, gotResults, err := parseAAR(got)
	if err != nil {
		t.Fatalf("failed to parse generated AAR %q: %v", got, err)
	}
	wantInstance, wantID, wantResults, err := parseAAR(want)
	if err != nil {
		t.Fatalf("failed to parse expected AAR %q: %v", want, err)
	}
	if gotInstance != wantInstance || gotID != wantID || !reflect.DeepEqual(gotResults, wantResults) {
		t.Errorf("AAR differs\ngot:  %q\nwant: %q", got, want)
	}
}

// verifyLatestSet checks the signatures of the latest ARC set of message,
// including an AS with cv=fail, which only covers its own set and is therefore
// never validated by VerifyWithOptions.
func verifyLatestSet(t *testing.T, message string, records map[string]string) {
	t.Helper()
	br := bufio.NewReader(strings.NewReader(message))
	h, err := dkim.ReadHeader(br)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := collectSets(h)
	if err != nil {
		t.Fatalf("collectSets() failed: %v", err)
	}
	latest := chain.getLatestSet()

	v := &validator{h: h, keys: make(map[string]*keyQuery)}
	v.dkimOptions.LookupTXT = lookupTXTFromMap(records)

	sig, err := parseAMS(latest.ams, latest.amsParams)
	if err != nil {
		t.Fatalf("parseAMS() failed: %v", err)
	}
	if err := v.hashBody(br, []*amsSignature{sig}); err != nil {
		t.Fatal(err)
	}
	if err := v.verifyAMS(latest, sig); err != nil {
		t.Errorf("AMS of instance %d doesn't verify: %v", latest.instance, err)
	}

	sets := chain.sets
	if latest.asParams["cv"] == string(ChainValidationFail) {
		sets = []*arcSet{latest}
	}
	signature, err := parseAS(latest.as, latest.asParams)
	if err != nil {
		t.Fatalf("parseAS() failed: %v", err)
	}
	key, err := v.querySignatureKey(latest.asParams)
	if err != nil {
		t.Fatal(err)
	}
	hasher := key.Hash().New()
	if err := hashARCSeal(hasher, sets, latest); err != nil {
		t.Fatal(err)
	}
	if err := key.Verify(hasher.Sum(nil), signature); err != nil {
		t.Errorf("AS of instance %d doesn't verify: %v", latest.instance, err)
	}
}

func TestSealValiMail(t *testing.T) {
	suites := loadValiMailSignSuites(t)

	// The vectors sort all tags by name, which violates the ABNF of RFC 8617,
	// so the generated AMS and AS can't match them byte for byte, and
	// existing chains in the input are malformed. The vectors are therefore
	// also sealed with the draft tag order, which reproduces the expected AMS
	// signatures exactly.
	modes := []struct {
		name   string
		split  func(string) (int, string, error)
		format func(string, map[string]string) string
		draft  bool
	}{
		{"rfc8617", splitLeadingInstanceTag, formatSignatureHeader, false},
		{"draft", splitAnyInstanceTag, formatDraftSignatureHeader, true},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			previousSplit, previousFormat, previousNow := splitInstanceTag, formatSignatureHeader, now
			splitInstanceTag, formatSignatureHeader = mode.split, mode.format
			defer func() {
				splitInstanceTag, formatSignatureHeader, now = previousSplit, previousFormat, previousNow
			}()

			for _, suite := range suites {
				t.Run(suite.Description, func(t *testing.T) {
					key := parsePrivateKey(t, suite.PrivateKey)
					for _, test := range suite.Tests {
						t.Run(test.Name, func(t *testing.T) {
							message := strings.ReplaceAll(test.Message, "\n", "\r\n")

							// Sealing doesn't validate the chain, so the
							// result of the verifier is passed explicitly, as
							// a real ARC intermediary would do.
							verif, err := VerifyWithOptions(strings.NewReader(message), &VerifyOptions{
								LookupTXT: lookupTXTFromMap(suite.TXTRecords),
							})
							if err != nil {
								t.Fatalf("VerifyWithOptions() failed: %v", err)
							}

							now = func() time.Time { return time.Unix(test.Timestamp, 0) }
							var output bytes.Buffer
							err = Seal(&output, strings.NewReader(message), &SealOptions{
								Domain:                    suite.Domain,
								Selector:                  suite.Selector,
								Signer:                    key,
								AuthservID:                test.AuthservID,
								AMSHeaderCanonicalization: dkim.CanonicalizationRelaxed,
								AMSBodyCanonicalization:   dkim.CanonicalizationRelaxed,
								AMSHeaderKeys:             strings.Split(test.SigHeaders, ":"),
								ChainValidationStatus:     verif.ChainValidation,
							})

							if strings.TrimSpace(test.AS) == "" {
								// No set must be added to a failed chain.
								if err == nil {
									t.Fatalf("%s: Seal() succeeded, want error", test.Description)
								}
								return
							}
							if !mode.draft && hasDraftTagOrder(message) {
								// A chain with the draft tag order is malformed
								// and can't be extended.
								if err == nil || !strings.Contains(err.Error(), "malformed") {
									t.Fatalf("Seal() error = %v, want malformed chain", err)
								}
								return
							}
							if err != nil {
								t.Fatalf("%s: Seal() failed: %v", test.Description, err)
							}

							h, err := dkim.ReadHeader(bufio.NewReader(bytes.NewReader(output.Bytes())))
							if err != nil {
								t.Fatal(err)
							}
							chain, err := collectSets(h)
							if err != nil {
								t.Fatalf("collectSets() failed: %v", err)
							}
							set := chain.getLatestSet()

							_, amsValue := dkim.ParseHeaderField(set.ams)
							_, asValue := dkim.ParseHeaderField(set.as)
							if mode.draft {
								// The AMS doesn't cover the AAR, so it is
								// reproduced exactly.
								assertTags(t, "AMS", amsValue, test.AMS)
							} else {
								assertTags(t, "AMS", amsValue, test.AMS, "b")
							}
							// The AS covers the AAR, which omits the comments
							// of the vectors, since authres.Format doesn't
							// keep them. Its signature is verified below.
							assertTags(t, "AS", asValue, test.AS, "b")
							_, aarValue := dkim.ParseHeaderField(set.aar)
							assertAAR(t, aarValue, test.AAR)

							verifyLatestSet(t, output.String(), suite.TXTRecords)
							if verif.ChainValidation != ChainValidationFail {
								result, err := VerifyWithOptions(bytes.NewReader(output.Bytes()), &VerifyOptions{
									LookupTXT: lookupTXTFromMap(suite.TXTRecords),
								})
								if err != nil {
									t.Fatalf("VerifyWithOptions() failed: %v", err)
								}
								if result.ChainValidation != ChainValidationPass {
									t.Errorf("sealed message: cv = %q, want %q (err: %v)", result.ChainValidation, ChainValidationPass, result.Err)
								}
							}
						})
					}
				})
			}
		})
	}
}

const baseMessage = "Authentication-Results: lists.example.org; arc=none;\r\n" +
	" spf=pass smtp.mfrom=jqd@d1.example;\r\n" +
	" dkim=pass (1024-bit key) header.i=@d1.example;\r\n" +
	" dmarc=pass\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Return-Path: <jqd@d1.example.org>\r\n" +
	"Received: by 10.157.14.6 with HTTP; Tue, 3 Jan 2017 12:22:54 -0800 (PST)\r\n" +
	"Message-ID: <54B84785.1060301@d1.example.org>\r\n" +
	"Date: Thu, 14 Jan 2015 15:00:01 -0800\r\n" +
	"From: John Q Doe <jqd@d1.example.org>\r\n" +
	"To: arc@dmarc.org\r\n" +
	"Subject: Example 1\r\n" +
	"\r\n" +
	"Hey gang,\r\n" +
	"This is a test message.\r\n" +
	"--J.\r\n"

func sealMessage(t *testing.T, message string, key *rsa.PrivateKey, cv ChainValidation, timestamp int64) (string, *arcSet, error) {
	t.Helper()
	previousNow := now
	now = func() time.Time { return time.Unix(timestamp, 0) }
	defer func() { now = previousNow }()

	var output bytes.Buffer
	err := Seal(&output, strings.NewReader(message), &SealOptions{
		Domain:                    "example.org",
		Selector:                  "dummy",
		Signer:                    key,
		AuthservID:                "lists.example.org",
		AMSHeaderCanonicalization: dkim.CanonicalizationRelaxed,
		AMSBodyCanonicalization:   dkim.CanonicalizationRelaxed,
		AMSHeaderKeys: []string{
			"mime-version",
			"date",
			"from",
			"to",
			"subject",
		},
		ChainValidationStatus: cv,
	})
	if err != nil {
		return "", nil, err
	}

	reader := bufio.NewReader(strings.NewReader(output.String()))
	headers, err := dkim.ReadHeader(reader)
	if err != nil {
		return "", nil, err
	}
	chain, err := collectSets(headers)
	if err != nil {
		return "", nil, err
	}
	return output.String(), chain.getLatestSet(), nil
}

func compactTagValue(value string) string {
	return strings.Join(strings.Fields(value), "")
}

func corruptLatestSeal(message string) string {
	const marker = " b="
	index := strings.Index(message, marker)
	if index < 0 || index+len(marker) >= len(message) {
		return message
	}
	position := index + len(marker)
	corrupted := []byte(message)
	if corrupted[position] == 'A' {
		corrupted[position] = 'B'
	} else {
		corrupted[position] = 'A'
	}
	return string(corrupted)
}

func TestAuthenticationResultsWithoutAuthservID(t *testing.T) {
	key := testPrivateKey(t)
	messageTail := baseMessage[strings.Index(baseMessage, "MIME-Version:"):]

	// RFC 8601 requires an authserv-id, so a field without one can't be
	// attributed to the local ADMD and is not copied into the AAR.
	message := "Authentication-Results: spf=pass (sender IP is 192.0.2.1)\r\n" +
		" smtp.mailfrom=example.org; dkim=pass (signature was verified)\r\n" +
		" header.d=example.org; dmarc=pass action=none header.from=example.org;\r\n" +
		" compauth=pass reason=100\r\n" +
		"Authentication-Results: lists.example.org; dkim=pass header.d=d1.example\r\n" +
		messageTail

	_, set, err := sealMessage(t, message, key, "", 12345)
	if err != nil {
		t.Fatalf("Seal() failed: %v", err)
	}
	if want := "ARC-Authentication-Results: i=1; lists.example.org;" +
		" dkim=pass header.d=d1.example\r\n"; set.aar != want {
		t.Errorf("AAR = %q, want %q", set.aar, want)
	}

	// Malformed results of the local ADMD must not be dropped silently.
	message = "Authentication-Results: lists.example.org 2; dkim=pass\r\n" + messageTail
	if _, _, err := sealMessage(t, message, key, "", 12345); err == nil || !strings.Contains(err.Error(), "malformed Authentication-Results") {
		t.Errorf("Seal() error = %v, want malformed Authentication-Results", err)
	}
}
