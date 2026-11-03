package arc

import (
	"bufio"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
)

// VerifyOptions allows to customize ARC chain validation.
type VerifyOptions struct {
	// LookupTXT returns the DNS TXT records for the given domain name. If nil,
	// net.LookupTXT is used.
	LookupTXT func(domain string) ([]string, error)
}

// Verification is the result of validating the ARC chain of a message.
type Verification struct {
	// ChainValidation is the Chain Validation Status. It can be used as
	// SealOptions.ChainValidationStatus when sealing the message afterwards.
	ChainValidation ChainValidation
	// Instance is the highest instance value of the chain, or zero if the
	// message has no ARC chain.
	Instance int
	// OldestPass is the lowest instance value whose AMS still validates, or
	// zero if all AMSs validate. It is only set if ChainValidation is pass.
	OldestPass int
	// Err describes why the chain failed validation. It is nil unless
	// ChainValidation is fail.
	Err error
}

// IsTempFail reports whether a Verification.Err is caused by a temporary
// failure, such as an unavailable DNS server.
func IsTempFail(err error) bool {
	return dkim.IsTempFail(err)
}

// Verify validates the ARC chain of a message as described in RFC 8617,
// Section 5.2.
//
// A failed chain is reported in the returned Verification. An error is only
// returned if the message could not be read.
//
// There is no guarantee that the reader will be completely consumed.
func Verify(r io.Reader) (*Verification, error) {
	return VerifyWithOptions(r, nil)
}

// VerifyWithOptions performs the same task as Verify, but allows specifying
// verification options.
func VerifyWithOptions(r io.Reader, options *VerifyOptions) (*Verification, error) {
	br := bufio.NewReader(r)
	h, err := dkim.ReadHeader(br)
	if err != nil {
		return nil, err
	}

	// Malformed or duplicate ARC header fields make the chain structurally
	// invalid.
	chain, err := collectSets(h)
	if err != nil {
		return &Verification{ChainValidation: ChainValidationFail, Err: err}, nil
	}

	// Step 1: a message without ARC sets has no chain to validate.
	latest := chain.getLatestSet()
	if latest == nil {
		return &Verification{ChainValidation: ChainValidationNone}, nil
	}
	verif := &Verification{Instance: latest.instance}
	fail := func(err error) (*Verification, error) {
		verif.ChainValidation = ChainValidationFail
		verif.OldestPass = 0
		verif.Err = err
		return verif, nil
	}

	// Step 2: a chain that a previous ARC participant declared failed stays
	// failed.
	if cv, err := latest.getChainValidationStatus(); err == nil && cv == ChainValidationFail {
		return fail(fmt.Errorf("arc: ARC-Seal for instance %d reports cv=fail", latest.instance))
	}

	// Step 3: structural validation.
	if err := chain.validateStructure(); err != nil {
		return fail(err)
	}

	v := &validator{
		h:    h,
		keys: make(map[string]*keyQuery),
	}
	if options != nil {
		v.dkimOptions.LookupTXT = options.LookupTXT
	}

	signatures := make([]*amsSignature, len(chain.sets))
	signatureErrs := make([]error, len(chain.sets))
	for i, set := range chain.sets {
		signatures[i], signatureErrs[i] = parseAMS(set.ams, set.amsParams)
	}
	// The most recent AMS must validate, which is impossible if it is
	// malformed.
	if err := signatureErrs[len(chain.sets)-1]; err != nil {
		return fail(fmt.Errorf("arc: ARC-Message-Signature for instance %d: %w", latest.instance, err))
	}
	if err := v.hashBody(br, signatures); err != nil {
		return nil, err
	}

	// Step 4: the most recent AMS must validate.
	if err := v.verifyAMS(latest, signatures[len(chain.sets)-1]); err != nil {
		return fail(fmt.Errorf("arc: ARC-Message-Signature for instance %d: %w", latest.instance, err))
	}

	// Step 5: older AMSs only determine oldest-pass. The first one which no
	// longer validates marks the instance above it as the oldest passing one.
	for i := len(chain.sets) - 2; i >= 0; i-- {
		err := signatureErrs[i]
		if err == nil {
			err = v.verifyAMS(chain.sets[i], signatures[i])
		}
		if err != nil {
			verif.OldestPass = chain.sets[i].instance + 1
			break
		}
	}

	// Step 6: every AS must validate, from the most recent to the first.
	for i := len(chain.sets) - 1; i >= 0; i-- {
		if err := v.verifyAS(chain, i); err != nil {
			return fail(fmt.Errorf("arc: ARC-Seal for instance %d: %w", chain.sets[i].instance, err))
		}
	}

	// Step 7
	verif.ChainValidation = ChainValidationPass
	return verif, nil
}

type amsSignature struct {
	headerKeys []string
	headerCan  dkim.Canonicalization
	bodyCan    dkim.Canonicalization
	bodyHash   []byte
	signature  []byte
}

// parseAMS checks the tags of an AMS. The AMS follows the DKIM-Signature
// syntax, except that it has no v= tag and i= holds the instance value
// (RFC 8617, Section 4.1.2).
func parseAMS(field string, params map[string]string) (*amsSignature, error) {
	if err := checkTagList(field); err != nil {
		return nil, err
	}
	if err := checkRequiredTags(params, "a", "b", "bh", "d", "s"); err != nil {
		return nil, err
	}
	// h= is required, but an empty list just signs no header fields.
	h, ok := params["h"]
	if !ok {
		return nil, fmt.Errorf("missing required tag h")
	}

	sig := &amsSignature{
		headerCan: dkim.CanonicalizationSimple,
		bodyCan:   dkim.CanonicalizationSimple,
	}
	if strings.TrimSpace(h) != "" {
		sig.headerKeys = dkim.ParseTagList(h)
	}
	for _, name := range sig.headerKeys {
		// RFC 8617, Section 4.1.2 forbids sealers to sign ARC header fields
		// with the AMS. Draft sealers signed the AAR, so only signatures
		// covering an AS are rejected, like ValiMail's test suite expects.
		if strings.EqualFold(name, arcSealHeader) {
			return nil, fmt.Errorf("h= must not include %s", arcSealHeader)
		}
	}

	if c, ok := params["c"]; ok {
		headerCan, bodyCan, hasBodyCan := strings.Cut(c, "/")
		if headerCan == "" {
			return nil, fmt.Errorf("malformed c= tag")
		}
		sig.headerCan = dkim.Canonicalization(headerCan)
		if hasBodyCan {
			sig.bodyCan = dkim.Canonicalization(bodyCan)
		}
		if _, ok := dkim.Canonicalizers[sig.headerCan]; !ok {
			return nil, fmt.Errorf("unsupported header canonicalization %q", sig.headerCan)
		}
		if _, ok := dkim.Canonicalizers[sig.bodyCan]; !ok {
			return nil, fmt.Errorf("unsupported body canonicalization %q", sig.bodyCan)
		}
	}

	if err := checkTimestamp(params); err != nil {
		return nil, err
	}
	if s, ok := params["x"]; ok {
		expiration, err := parseTimestamp(s)
		if err != nil {
			return nil, fmt.Errorf("malformed x= tag: %w", err)
		}
		if now().After(expiration) {
			return nil, fmt.Errorf("signature has expired")
		}
	}

	// The body length tag allows unsigned content to be appended to the body,
	// so it is rejected as in package dkim.
	if _, ok := params["l"]; ok {
		return nil, fmt.Errorf("insecure body length tag")
	}

	var err error
	if sig.bodyHash, err = decodeBase64(params["bh"]); err != nil {
		return nil, fmt.Errorf("malformed bh= tag: %w", err)
	}
	if sig.signature, err = decodeBase64(params["b"]); err != nil {
		return nil, fmt.Errorf("malformed b= tag: %w", err)
	}
	return sig, nil
}

// parseAS checks the tags of an AS (RFC 8617, Section 4.1.3) and returns its
// signature.
func parseAS(field string, params map[string]string) ([]byte, error) {
	if err := checkTagList(field); err != nil {
		return nil, err
	}
	if err := checkRequiredTags(params, "cv", "a", "b", "d", "s"); err != nil {
		return nil, err
	}
	// RFC 8617, Section 4.1.3: an h= tag in the AS must result in cv=fail.
	if _, ok := params["h"]; ok {
		return nil, fmt.Errorf("h= tag is not allowed")
	}
	if err := checkTimestamp(params); err != nil {
		return nil, err
	}
	signature, err := decodeBase64(params["b"])
	if err != nil {
		return nil, fmt.Errorf("malformed b= tag: %w", err)
	}
	return signature, nil
}

func checkRequiredTags(params map[string]string, tags ...string) error {
	for _, tag := range tags {
		if params[tag] == "" {
			return fmt.Errorf("missing required tag %s", tag)
		}
	}
	return nil
}

func checkTimestamp(params map[string]string) error {
	if s, ok := params["t"]; ok {
		if _, err := parseTimestamp(s); err != nil {
			return fmt.Errorf("malformed t= tag: %w", err)
		}
	}
	return nil
}

func parseTimestamp(s string) (time.Time, error) {
	sec, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(sec, 0), nil
}

// decodeBase64 decodes a base64 tag value, which may contain folding
// whitespace.
func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
}

type keyQuery struct {
	key *dkim.SignatureKey
	err error
}

type validator struct {
	h           dkim.Header
	dkimOptions dkim.VerifyOptions
	// keys caches public key lookups, since an ADMD typically uses the same
	// key for its AMS and AS.
	keys map[string]*keyQuery
	// bodyHashes holds the SHA-256 body hash per body canonicalization.
	bodyHashes map[dkim.Canonicalization][]byte
}

// hashBody computes the body hashes needed by the well-formed AMSs.
func (v *validator) hashBody(r io.Reader, signatures []*amsSignature) error {
	hashers := make(map[dkim.Canonicalization]*bodyHasher)
	var writers []io.Writer
	for _, sig := range signatures {
		if sig == nil || hashers[sig.bodyCan] != nil {
			continue
		}
		hasher := crypto.SHA256.New()
		wc, err := dkim.CanonicalizeBody(sig.bodyCan, hasher)
		if err != nil {
			return err
		}
		hashers[sig.bodyCan] = &bodyHasher{wc: wc, sum: hasher.Sum}
		writers = append(writers, wc)
	}

	if _, err := io.Copy(io.MultiWriter(writers...), r); err != nil {
		return err
	}
	v.bodyHashes = make(map[dkim.Canonicalization][]byte, len(hashers))
	for c, hasher := range hashers {
		if err := hasher.wc.Close(); err != nil {
			return err
		}
		v.bodyHashes[c] = hasher.sum(nil)
	}
	return nil
}

type bodyHasher struct {
	wc  io.WriteCloser
	sum func([]byte) []byte
}

func (v *validator) querySignatureKey(params map[string]string) (*dkim.SignatureKey, error) {
	cacheKey := strings.Join([]string{params["a"], params["d"], params["s"], params["q"]}, "\x00")
	query := v.keys[cacheKey]
	if query == nil {
		query = new(keyQuery)
		query.key, query.err = dkim.QuerySignatureKey(params, &v.dkimOptions)
		v.keys[cacheKey] = query
	}
	return query.key, query.err
}

func (v *validator) verifyAMS(set *arcSet, sig *amsSignature) error {
	if subtle.ConstantTimeCompare(v.bodyHashes[sig.bodyCan], sig.bodyHash) != 1 {
		return fmt.Errorf("body hash did not verify")
	}

	key, err := v.querySignatureKey(set.amsParams)
	if err != nil {
		return err
	}
	// Body hashes are only computed with SHA-256, the only hash algorithm
	// dkim.QuerySignatureKey accepts.
	if key.Hash() != crypto.SHA256 {
		return fmt.Errorf("unsupported hash algorithm")
	}

	hasher := key.Hash().New()
	if err := hashAMSHeaders(hasher, v.h, sig.headerKeys, sig.headerCan, dkim.RemoveSignature(set.ams)); err != nil {
		return err
	}
	return key.Verify(hasher.Sum(nil), sig.signature)
}

// verifyAS validates the AS of chain.sets[i], which covers all ARC sets up to
// and including its own.
func (v *validator) verifyAS(chain *arcChain, i int) error {
	set := chain.sets[i]
	signature, err := parseAS(set.as, set.asParams)
	if err != nil {
		return err
	}
	key, err := v.querySignatureKey(set.asParams)
	if err != nil {
		return err
	}

	hasher := key.Hash().New()
	if err := hashARCSeal(hasher, chain.sets[:i+1], set); err != nil {
		return err
	}
	return key.Verify(hasher.Sum(nil), signature)
}

// collectSets retrieves all ARC sets from the given headers
// and returns the Authenticated Received Chain.
func collectSets(h dkim.Header) (*arcChain, error) {
	instanceMap := make(map[int]*arcSet)
	arcFieldCount := 0
	for _, field := range h {
		name, value := dkim.ParseHeaderField(field)
		// Check if the field is an ARC header field.
		if !strings.EqualFold(name, arcAuthenticationResultsHeader) &&
			!strings.EqualFold(name, arcMessageSignatureHeader) &&
			!strings.EqualFold(name, arcSealHeader) {
			continue
		}
		arcFieldCount++

		// Extract the ARC header data needed to associate the field with a set.
		var instance int
		var params map[string]string
		var authservID string
		var authResults []authres.Result
		var err error
		if strings.EqualFold(name, arcAuthenticationResultsHeader) {
			var payload string
			instance, payload, err = splitAAR(value)
			if err == nil {
				// The authres payload is useful metadata, but RFC 8617, Section
				// 3.4 says its syntax does not affect ARC chain validity.
				identifier, results, parseErr := authres.Parse(payload)
				if parseErr == nil {
					authservID, authResults = identifier, results
				}
			}
		} else {
			var tagList string
			instance, tagList, err = splitInstanceTag(value)
			if err == nil {
				params, err = dkim.ParseHeaderParams(tagList)
			}
			if _, ok := params["i"]; err == nil && ok {
				err = fmt.Errorf("duplicate i= tag")
			}
		}
		if err != nil {
			return nil, fmt.Errorf("arc: malformed %s: %w", name, err)
		}

		set := instanceMap[instance]
		if set == nil {
			set = &arcSet{instance: instance}
			instanceMap[instance] = set
		}

		// Find duplicate headers in a single instance.
		// Each ARC set should contain the three header fields exactly once.
		switch {
		case strings.EqualFold(name, arcAuthenticationResultsHeader):
			if set.aar != "" {
				return nil, fmt.Errorf("arc: duplicate ARC-Authentication-Results for instance %d", instance)
			}
			set.aar = field
			set.authservID = authservID
			set.authResults = authResults
		case strings.EqualFold(name, arcMessageSignatureHeader):
			if set.ams != "" {
				return nil, fmt.Errorf("arc: duplicate ARC-Message-Signature for instance %d", instance)
			}
			set.ams = field
			set.amsParams = params
		case strings.EqualFold(name, arcSealHeader):
			if set.as != "" {
				return nil, fmt.Errorf("arc: duplicate ARC-Seal for instance %d", instance)
			}
			set.as = field
			set.asParams = params
		}
	}

	if arcFieldCount == 0 {
		return &arcChain{sets: []*arcSet{}}, nil
	}

	if len(instanceMap) > MaximumSets {
		return nil, fmt.Errorf("arc: too many ARC sets")
	}

	// Sort sets by their instance
	sets := make([]*arcSet, 0, len(instanceMap))
	for _, set := range instanceMap {
		sets = append(sets, set)
	}
	sort.Slice(sets, func(i, j int) bool { return sets[i].instance < sets[j].instance })
	return &arcChain{sets: sets}, nil
}
