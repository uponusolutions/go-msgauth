// Package arc seals and verifies Authenticated Received Chains, as specified
// in RFC 8617.
//
// Use Verify to validate the ARC chain of a received message, and Seal or
// NewSealer to add a new ARC set when forwarding it.
package arc

import "github.com/emersion/go-msgauth/dkim"

// ChainValidation is the Chain Validation Status of an ARC chain, as
// determined by Verify and recorded by a sealer in the cv= tag.
type ChainValidation string

const (
	// ChainValidationNone indicates that the received message had no ARC chain.
	ChainValidationNone ChainValidation = "none"
	// ChainValidationFail indicates that validation of the received ARC chain
	// failed.
	ChainValidationFail ChainValidation = "fail"
	// ChainValidationPass indicates that validation of the received ARC chain
	// succeeded.
	ChainValidationPass ChainValidation = "pass"
)

const (
	arcAuthenticationResultsHeader = "ARC-Authentication-Results"
	arcMessageSignatureHeader      = "ARC-Message-Signature"
	arcSealHeader                  = "ARC-Seal"

	// MaximumSets is the largest ARC instance value permitted by RFC 8617.
	MaximumSets = 50
)

// isValidCanonicalization reports whether c is one of the canonicalization
// algorithms defined by DKIM, which ARC also uses for the AMS.
func isValidCanonicalization(c dkim.Canonicalization) bool {
	return c == dkim.CanonicalizationSimple || c == dkim.CanonicalizationRelaxed
}
