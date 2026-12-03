package arc

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
)

func collectAuthenticationResults(headers dkim.Header, authservID string) ([]authres.Result, error) {
	var combined []authres.Result
	for _, field := range headers {
		name, value := dkim.ParseHeaderField(field)
		if !strings.EqualFold(name, authres.AuthenticationResultsHeader) {
			continue
		}

		identifier, results, err := authres.Parse(value)
		if !strings.EqualFold(identifier, authservID) {
			// Authentication-Results from another ADMD, or without an
			// authserv-id (RFC 8601, Section 2.2), are not local evidence
			// and therefore must not be copied into the new AAR.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("arc: malformed Authentication-Results: %w", err)
		}
		combined = append(combined, results...)
	}
	return combined, nil
}

func formatAAR(instance int, authservID string, results []authres.Result) string {
	payload := authres.Format(authservID, results)
	return arcAuthenticationResultsHeader + ": i=" + strconv.Itoa(instance) + "; " + payload + "\r\n"
}
