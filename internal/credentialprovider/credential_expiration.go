package credentialprovider

import (
	"math"
	"time"

	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// credentialExpiration selects the earliest supplied deadline; invalid fields fail closed.
func credentialExpiration(parent, token map[string]interface{}) (time.Time, error) {
	var expiration time.Time
	hasExpiration := false
	if value, ok := parent["accessCredentialExpiresAt"]; ok {
		seconds, valid := value.(float64) // encoding/json numbers
		// RFC3339 years 0001–9999; these integer seconds are exact in float64.
		if !valid || seconds != math.Trunc(seconds) || seconds < -62135596800 || seconds > 253402300799 {
			return time.Time{}, sdkerrors.NewCredentialError(constants.ParseError, "invalid accessCredentialExpiresAt", nil)
		}
		expiration = time.Unix(int64(seconds), 0)
		hasExpiration = true
	}
	if value, ok := token[constants.PAMExpiration]; ok {
		text, valid := value.(string)
		if !valid {
			return time.Time{}, sdkerrors.NewCredentialError(constants.ParseError, "invalid expiration", nil)
		}
		parsed, err := parseUTCDate(text)
		if err != nil {
			return time.Time{}, sdkerrors.NewCredentialError(constants.ParseError, "invalid expiration", nil)
		}
		if !hasExpiration || parsed.Before(expiration) {
			expiration = parsed
		}
		hasExpiration = true
	}
	if !hasExpiration {
		return time.Time{}, sdkerrors.NewCredentialError(constants.ParseError, "PAM response has no expiration", nil)
	}
	return expiration, nil
}
