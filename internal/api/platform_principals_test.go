package api

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The expiry that means never stays encodable after a conversion to the
// easternmost time zone, so neither IAM nor Core fails to marshal it.
func TestDeploymentAdmissionTokenExpiryMarshalsInTheEasternmostTimeZone(t *testing.T) {
	_, err := deploymentAdmissionTokenExpiry.In(time.FixedZone("UTC+14", 14*60*60)).MarshalJSON()
	require.NoError(t, err)
}
