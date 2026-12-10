package model

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/stellwerk-labs/platform-orchestrator-iam/shared/userid"
)

// The reserved UUID is a service user ID, which Core requires of
// DEPLOYMENT_ADMISSION_IDENTITY, with a zero UUIDv7 timestamp, so the
// generator of every API-created principal never produces it.
func TestDeploymentAdmissionPrincipalIDIsAReservedServiceUserID(t *testing.T) {
	require.True(t, userid.IsServiceUser(DeploymentAdmissionPrincipalID))
	require.Equal(t, make([]byte, 6), DeploymentAdmissionPrincipalID[:6], "zero UUIDv7 timestamp")
}
