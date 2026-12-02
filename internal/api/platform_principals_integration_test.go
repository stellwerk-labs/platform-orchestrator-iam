//go:build integration

package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stellwerk-labs/golib/hecho"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/model"
	sharedauthz "github.com/stellwerk-labs/platform-orchestrator-iam/shared/authz"
	"github.com/stellwerk-labs/platform-orchestrator-iam/shared/genclient"
	"github.com/stellwerk-labs/platform-orchestrator-iam/shared/userid"
)

// platformOperator adds a human holder of plugin_workload_binding_write.
func (f *workloadFixture) platformOperator(t *testing.T) uuid.UUID {
	t.Helper()
	operator := userid.NewHumanUserId()
	_, err := f.raw.ExecContext(f.ctx, `INSERT INTO users (id, display_name, created_at) VALUES ($1, 'Platform operator', now())`, operator)
	require.NoError(t, err)
	holders := f.server.PlatformPermissionHolders[sharedauthz.PermissionPluginWorkloadBindingWrite]
	f.server.PlatformPermissionHolders[sharedauthz.PermissionPluginWorkloadBindingWrite] = append(holders, operator)
	return operator
}

func (f *workloadFixture) createChecker(t *testing.T, operator uuid.UUID) PlatformPrincipalWithToken {
	t.Helper()
	response, err := f.server.CreatePlatformPrincipal(f.as(operator), CreatePlatformPrincipalRequestObject{
		Body: &PlatformPrincipalCreateBody{DisplayName: "Data Plane admission checker", ExpiryInDays: 365},
	})
	require.NoError(t, err)
	created, ok := response.(CreatePlatformPrincipal201JSONResponse)
	require.True(t, ok, "creation refused: %#v", response)
	return PlatformPrincipalWithToken(created)
}

// observeLogs records the server's log entries from now on.
func (f *workloadFixture) observeLogs() *observer.ObservedLogs {
	core, logs := observer.New(zap.InfoLevel)
	f.server.Logger = zap.New(core)
	return logs
}

// requireAudited asserts exactly one entry with message that names the
// operator and carries the given string fields.
func requireAudited(t *testing.T, logs *observer.ObservedLogs, message string, operator uuid.UUID, fields map[string]string) {
	t.Helper()
	entries := logs.FilterMessage(message).All()
	require.Len(t, entries, 1, message)
	context := entries[0].ContextMap()
	require.Equal(t, operator.String(), context["operator"], message)
	for key, value := range fields {
		require.Equal(t, value, context[key], "%s: %s", message, key)
	}
}

func (f *workloadFixture) regeneratePlatformPrincipal(t *testing.T, operator, principal uuid.UUID) RegeneratePlatformPrincipalResponseObject {
	t.Helper()
	response, err := f.server.RegeneratePlatformPrincipal(f.as(operator), RegeneratePlatformPrincipalRequestObject{
		PrincipalId: principal, Body: &ServiceUserRegenerateBody{ExpiryInDays: 30},
	})
	require.NoError(t, err)
	return response
}

// The Data Plane admission checker is one identity for every installation
// and organization: a static-token platform principal that belongs to no
// organization, holds no role and is managed only by platform operators.
func TestStaticTokenPlatformPrincipalAuthenticatesOutsideEveryOrganization(t *testing.T) {
	f := newWorkloadFixture(t)
	operator := f.platformOperator(t)

	// Only users or IAM's internal system identity issue static platform tokens.
	_, err := f.server.CreatePlatformPrincipal(f.as(f.admin), CreatePlatformPrincipalRequestObject{
		Body: &PlatformPrincipalCreateBody{DisplayName: "checker", ExpiryInDays: 30},
	})
	requireForbidden(t, err, "an organization admin holds no platform permission")
	refused, err := f.server.CreatePlatformPrincipal(f.as(f.operator), CreatePlatformPrincipalRequestObject{
		Body: &PlatformPrincipalCreateBody{DisplayName: "checker", ExpiryInDays: 30},
	})
	require.NoError(t, err)
	require.Equal(t, CreatePlatformPrincipal403JSONResponse{Generate403Response(serviceUsersMayNotIssuePlatformTokens)}, refused,
		"a service user holding the platform permission still cannot mint a long-lived credential")
	require.Zero(t, f.platformPrincipalCount(t))

	checker := f.createChecker(t, operator)
	require.Equal(t, PlatformPrincipalCredentialStaticToken, checker.Credential)
	require.Equal(t, operator, checker.GeneratedBy)
	require.NotNil(t, checker.CurrentTokenExpiresAt)
	require.WithinDuration(t, time.Now().Add(365*24*time.Hour), *checker.CurrentTokenExpiresAt, time.Minute)
	require.Nil(t, checker.WorkloadBindingId)
	require.True(t, strings.HasPrefix(checker.Token, ServiceUserTokenPrefix))
	require.True(t, userid.IsServiceUser(checker.Id))
	system := f.createChecker(t, userid.InternalSystemUuid)
	require.Equal(t, userid.InternalSystemUuid, system.GeneratedBy, "IAM's internal system identity may create one too")

	subject, ok := f.authenticate(t, checker.Token)
	require.True(t, ok)
	require.Equal(t, checker.Id, subject)
	require.True(t, f.active(t, checker.Id))
	organization := "organization:" + workloadOrg
	checks := []ResourcePermissionCheck{{Resource: organization, Permission: "member"}, {Resource: organization, Permission: "read"}}
	require.ElementsMatch(t, checks, f.authorize(t, checker.Id, checks...), "the checker has no authority in any organization")

	// It is no plugin workload identity.
	unbindable := f.rebindingBody(checker.Id)
	require.Equal(t, CreatePluginWorkloadBinding400JSONResponse{Generate400Response("a platform principal with a static token cannot be bound to a plugin workload")},
		f.createBinding(t, unbindable))

	// The organization's admin neither sees nor reaches it, and removing the
	// organization's access leaves it working.
	listed, err := f.server.ListServiceUsers(f.as(f.admin), ListServiceUsersRequestObject{OrgId: workloadOrg})
	require.NoError(t, err)
	for _, item := range listed.(ListServiceUsers200JSONResponse).Items {
		require.NotEqual(t, checker.Id, item.Id)
	}
	deleted, err := f.server.DeleteServiceUser(f.as(f.admin), DeleteServiceUserRequestObject{OrgId: workloadOrg, ServiceUserId: checker.Id})
	require.NoError(t, err)
	require.IsType(t, DeleteServiceUser404JSONResponse{}, deleted)
	require.IsType(t, RegenerateServiceUser404JSONResponse{}, f.regenerate(t, checker.Id))
	_, err = f.server.RegeneratePlatformPrincipal(f.as(f.admin), RegeneratePlatformPrincipalRequestObject{
		PrincipalId: checker.Id, Body: &ServiceUserRegenerateBody{ExpiryInDays: 30},
	})
	requireForbidden(t, err)
	require.Equal(t, RegeneratePlatformPrincipal403JSONResponse{Generate403Response(serviceUsersMayNotIssuePlatformTokens)},
		f.regeneratePlatformPrincipal(t, f.operator, checker.Id), "a service user cannot regenerate a static platform token")
	_, err = f.server.InternalRemoveAccessFromOrg(f.ctx, InternalRemoveAccessFromOrgRequestObject{OrgId: workloadOrg})
	require.NoError(t, err)
	subject, ok = f.authenticate(t, checker.Token)
	require.True(t, ok, "organization access removal never reaches a platform principal")
	require.Equal(t, checker.Id, subject)
	require.True(t, f.active(t, checker.Id))

	// Regeneration replaces the token.
	regenerated, ok := f.regeneratePlatformPrincipal(t, operator, checker.Id).(RegeneratePlatformPrincipal200JSONResponse)
	require.True(t, ok)
	require.Equal(t, checker.Id, regenerated.Id)
	require.NotEqual(t, checker.Token, regenerated.Token)
	require.WithinDuration(t, time.Now().Add(30*24*time.Hour), *regenerated.CurrentTokenExpiresAt, time.Minute)
	_, ok = f.authenticate(t, checker.Token)
	require.False(t, ok, "the previous token stops")
	subject, ok = f.authenticate(t, regenerated.Token)
	require.True(t, ok)
	require.Equal(t, checker.Id, subject)
	require.IsType(t, RegeneratePlatformPrincipal404JSONResponse{}, f.regeneratePlatformPrincipal(t, operator, userid.NewServiceUserTokenId()))
	require.IsType(t, RegeneratePlatformPrincipal404JSONResponse{}, f.regeneratePlatformPrincipal(t, operator, f.legacy),
		"an organization service user is not reachable through the platform routes")

	// Expiry stops it like any static token.
	_, err = f.raw.ExecContext(f.ctx, `UPDATE service_user_tokens SET generated_at = $2, current_token_expires_at = $3 WHERE id = $1`,
		checker.Id, time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(-time.Minute))
	require.NoError(t, err)
	_, ok = f.authenticate(t, regenerated.Token)
	require.False(t, ok)
	require.False(t, f.active(t, checker.Id))
}

// Every change to a platform identity is logged with the operator who made it.
func TestPlatformIdentityChangesAreAuditedWithTheOperator(t *testing.T) {
	f := newWorkloadFixture(t)
	operator := f.platformOperator(t)
	logs := f.observeLogs()

	binding := f.bind(t, f.bindingBody())
	requireAudited(t, logs, "created plugin workload binding", f.operator, map[string]string{
		"binding_id": binding.Id.String(), "service_user_id": binding.ServiceUserId.String(),
		"plugin_id": workloadPluginID, "installation_id": binding.InstallationId.String(),
	})
	_, err := f.server.DeletePluginWorkloadBinding(f.as(f.operator), DeletePluginWorkloadBindingRequestObject{BindingId: binding.Id})
	require.NoError(t, err)
	requireAudited(t, logs, "revoked plugin workload binding", f.operator, map[string]string{"binding_id": binding.Id.String()})

	checker := f.createChecker(t, operator)
	requireAudited(t, logs, "created static-token platform principal", operator, map[string]string{
		"platform_principal_id": checker.Id.String(), "display_name": checker.DisplayName,
	})
	require.IsType(t, RegeneratePlatformPrincipal200JSONResponse{}, f.regeneratePlatformPrincipal(t, operator, checker.Id))
	requireAudited(t, logs, "regenerated platform principal token", operator, map[string]string{"platform_principal_id": checker.Id.String()})
	_, err = f.server.DeletePlatformPrincipal(f.as(f.operator), DeletePlatformPrincipalRequestObject{PrincipalId: checker.Id})
	require.NoError(t, err)
	requireAudited(t, logs, "deleted platform principal", f.operator, map[string]string{"platform_principal_id": checker.Id.String()})
	for _, entry := range logs.All() {
		require.NotContains(t, entry.ContextMap(), "token", "a token never reaches the log")
	}
}

func TestPlatformPrincipalsAreListedAndDeletedByPlatformOperatorsOnly(t *testing.T) {
	f := newWorkloadFixture(t)
	operator := f.platformOperator(t)
	checker := f.createChecker(t, operator)
	binding := f.bind(t, f.bindingBody())
	workloadToken := f.exchangeToken(t)

	listed, err := f.server.ListPlatformPrincipals(f.as(f.operator), ListPlatformPrincipalsRequestObject{})
	require.NoError(t, err)
	items := listed.(ListPlatformPrincipals200JSONResponse).Items
	require.Len(t, items, 2, "organization service users are never platform principals")
	byID := map[uuid.UUID]PlatformPrincipal{}
	for _, item := range items {
		byID[item.Id] = item
	}
	require.Equal(t, PlatformPrincipalCredentialStaticToken, byID[checker.Id].Credential)
	workload := byID[binding.ServiceUserId]
	require.Equal(t, PlatformPrincipalCredentialWorkload, workload.Credential)
	require.Nil(t, workload.CurrentTokenExpiresAt)
	require.Equal(t, binding.Id, *workload.WorkloadBindingId)
	require.Equal(t, "progressive-rollouts", workload.DisplayName)
	require.Equal(t, f.operator, workload.GeneratedBy)

	read, err := f.server.GetPlatformPrincipal(f.as(f.operator), GetPlatformPrincipalRequestObject{PrincipalId: binding.ServiceUserId})
	require.NoError(t, err)
	require.Equal(t, GetPlatformPrincipal200JSONResponse(workload), read)
	missing, err := f.server.GetPlatformPrincipal(f.as(f.operator), GetPlatformPrincipalRequestObject{PrincipalId: f.legacy})
	require.NoError(t, err)
	require.IsType(t, GetPlatformPrincipal404JSONResponse{}, missing)
	_, err = f.server.ListPlatformPrincipals(f.as(f.admin), ListPlatformPrincipalsRequestObject{})
	requireForbidden(t, err)
	_, err = f.server.DeletePlatformPrincipal(f.as(f.admin), DeletePlatformPrincipalRequestObject{PrincipalId: checker.Id})
	requireForbidden(t, err)
	require.Equal(t, RegeneratePlatformPrincipal409JSONResponse{Generate409Response("a plugin workload principal has no static token")},
		f.regeneratePlatformPrincipal(t, operator, binding.ServiceUserId))

	// Deleting a workload principal revokes its binding and tokens at once.
	deleted, err := f.server.DeletePlatformPrincipal(f.as(f.operator), DeletePlatformPrincipalRequestObject{PrincipalId: binding.ServiceUserId})
	require.NoError(t, err)
	require.IsType(t, DeletePlatformPrincipal204Response{}, deleted)
	_, ok := f.authenticate(t, workloadToken)
	require.False(t, ok)
	require.IsType(t, ExchangePluginWorkloadToken400JSONResponse{}, f.exchange(t, f.validClaims()))
	gone, err := f.server.GetPluginWorkloadBinding(f.as(f.operator), GetPluginWorkloadBindingRequestObject{BindingId: binding.Id})
	require.NoError(t, err)
	require.IsType(t, GetPluginWorkloadBinding404JSONResponse{}, gone)

	// Deleting the checker stops its token; an organization service user is
	// not deletable here.
	deleted, err = f.server.DeletePlatformPrincipal(f.as(f.operator), DeletePlatformPrincipalRequestObject{PrincipalId: checker.Id})
	require.NoError(t, err)
	require.IsType(t, DeletePlatformPrincipal204Response{}, deleted)
	_, ok = f.authenticate(t, checker.Token)
	require.False(t, ok)
	for _, principal := range []uuid.UUID{checker.Id, f.legacy} {
		again, err := f.server.DeletePlatformPrincipal(f.as(f.operator), DeletePlatformPrincipalRequestObject{PrincipalId: principal})
		require.NoError(t, err)
		require.IsType(t, DeletePlatformPrincipal404JSONResponse{}, again)
	}
	require.True(t, f.active(t, f.legacy), "the organization service user is untouched")
	require.Zero(t, f.platformPrincipalCount(t))
}

// chartAdmissionToken returns a token as the Core chart generates it:
// printf "SU-%s" (randAlphaNum 64).
func chartAdmissionToken(t *testing.T) string {
	t.Helper()
	const alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	random := make([]byte, 64)
	_, err := rand.Read(random)
	require.NoError(t, err)
	for index, value := range random {
		random[index] = alphanumeric[int(value)%len(alphanumeric)]
	}
	return ServiceUserTokenPrefix + string(random)
}

// serviceUserToken encodes size random bytes as a service user token.
func serviceUserToken(t *testing.T, size int) string {
	t.Helper()
	random := make([]byte, size)
	_, err := rand.Read(random)
	require.NoError(t, err)
	return EncodeServiceUserToken(random)
}

func writeAdmissionTokenFile(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "deployment-admission-token")
	require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	return file
}

// provisionAdmission provisions as IAM's start does, with content in
// DEPLOYMENT_ADMISSION_TOKEN_FILE.
func (f *workloadFixture) provisionAdmission(t *testing.T, content string) error {
	t.Helper()
	err := ProvisionDeploymentAdmissionPrincipal(f.ctx, f.server.Database, f.server.Logger, writeAdmissionTokenFile(t, content))
	f.server.DeploymentAdmissionProvisioned = err == nil
	return err
}

// admissionPrincipal reads the principal as Core does before it admits.
func (f *workloadFixture) admissionPrincipal(t *testing.T) PlatformPrincipal {
	t.Helper()
	response, err := f.server.GetPlatformPrincipal(f.as(userid.InternalSystemUuid),
		GetPlatformPrincipalRequestObject{PrincipalId: model.DeploymentAdmissionPrincipalID})
	require.NoError(t, err)
	principal, ok := response.(GetPlatformPrincipal200JSONResponse)
	require.True(t, ok, "unexpected answer %#v", response)
	return PlatformPrincipal(principal)
}

// The chart's token, read the way the Data Plane reads it, provisions the
// reserved principal, which authenticates through the gateway check.
func TestProvisionedAdmissionPrincipalAuthenticatesThroughTheGatewayCheck(t *testing.T) {
	f := newWorkloadFixture(t)
	token := chartAdmissionToken(t)
	require.NoError(t, f.provisionAdmission(t, " "+token+"\n"))

	subject, ok := f.authenticate(t, token)
	require.True(t, ok)
	require.Equal(t, model.DeploymentAdmissionPrincipalID, subject)
}

// Core reads the principal over HTTP with the published client before it
// admits: a static token, no binding and an expiry that parses.
func TestProvisionedAdmissionPrincipalReadsAsCoreDecodesIt(t *testing.T) {
	f := newWorkloadFixture(t)
	require.NoError(t, f.provisionAdmission(t, chartAdmissionToken(t)))
	router, err := hecho.DefaultEchoServerWithValidation(&hecho.ValidatedServerConfig{
		AppName: "admission-read-test", Logger: zap.NewNop(), OpenAPIRawSchema: MustDecodeOpenApiSpec(), OpenAPISkipperFn: OpenApiValidatorSkipper,
	})
	require.NoError(t, err)
	f.server.MapRoutes(router)
	httpServer := httptest.NewServer(router)
	t.Cleanup(httpServer.Close)
	client, err := genclient.NewClientWithResponses(httpServer.URL, genclient.WithRequestEditorFn(func(_ context.Context, request *http.Request) error {
		request.Header.Set("From", userid.InternalSystemUuid.String())
		return nil
	}))
	require.NoError(t, err)

	response, err := client.GetPlatformPrincipalWithResponse(f.ctx, model.DeploymentAdmissionPrincipalID)
	require.NoError(t, err)
	require.NotNil(t, response.JSON200, string(response.Body))
	require.Equal(t, genclient.PlatformPrincipalCredentialStaticToken, response.JSON200.Credential)
	require.Nil(t, response.JSON200.WorkloadBindingId)
	require.NotNil(t, response.JSON200.CurrentTokenExpiresAt)
	require.True(t, deploymentAdmissionTokenExpiry.Equal(*response.JSON200.CurrentTokenExpiresAt))
}

// Only the file's exact token authenticates.
func TestProvisionedAdmissionPrincipalRejectsAnyOtherToken(t *testing.T) {
	f := newWorkloadFixture(t)
	token := chartAdmissionToken(t)
	require.NoError(t, f.provisionAdmission(t, token))

	last := "A"
	if strings.HasSuffix(token, last) {
		last = "B"
	}
	_, ok := f.authenticate(t, token[:len(token)-1]+last)
	require.False(t, ok, "a token differing in its last character")
	_, ok = f.authenticate(t, strings.TrimPrefix(token, ServiceUserTokenPrefix))
	require.False(t, ok, "the payload without its prefix is a session token")
}

// Restarted without the setting, IAM leaves the principal to the API, which
// retires it: regenerate replaces the file's token and delete stops it.
func TestUnsetAdmissionTokenFileLeavesThePrincipalToTheAPI(t *testing.T) {
	f := newWorkloadFixture(t)
	operator := f.platformOperator(t)
	token := chartAdmissionToken(t)
	require.NoError(t, f.provisionAdmission(t, token))
	f.server.DeploymentAdmissionProvisioned = false

	regenerated, ok := f.regeneratePlatformPrincipal(t, operator, model.DeploymentAdmissionPrincipalID).(RegeneratePlatformPrincipal200JSONResponse)
	require.True(t, ok)
	_, ok = f.authenticate(t, token)
	require.False(t, ok, "the file's token stops")
	deleted, err := f.server.DeletePlatformPrincipal(f.as(operator),
		DeletePlatformPrincipalRequestObject{PrincipalId: model.DeploymentAdmissionPrincipalID})
	require.NoError(t, err)
	require.IsType(t, DeletePlatformPrincipal204Response{}, deleted)
	_, ok = f.authenticate(t, regenerated.Token)
	require.False(t, ok, "the regenerated token stops")
}

// A token another service user already holds, such as the Data Plane's
// earlier API-issued one, stops IAM: the gateway check would authenticate it
// as either principal.
func TestAdmissionTokenHeldByAnotherServiceUserRefusesStart(t *testing.T) {
	f := newWorkloadFixture(t)
	checker := f.createChecker(t, f.platformOperator(t))
	err := f.provisionAdmission(t, checker.Token)
	require.ErrorContains(t, err, fmt.Sprintf("service user %s already holds this token", checker.Id))

	require.Equal(t, 1, f.platformPrincipalCount(t))
	subject, ok := f.authenticate(t, checker.Token)
	require.True(t, ok)
	require.Equal(t, checker.Id, subject)
}

// Restarting with a new token in the file replaces the old one, recorded like
// an API regeneration by IAM's internal system identity.
func TestAdmissionTokenFileReplacementInvalidatesTheOldToken(t *testing.T) {
	f := newWorkloadFixture(t)
	old, replacement := chartAdmissionToken(t), chartAdmissionToken(t)
	require.NoError(t, f.provisionAdmission(t, old))
	logs := f.observeLogs()
	require.NoError(t, f.provisionAdmission(t, replacement))

	_, ok := f.authenticate(t, old)
	require.False(t, ok)
	subject, ok := f.authenticate(t, replacement)
	require.True(t, ok)
	require.Equal(t, model.DeploymentAdmissionPrincipalID, subject)
	requireAudited(t, logs, "regenerated platform principal token", userid.InternalSystemUuid, map[string]string{
		"platform_principal_id": model.DeploymentAdmissionPrincipalID.String(), "source": deploymentAdmissionTokenFileSetting,
	})
	require.Equal(t, 1, f.platformPrincipalCount(t))
}

// A missing, empty, malformed or short token stops IAM before it writes
// anything. The rule matches what the gateway check authenticates and the
// entropy of an API-issued token.
func TestWeakAdmissionTokenRefusesStart(t *testing.T) {
	f := newWorkloadFixture(t)
	token := chartAdmissionToken(t)
	payload := strings.TrimPrefix(token, ServiceUserTokenPrefix)
	for name, content := range map[string]string{
		"empty":               "",
		"only whitespace":     " \n\t",
		"no prefix":           payload,
		"two tokens":          token + " " + chartAdmissionToken(t),
		"interior line break": token[:20] + "\n" + token[20:],
		"unpadded":            ServiceUserTokenPrefix + payload[:43],
	} {
		t.Run(name, func(t *testing.T) {
			err := f.provisionAdmission(t, content)
			require.ErrorContains(t, err, deploymentAdmissionTokenFileSetting+": ")
			require.ErrorContains(t, err, "must hold one token: SU- followed by padded base64url of at least 33 bytes (44 characters)")
		})
	}
	missing := filepath.Join(t.TempDir(), "missing")
	require.ErrorIs(t, ProvisionDeploymentAdmissionPrincipal(f.ctx, f.server.Database, f.server.Logger, missing), os.ErrNotExist)
	require.Zero(t, f.platformPrincipalCount(t))
}

// The length bound is exactly an API-issued token's: 33 bytes pass, 32 do not.
func TestAdmissionTokenLengthBoundary(t *testing.T) {
	f := newWorkloadFixture(t)
	require.ErrorContains(t, f.provisionAdmission(t, serviceUserToken(t, ServiceUserTokenEntropyBytes-1)), "at least 33 bytes")

	token := serviceUserToken(t, ServiceUserTokenEntropyBytes)
	require.NoError(t, f.provisionAdmission(t, token))
	subject, ok := f.authenticate(t, token)
	require.True(t, ok)
	require.Equal(t, model.DeploymentAdmissionPrincipalID, subject)
}

// The file size bound is the Data Plane's: 16 KiB pass, one byte more does
// not, so both sides accept the same files.
func TestAdmissionTokenFileSizeBoundary(t *testing.T) {
	f := newWorkloadFixture(t)
	token := chartAdmissionToken(t)
	largest := token + strings.Repeat("\n", 16*1024-len(token))

	require.NoError(t, f.provisionAdmission(t, largest))
	require.ErrorContains(t, f.provisionAdmission(t, largest+"\n"), "is larger than 16384 bytes")
}

// A lock held elsewhere does not hang start-up: provisioning gives up at its
// deadline and says what it waited for.
func TestAdmissionProvisioningGivesUpOnAHeldLock(t *testing.T) {
	f := newWorkloadFixture(t)
	lock, err := f.raw.BeginTx(f.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = lock.Rollback() }()
	_, err = lock.ExecContext(f.ctx, `LOCK TABLE service_user_tokens IN SHARE ROW EXCLUSIVE MODE`)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(f.ctx, 200*time.Millisecond)
	defer cancel()

	err = ProvisionDeploymentAdmissionPrincipal(ctx, f.server.Database, f.server.Logger, writeAdmissionTokenFile(t, chartAdmissionToken(t)))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "gave up waiting for PostgreSQL to write the deployment admission principal; "+
		"another transaction may hold a lock on service_user_tokens")
}

// While IAM provisions the principal, the API can neither replace nor delete
// its token: the file stays the only source.
func TestProvisionedAdmissionPrincipalRefusesRegenerateAndDelete(t *testing.T) {
	f := newWorkloadFixture(t)
	operator := f.platformOperator(t)
	token := chartAdmissionToken(t)
	require.NoError(t, f.provisionAdmission(t, token))

	_, err := f.server.DeletePlatformPrincipal(f.as(f.admin), DeletePlatformPrincipalRequestObject{PrincipalId: model.DeploymentAdmissionPrincipalID})
	requireForbidden(t, err, "the permission check comes first")
	conflict := Generate409Response(deploymentAdmissionPrincipalIsProvisioned)
	require.Equal(t, RegeneratePlatformPrincipal409JSONResponse{conflict},
		f.regeneratePlatformPrincipal(t, operator, model.DeploymentAdmissionPrincipalID))
	deleted, err := f.server.DeletePlatformPrincipal(f.as(operator),
		DeletePlatformPrincipalRequestObject{PrincipalId: model.DeploymentAdmissionPrincipalID})
	require.NoError(t, err)
	require.Equal(t, DeletePlatformPrincipal409JSONResponse{conflict}, deleted)
	subject, ok := f.authenticate(t, token)
	require.True(t, ok)
	require.Equal(t, model.DeploymentAdmissionPrincipalID, subject)
}

// A static-token platform principal that already holds the reserved UUID,
// stored as the API stores one, is adopted: the file's token replaces its
// API token.
func TestAdmissionTokenFileAdoptsAnExistingStaticTokenPrincipal(t *testing.T) {
	f := newWorkloadFixture(t)
	apiToken := newStaticToken(365)
	_, err := f.server.Database.CreatePlatformPrincipal(f.ctx, nil, model.PlatformPrincipal{
		ID: model.DeploymentAdmissionPrincipalID, DisplayName: "Data Plane admission checker",
		GeneratedAt: apiToken.generatedAt, GeneratedBy: f.platformOperator(t),
		CurrentTokenExpiresAt: &apiToken.expiresAt, CurrentTokenSha256Hash: apiToken.sha256Hash,
	})
	require.NoError(t, err)
	token := chartAdmissionToken(t)
	require.NoError(t, f.provisionAdmission(t, token))

	_, ok := f.authenticate(t, apiToken.value)
	require.False(t, ok)
	subject, ok := f.authenticate(t, token)
	require.True(t, ok)
	require.Equal(t, model.DeploymentAdmissionPrincipalID, subject)
	adopted := f.admissionPrincipal(t)
	require.Equal(t, "Deployment admission", adopted.DisplayName)
	require.Equal(t, userid.InternalSystemUuid, adopted.GeneratedBy)
	require.Equal(t, deploymentAdmissionTokenExpiry, adopted.CurrentTokenExpiresAt.UTC())
}

// Any other service user with the reserved UUID stops IAM and stays as it
// was: adopting it would hand its roles or its workload binding to the
// file's holder.
func TestAdmissionTokenFileRefusesAnyOtherServiceUserWithTheUUID(t *testing.T) {
	t.Run("organization service user", func(t *testing.T) {
		f := newWorkloadFixture(t)
		existing := newStaticToken(30)
		_, err := f.raw.ExecContext(f.ctx, `INSERT INTO service_user_tokens
			(id, org_id, display_name, generated_at, generated_by, current_token_expires_at, current_token_sha256_hash)
			VALUES ($1, $2, 'Organization robot', $3, $4, $5, $6)`,
			model.DeploymentAdmissionPrincipalID, workloadOrg, existing.generatedAt, userid.InternalSystemUuid, existing.expiresAt, existing.sha256Hash)
		require.NoError(t, err)
		token := chartAdmissionToken(t)
		require.ErrorContains(t, f.provisionAdmission(t, token), "is not a static-token platform principal")

		_, ok := f.authenticate(t, token)
		require.False(t, ok)
		subject, ok := f.authenticate(t, existing.value)
		require.True(t, ok, "its own token still authenticates")
		require.Equal(t, model.DeploymentAdmissionPrincipalID, subject)
	})
	t.Run("plugin workload principal", func(t *testing.T) {
		f := newWorkloadFixture(t)
		_, err := f.server.Database.CreatePlatformPrincipal(f.ctx, nil, model.PlatformPrincipal{
			ID: model.DeploymentAdmissionPrincipalID, DisplayName: "progressive-rollouts", GeneratedAt: time.Now().UTC(), GeneratedBy: f.operator,
		})
		require.NoError(t, err)
		token := chartAdmissionToken(t)
		require.ErrorContains(t, f.provisionAdmission(t, token), "is not a static-token platform principal")

		_, ok := f.authenticate(t, token)
		require.False(t, ok)
		require.Equal(t, PlatformPrincipalCredentialWorkload, f.admissionPrincipal(t).Credential)
	})
}

// Replicas starting at once converge without errors: one creates the
// principal, or with a new file replaces its token, and the others find it
// current.
func TestConcurrentAdmissionProvisioningConverges(t *testing.T) {
	const replicas = 8
	f := newWorkloadFixture(t)
	logs := f.observeLogs()
	startReplicas := func(token string) {
		file := writeAdmissionTokenFile(t, token)
		// The gate holds every replica at its write until all of them wait,
		// so they race instead of starting one after another.
		gate, err := f.raw.BeginTx(f.ctx, nil)
		require.NoError(t, err)
		defer func() { _ = gate.Rollback() }()
		_, err = gate.ExecContext(f.ctx, `LOCK TABLE service_user_tokens IN SHARE ROW EXCLUSIVE MODE`)
		require.NoError(t, err)
		errs := make(chan error, replicas)
		var started sync.WaitGroup
		for range replicas {
			started.Go(func() { errs <- ProvisionDeploymentAdmissionPrincipal(f.ctx, f.server.Database, f.server.Logger, file) })
		}
		require.Eventually(t, func() bool {
			var waiting int
			err := f.raw.QueryRowContext(f.ctx, `SELECT count(*) FROM pg_locks WHERE relation = 'service_user_tokens'::regclass AND NOT granted`).Scan(&waiting)
			return err == nil && waiting == replicas
		}, 10*time.Second, 10*time.Millisecond)
		require.NoError(t, gate.Commit())
		started.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
	}
	audited := map[string]string{"platform_principal_id": model.DeploymentAdmissionPrincipalID.String()}

	startReplicas(chartAdmissionToken(t))
	requireAudited(t, logs, "created static-token platform principal", userid.InternalSystemUuid, audited)
	require.Empty(t, logs.FilterMessage("regenerated platform principal token").All())

	startReplicas(chartAdmissionToken(t))
	requireAudited(t, logs, "regenerated platform principal token", userid.InternalSystemUuid, audited)
}

// leakForms returns every 16-character window of a token's payload and of its
// decoded bytes, raw and in hex, so a partial or re-encoded leak is found too.
func leakForms(t *testing.T, token string) []string {
	t.Helper()
	payload := strings.TrimPrefix(token, ServiceUserTokenPrefix)
	raw, err := DecodeSessionToken(payload)
	require.NoError(t, err)
	var forms []string
	for _, encoded := range []string{payload, string(raw), hex.EncodeToString(raw)} {
		for start := 0; start+16 <= len(encoded); start++ {
			forms = append(forms, encoded[start:start+16])
		}
	}
	return forms
}

// The token reaches no log entry at any level, no error and no stored
// column, whole, in part or re-encoded: IAM keeps only its hash, like an
// API-issued token.
func TestAdmissionTokenNeverReachesLogsErrorsOrStorage(t *testing.T) {
	f := newWorkloadFixture(t)
	core, logs := observer.New(zap.DebugLevel)
	f.server.Logger = zap.New(core)
	token, replacement := chartAdmissionToken(t), chartAdmissionToken(t)
	payload := strings.TrimPrefix(token, ServiceUserTokenPrefix)

	require.NoError(t, f.provisionAdmission(t, token))
	require.NoError(t, f.provisionAdmission(t, token))
	require.NoError(t, f.provisionAdmission(t, replacement))
	_, ok := f.authenticate(t, replacement)
	require.True(t, ok)
	var texts []string
	for _, content := range []string{payload, token + " " + replacement, token[:40]} {
		err := f.provisionAdmission(t, content)
		require.Error(t, err)
		texts = append(texts, err.Error())
	}
	var stored string
	require.NoError(t, f.raw.QueryRowContext(f.ctx, `SELECT row_to_json(sut)::text FROM service_user_tokens sut WHERE id = $1`,
		model.DeploymentAdmissionPrincipalID).Scan(&stored))
	texts = append(texts, stored)
	require.NotEmpty(t, logs.All())
	for _, entry := range logs.All() {
		texts = append(texts, entry.Message+" "+fmt.Sprint(entry.ContextMap()))
	}
	forms := append(leakForms(t, token), leakForms(t, replacement)...)
	for _, text := range texts {
		for _, form := range forms {
			require.NotContains(t, text, form)
		}
	}
}
