package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/stellwerk-labs/golib/hlogger"
	"go.uber.org/zap"

	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/model"
	sharedauthz "github.com/stellwerk-labs/platform-orchestrator-iam/shared/authz"
	"github.com/stellwerk-labs/platform-orchestrator-iam/shared/userid"
)

const serviceUsersMayNotIssuePlatformTokens = "service users may not issue static platform tokens"

const (
	deploymentAdmissionTokenFileSetting = "DEPLOYMENT_ADMISSION_TOKEN_FILE"
	// maxDeploymentAdmissionTokenFileBytes is the Data Plane's bound for the
	// same file, so a file one side accepts the other accepts too.
	maxDeploymentAdmissionTokenFileBytes      = 16 * 1024
	deploymentAdmissionPrincipalIsProvisioned = "the deployment admission principal is provisioned from " +
		deploymentAdmissionTokenFileSetting + "; replace the token in that file and restart IAM"
)

// deploymentAdmissionTokenExpiry means never: the token lives as long as the
// file holds it. The schema and HoldsStaticToken tie a static token to an
// expiry, so this is a date in the last year RFC 3339 represents, with enough
// headroom that a time zone conversion stays in that year.
var deploymentAdmissionTokenExpiry = time.Date(9999, time.January, 1, 0, 0, 0, 0, time.UTC)

// Platform principals belong to no organization and hold no role. Managing
// them is part of managing plugin identities, so every route requires the
// platform permission plugin_workload_binding_write. Issuing a static token
// additionally requires a user or IAM's internal system identity: like
// CreateServiceUser, a service user may not mint long-lived credentials.

func toAPIPlatformPrincipal(principal model.PlatformPrincipal) PlatformPrincipal {
	credential := PlatformPrincipalCredentialWorkload
	if principal.HoldsStaticToken() {
		credential = PlatformPrincipalCredentialStaticToken
	}
	return PlatformPrincipal{
		Id:                    principal.ID,
		DisplayName:           principal.DisplayName,
		Credential:            credential,
		GeneratedAt:           principal.GeneratedAt,
		GeneratedBy:           principal.GeneratedBy,
		CurrentTokenExpiresAt: principal.CurrentTokenExpiresAt,
		WorkloadBindingId:     principal.WorkloadBindingID,
	}
}

func toAPIPlatformPrincipalWithToken(principal model.PlatformPrincipal, token string) PlatformPrincipalWithToken {
	view := toAPIPlatformPrincipal(principal)
	return PlatformPrincipalWithToken{
		Id:                    view.Id,
		DisplayName:           view.DisplayName,
		Credential:            view.Credential,
		GeneratedAt:           view.GeneratedAt,
		GeneratedBy:           view.GeneratedBy,
		CurrentTokenExpiresAt: view.CurrentTokenExpiresAt,
		WorkloadBindingId:     view.WorkloadBindingId,
		Token:                 token,
	}
}

// ProvisionDeploymentAdmissionPrincipal makes the token in tokenFile the only
// token of model.DeploymentAdmissionPrincipalID, creating or adopting the
// principal. IAM calls it once at start when DEPLOYMENT_ADMISSION_TOKEN_FILE
// is set; rotating the token means changing the file and restarting IAM.
func ProvisionDeploymentAdmissionPrincipal(ctx context.Context, db model.Databaser, logger *zap.Logger, tokenFile string) error {
	hash, err := readDeploymentAdmissionToken(tokenFile)
	if err != nil {
		return fmt.Errorf("%s: %w", deploymentAdmissionTokenFileSetting, err)
	}
	operator, expiry := userid.InternalSystemUuid, deploymentAdmissionTokenExpiry
	principal := model.PlatformPrincipal{
		ID: model.DeploymentAdmissionPrincipalID, DisplayName: "Deployment admission",
		GeneratedAt: time.Now().UTC(), GeneratedBy: operator,
		CurrentTokenExpiresAt: &expiry, CurrentTokenSha256Hash: hash[:],
	}
	outcome, err := model.ProvisionPlatformPrincipal(ctx, db, principal)
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%s: gave up waiting for PostgreSQL to write the deployment admission principal; "+
			"another transaction may hold a lock on service_user_tokens: %w", deploymentAdmissionTokenFileSetting, ctx.Err())
	} else if err != nil {
		return fmt.Errorf("%s: %w", deploymentAdmissionTokenFileSetting, err)
	}
	logger = logger.With(zap.Stringer("platform_principal_id", principal.ID), zap.Stringer("operator", operator),
		zap.String("source", deploymentAdmissionTokenFileSetting))
	switch outcome {
	case model.ProvisionCreated:
		logger.Info("created static-token platform principal",
			zap.String("display_name", principal.DisplayName), zap.Timep("current_token_expires_at", principal.CurrentTokenExpiresAt))
	case model.ProvisionReplaced:
		logger.Info("regenerated platform principal token", zap.Timep("current_token_expires_at", principal.CurrentTokenExpiresAt))
	case model.ProvisionUnchanged:
		logger.Info("deployment admission principal is current")
	}
	return nil
}

// readDeploymentAdmissionToken returns the hash that the gateway check
// (InternalAuthenticate) computes for the token in name. It reads at most the
// Data Plane's bound and trims surrounding whitespace like the Data Plane,
// which sends the same file as its bearer token. It accepts only a token the
// check authenticates as a service user, with at least the length of an
// API-issued one; it cannot tell whether the bytes are random. Re-encoding
// the decoded bytes must reproduce the token: that rules out an empty file, a
// missing prefix, line breaks the decoder would skip and non-canonical
// padding. Errors never contain the token.
func readDeploymentAdmissionToken(name string) ([32]byte, error) {
	file, err := os.Open(name) // #nosec G304 -- operator-configured token path.
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, maxDeploymentAdmissionTokenFileBytes+1))
	if err != nil {
		return [32]byte{}, err
	}
	if len(content) > maxDeploymentAdmissionTokenFileBytes {
		return [32]byte{}, fmt.Errorf("%s is larger than %d bytes, the limit the Data Plane applies to the same file",
			name, maxDeploymentAdmissionTokenFileBytes)
	}
	token := strings.TrimSpace(string(content))
	raw, err := DecodeSessionToken(strings.TrimPrefix(token, ServiceUserTokenPrefix))
	if err != nil || EncodeServiceUserToken(raw) != token || len(raw) < ServiceUserTokenEntropyBytes {
		return [32]byte{}, fmt.Errorf("%s must hold one token: %s followed by padded base64url of at least %d bytes (%d characters)",
			name, ServiceUserTokenPrefix, ServiceUserTokenEntropyBytes, base64.URLEncoding.EncodedLen(ServiceUserTokenEntropyBytes))
	}
	_, hash := classifyToken(token)
	return hash, nil
}

// provisionedFromFile reports whether principal is the deployment admission
// principal this IAM provisions from its file, which the API must not change.
func (s *Server) provisionedFromFile(principal uuid.UUID) bool {
	return s.DeploymentAdmissionProvisioned && principal == model.DeploymentAdmissionPrincipalID
}

func (s *Server) ListPlatformPrincipals(ctx context.Context, _ ListPlatformPrincipalsRequestObject) (ListPlatformPrincipalsResponseObject, error) {
	if _, err := s.checkPlatformPermission(ctx, sharedauthz.PermissionPluginWorkloadBindingWrite); err != nil {
		return nil, err
	}
	principals, err := s.Database.ListPlatformPrincipals(ctx, nil)
	if err != nil {
		return nil, err
	}
	items := make([]PlatformPrincipal, len(principals))
	for index, principal := range principals {
		items[index] = toAPIPlatformPrincipal(principal)
	}
	return ListPlatformPrincipals200JSONResponse{Items: items}, nil
}

func (s *Server) GetPlatformPrincipal(ctx context.Context, request GetPlatformPrincipalRequestObject) (GetPlatformPrincipalResponseObject, error) {
	if _, err := s.checkPlatformPermission(ctx, sharedauthz.PermissionPluginWorkloadBindingWrite); err != nil {
		return nil, err
	}
	principal, err := s.Database.GetPlatformPrincipal(ctx, nil, request.PrincipalId)
	if notFound, ok := model.IsErrNotFound(err); ok {
		return GetPlatformPrincipal404JSONResponse{Generate404FromModelErr(notFound)}, nil
	} else if err != nil {
		return nil, err
	}
	return GetPlatformPrincipal200JSONResponse(toAPIPlatformPrincipal(*principal)), nil
}

// CreatePlatformPrincipal creates a static-token platform principal, such as
// the Data Plane admission checker.
func (s *Server) CreatePlatformPrincipal(ctx context.Context, request CreatePlatformPrincipalRequestObject) (CreatePlatformPrincipalResponseObject, error) {
	operator, err := s.checkPlatformPermission(ctx, sharedauthz.PermissionPluginWorkloadBindingWrite)
	if err != nil {
		return nil, err
	}
	if userid.IsServiceUser(operator) {
		return CreatePlatformPrincipal403JSONResponse{Generate403Response(serviceUsersMayNotIssuePlatformTokens)}, nil
	}
	if request.Body == nil {
		return CreatePlatformPrincipal400JSONResponse{Generate400Response("request body is required")}, nil
	}
	token := newStaticToken(request.Body.ExpiryInDays)
	principal, err := s.Database.CreatePlatformPrincipal(ctx, nil, model.PlatformPrincipal{
		ID: userid.NewServiceUserTokenId(), DisplayName: request.Body.DisplayName,
		GeneratedAt: token.generatedAt, GeneratedBy: operator,
		CurrentTokenExpiresAt: &token.expiresAt, CurrentTokenSha256Hash: token.sha256Hash,
	})
	if err != nil {
		return nil, err
	}
	s.platformPrincipalLogger(ctx, principal.ID, operator).Info("created static-token platform principal",
		zap.String("display_name", principal.DisplayName), zap.Timep("current_token_expires_at", principal.CurrentTokenExpiresAt))
	return CreatePlatformPrincipal201JSONResponse(toAPIPlatformPrincipalWithToken(*principal, token.value)), nil
}

// RegeneratePlatformPrincipal replaces the static token of a static-token
// platform principal. The previous token stops authenticating within the
// authentication cache TTL, like a regenerated service user token.
func (s *Server) RegeneratePlatformPrincipal(ctx context.Context, request RegeneratePlatformPrincipalRequestObject) (RegeneratePlatformPrincipalResponseObject, error) {
	operator, err := s.checkPlatformPermission(ctx, sharedauthz.PermissionPluginWorkloadBindingWrite)
	if err != nil {
		return nil, err
	}
	if s.provisionedFromFile(request.PrincipalId) {
		return RegeneratePlatformPrincipal409JSONResponse{Generate409Response(deploymentAdmissionPrincipalIsProvisioned)}, nil
	}
	if userid.IsServiceUser(operator) {
		return RegeneratePlatformPrincipal403JSONResponse{Generate403Response(serviceUsersMayNotIssuePlatformTokens)}, nil
	}
	if request.Body == nil {
		return RegeneratePlatformPrincipal400JSONResponse{Generate400Response("request body is required")}, nil
	}
	logger := s.platformPrincipalLogger(ctx, request.PrincipalId, operator)

	tx, err := s.Database.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			logger.Error("failed to rollback transaction", zap.Error(err))
		}
	}()
	principal, err := s.Database.GetPlatformPrincipal(ctx, tx, request.PrincipalId)
	if notFound, ok := model.IsErrNotFound(err); ok {
		return RegeneratePlatformPrincipal404JSONResponse{Generate404FromModelErr(notFound)}, nil
	} else if err != nil {
		return nil, err
	}
	if !principal.HoldsStaticToken() {
		return RegeneratePlatformPrincipal409JSONResponse{Generate409Response("a plugin workload principal has no static token")}, nil
	}
	token := newStaticToken(request.Body.ExpiryInDays)
	principal.GeneratedAt, principal.GeneratedBy = token.generatedAt, operator
	principal.CurrentTokenExpiresAt, principal.CurrentTokenSha256Hash = &token.expiresAt, token.sha256Hash
	principal, err = s.Database.RegeneratePlatformPrincipalToken(ctx, tx, *principal)
	if notFound, ok := model.IsErrNotFound(err); ok {
		return RegeneratePlatformPrincipal404JSONResponse{Generate404FromModelErr(notFound)}, nil
	} else if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	logger.Info("regenerated platform principal token", zap.Timep("current_token_expires_at", principal.CurrentTokenExpiresAt))
	return RegeneratePlatformPrincipal200JSONResponse(toAPIPlatformPrincipalWithToken(*principal, token.value)), nil
}

// DeletePlatformPrincipal deletes a platform principal with its workload
// binding and issued workload tokens.
func (s *Server) DeletePlatformPrincipal(ctx context.Context, request DeletePlatformPrincipalRequestObject) (DeletePlatformPrincipalResponseObject, error) {
	operator, err := s.checkPlatformPermission(ctx, sharedauthz.PermissionPluginWorkloadBindingWrite)
	if err != nil {
		return nil, err
	}
	if s.provisionedFromFile(request.PrincipalId) {
		return DeletePlatformPrincipal409JSONResponse{Generate409Response(deploymentAdmissionPrincipalIsProvisioned)}, nil
	}
	err = s.Database.DeletePlatformPrincipal(ctx, nil, request.PrincipalId)
	if notFound, ok := model.IsErrNotFound(err); ok {
		return DeletePlatformPrincipal404JSONResponse{Generate404FromModelErr(notFound)}, nil
	} else if err != nil {
		return nil, err
	}
	s.platformPrincipalLogger(ctx, request.PrincipalId, operator).Info("deleted platform principal")
	return DeletePlatformPrincipal204Response{}, nil
}

func (s *Server) platformPrincipalLogger(ctx context.Context, principal, operator uuid.UUID) *zap.Logger {
	ids, ctx := hlogger.EnsurePlatformOrchestratorIdsOnCtx(ctx)
	return hlogger.TraceScopedLoggerFromCtx(s.Logger, ctx).WithLazy(ids.AsLogField()).
		With(zap.Stringer("platform_principal_id", principal), zap.Stringer("operator", operator))
}
