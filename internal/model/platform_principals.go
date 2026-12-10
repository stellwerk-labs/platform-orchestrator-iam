package model

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// ServiceUserScope says where a service user belongs.
type ServiceUserScope string

const (
	// ServiceUserScopeOrganization is a service user of exactly one
	// organization, with roles only there.
	ServiceUserScopeOrganization ServiceUserScope = "organization"
	// ServiceUserScopePlatform is a platform principal: no organization, no
	// roles, and no IAM authority in any organization.
	ServiceUserScopePlatform ServiceUserScope = "platform"
)

// PlatformPrincipal is a service user with scope platform. A plugin workload
// principal has no static token and acts only through its workload binding; a
// static-token principal (the Data Plane admission checker) holds one token
// and is never bound.
type PlatformPrincipal struct {
	ID          uuid.UUID
	DisplayName string
	// GeneratedAt and GeneratedBy record the creation or the last token
	// regeneration.
	GeneratedAt time.Time
	GeneratedBy uuid.UUID
	// CurrentTokenExpiresAt and CurrentTokenSha256Hash describe the static
	// token; both are nil for a plugin workload principal. The hash is written,
	// never read back.
	CurrentTokenExpiresAt  *time.Time
	CurrentTokenSha256Hash []byte
	// WorkloadBindingID names the binding of a bound plugin workload principal.
	WorkloadBindingID *uuid.UUID
}

// HoldsStaticToken reports whether the principal authenticates with a static token.
func (p PlatformPrincipal) HoldsStaticToken() bool {
	return p.CurrentTokenExpiresAt != nil
}

const selectPlatformPrincipals = `
	SELECT sut.id, sut.display_name, sut.generated_at, sut.generated_by, sut.current_token_expires_at, b.id
	FROM service_user_tokens sut
	LEFT JOIN plugin_workload_bindings b ON b.service_user_id = sut.id
	WHERE sut.scope = 'platform'
`

func scanPlatformPrincipal(row rowScanner) (*PlatformPrincipal, error) {
	var principal PlatformPrincipal
	var expiresAt sql.NullTime
	var bindingID uuid.NullUUID
	if err := row.Scan(&principal.ID, &principal.DisplayName, &principal.GeneratedAt, &principal.GeneratedBy, &expiresAt, &bindingID); err != nil {
		return nil, err
	}
	if expiresAt.Valid {
		principal.CurrentTokenExpiresAt = &expiresAt.Time
	}
	if bindingID.Valid {
		principal.WorkloadBindingID = &bindingID.UUID
	}
	return &principal, nil
}

// CreatePlatformPrincipal inserts a platform principal. A principal without a
// token expiry and hash is a plugin workload principal.
func (d *databaser) CreatePlatformPrincipal(ctx context.Context, optionalTx Tx, principal PlatformPrincipal) (*PlatformPrincipal, error) {
	tx := d.txOrDb(optionalTx)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO service_user_tokens
			(id, scope, org_id, display_name, generated_at, generated_by, current_token_expires_at, current_token_sha256_hash)
		VALUES ($1, 'platform', NULL, $2, $3, $4, $5, $6)
	`, principal.ID, principal.DisplayName, principal.GeneratedAt, principal.GeneratedBy,
		principal.CurrentTokenExpiresAt, principal.CurrentTokenSha256Hash); err != nil {
		return nil, errors.Wrap(err, "failed to create platform principal")
	}
	return d.GetPlatformPrincipal(ctx, tx, principal.ID)
}

// GetPlatformPrincipal returns a platform principal. A service user of an
// organization is not found here.
func (d *databaser) GetPlatformPrincipal(ctx context.Context, optionalTx Tx, id uuid.UUID) (*PlatformPrincipal, error) {
	principal, err := scanPlatformPrincipal(d.txOrDb(optionalTx).QueryRowContext(ctx, selectPlatformPrincipals+`AND sut.id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, NewErrNotFound("platform principal not found")
	} else if err != nil {
		return nil, errors.Wrap(err, "failed to read platform principal")
	}
	return principal, nil
}

// ListPlatformPrincipals returns every platform principal, oldest first.
func (d *databaser) ListPlatformPrincipals(ctx context.Context, optionalTx Tx) ([]PlatformPrincipal, error) {
	rows, err := d.txOrDb(optionalTx).QueryContext(ctx, selectPlatformPrincipals+`ORDER BY sut.id`)
	if err != nil {
		return nil, errors.Wrap(err, "failed to list platform principals")
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			d.logger.Error("failed to close platform principal rows", zap.Error(closeErr))
		}
	}()
	principals := make([]PlatformPrincipal, 0)
	for rows.Next() {
		principal, err := scanPlatformPrincipal(rows)
		if err != nil {
			return nil, errors.Wrap(err, "failed to scan platform principal")
		}
		principals = append(principals, *principal)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(err, "failed to iterate platform principals")
	}
	return principals, nil
}

// RegeneratePlatformPrincipalToken replaces the static token of a static-token
// platform principal. A plugin workload principal never gains one: it is not
// found here.
func (d *databaser) RegeneratePlatformPrincipalToken(ctx context.Context, optionalTx Tx, principal PlatformPrincipal) (*PlatformPrincipal, error) {
	tx := d.txOrDb(optionalTx)
	result, err := tx.ExecContext(ctx, `
		UPDATE service_user_tokens
		SET generated_at = $2, generated_by = $3, current_token_expires_at = $4, current_token_sha256_hash = $5
		WHERE id = $1 AND scope = 'platform' AND current_token_sha256_hash IS NOT NULL
	`, principal.ID, principal.GeneratedAt, principal.GeneratedBy, principal.CurrentTokenExpiresAt, principal.CurrentTokenSha256Hash)
	if err != nil {
		return nil, errors.Wrap(err, "failed to regenerate platform principal token")
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return nil, NewErrNotFound("static-token platform principal not found")
	}
	return d.GetPlatformPrincipal(ctx, tx, principal.ID)
}

// DeploymentAdmissionPrincipalID is the platform principal that IAM provisions
// from DEPLOYMENT_ADMISSION_TOKEN_FILE: the identity Core names in
// DEPLOYMENT_ADMISSION_IDENTITY. It carries the service user sub-variant and a
// zero UUIDv7 timestamp, so userid.NewServiceUserTokenId, which every API
// create uses, never generates it.
var DeploymentAdmissionPrincipalID = uuid.MustParse("00000000-0000-7200-8000-000000000001")

// ProvisionOutcome says what ProvisionPlatformPrincipal changed.
type ProvisionOutcome string

const (
	ProvisionCreated   ProvisionOutcome = "created"
	ProvisionReplaced  ProvisionOutcome = "replaced"
	ProvisionUnchanged ProvisionOutcome = "unchanged"
)

// ProvisionPlatformPrincipal makes principal, a static-token platform
// principal with a caller-chosen ID, exist with exactly its token hash and
// expiry. An existing static-token platform principal with that ID is adopted:
// its token and generation are replaced. An organization service user or a
// plugin workload principal with that ID is refused, because adopting it
// would hand its roles or its binding to whoever holds the new token. The
// kind check does not look for a binding of a static-token principal: the API
// never creates one, so only a direct database write could. A token another
// service user holds is refused too: the gateway check would authenticate it
// as either of them.
//
// Concurrent calls with the same principal converge without errors: the insert
// waits for a competing insert and then does nothing, and the update
// re-evaluates its condition on the row a competing update committed, so one
// call creates or replaces and the others find the principal unchanged. Both
// rely on READ COMMITTED, so the transaction sets it rather than inheriting
// the database default: under REPEATABLE READ a replica fails with a
// serialization error instead.
func ProvisionPlatformPrincipal(ctx context.Context, db Databaser, principal PlatformPrincipal) (ProvisionOutcome, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	outcome, err := provisionPlatformPrincipal(ctx, tx, principal)
	if err != nil {
		return "", err
	}
	return outcome, tx.Commit()
}

func provisionPlatformPrincipal(ctx context.Context, tx Tx, principal PlatformPrincipal) (ProvisionOutcome, error) {
	var holder uuid.UUID
	err := tx.QueryRowContext(ctx, `
		SELECT id FROM service_user_tokens WHERE current_token_sha256_hash = $1 AND id <> $2 LIMIT 1
	`, principal.CurrentTokenSha256Hash, principal.ID).Scan(&holder)
	if err == nil {
		return "", errors.Errorf("service user %s already holds this token", holder)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", errors.Wrap(err, "failed to check the token for another holder")
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO service_user_tokens
			(id, scope, org_id, display_name, generated_at, generated_by, current_token_expires_at, current_token_sha256_hash)
		VALUES ($1, 'platform', NULL, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO NOTHING
	`, principal.ID, principal.DisplayName, principal.GeneratedAt, principal.GeneratedBy,
		principal.CurrentTokenExpiresAt, principal.CurrentTokenSha256Hash)
	if err != nil {
		return "", errors.Wrap(err, "failed to create platform principal")
	}
	if affected, _ := result.RowsAffected(); affected == 1 {
		return ProvisionCreated, nil
	}
	result, err = tx.ExecContext(ctx, `
		UPDATE service_user_tokens
		SET display_name = $2, generated_at = $3, generated_by = $4, current_token_expires_at = $5, current_token_sha256_hash = $6
		WHERE id = $1 AND scope = 'platform' AND current_token_sha256_hash IS NOT NULL
			AND (current_token_sha256_hash <> $6 OR current_token_expires_at <> $5)
	`, principal.ID, principal.DisplayName, principal.GeneratedAt, principal.GeneratedBy,
		principal.CurrentTokenExpiresAt, principal.CurrentTokenSha256Hash)
	if err != nil {
		return "", errors.Wrap(err, "failed to replace platform principal token")
	}
	if affected, _ := result.RowsAffected(); affected == 1 {
		return ProvisionReplaced, nil
	}
	var static bool
	if err := tx.QueryRowContext(ctx, `
		SELECT scope = 'platform' AND current_token_sha256_hash IS NOT NULL FROM service_user_tokens WHERE id = $1
	`, principal.ID).Scan(&static); err != nil {
		return "", errors.Wrap(err, "failed to read the existing service user")
	}
	if !static {
		return "", errors.Errorf("service user %s exists and is not a static-token platform principal", principal.ID)
	}
	return ProvisionUnchanged, nil
}

// DeletePlatformPrincipal deletes a platform principal together with its
// workload binding and every token issued for it.
func (d *databaser) DeletePlatformPrincipal(ctx context.Context, optionalTx Tx, id uuid.UUID) error {
	result, err := d.txOrDb(optionalTx).ExecContext(ctx, `DELETE FROM service_user_tokens WHERE id = $1 AND scope = 'platform'`, id)
	if err != nil {
		return errors.Wrap(err, "failed to delete platform principal")
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return NewErrNotFound("platform principal not found")
	}
	return nil
}
