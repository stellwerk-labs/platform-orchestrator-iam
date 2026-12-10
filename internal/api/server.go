package api

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	echomiddleware "github.com/labstack/echo/v4/middleware"
	strictecho "github.com/oapi-codegen/runtime/strictmiddleware/echo"
	"go.uber.org/zap"

	cpclient "github.com/stellwerk-labs/platform-orchestrator-cp/shared/genclient"

	"github.com/stellwerk-labs/golib/hecho"
	"github.com/stellwerk-labs/golib/hmessaging"

	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/adminapi"
	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/api/identity"
	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/api/middleware"
	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/authorization"
	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/emailprovider"
	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/model"
	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/plugincapabilities"
	"github.com/stellwerk-labs/platform-orchestrator-iam/internal/ssoprovider"
)

//go:generate go tool oapi-codegen --config=oapi-codegen.cfg.yaml --exclude-tags not-implemented ../../openapi/spec.yaml

type Server struct {
	Database model.Databaser
	Logger   *zap.Logger
	CpClient cpclient.ClientWithResponsesInterface

	BrowserSessionIdleTimeout time.Duration
	CLISessionTokenTTL        time.Duration
	SessionTokenCookieDomain  string
	UserIdentityProviders     map[model.UserIdentityProvider]identity.Provider
	TokenByHashCache          *GetTokenByHashCache

	UiHostUrl string
	// ApiHostUrl is the externally reachable base URL of this API. When set,
	// absolute URLs in responses (SCIM meta.location) are built from it instead
	// of the client-controlled Host header. Optional; see scimResourceLocation
	// for the fallback.
	ApiHostUrl         string
	EmailProvider      emailprovider.Provider
	SsoProvider        ssoprovider.Provider
	SsoCallbackUrlPath string
	SsoStateSecret     string

	Authorizer         authorization.Authorizer
	Publisher          hmessaging.Publisher
	PluginCapabilities PluginCapabilityRegistry

	// PluginWorkloadExchange is the v1alpha workload token exchange; nil disables it.
	PluginWorkloadExchange *PluginWorkloadExchange
	// PluginWorkloadStaticTokens enables the transitional v1alpha adapter that
	// keeps static tokens usable for workload-bound service users.
	PluginWorkloadStaticTokens bool
	// PlatformPermissionHolders lists, per platform-level permission, the
	// principals that hold it. Organization roles never grant these.
	PlatformPermissionHolders map[string][]uuid.UUID

	SuperUserTokenHash []byte

	// DeploymentAdmissionProvisioned marks that IAM provisioned
	// model.DeploymentAdmissionPrincipalID from DEPLOYMENT_ADMISSION_TOKEN_FILE
	// at start, so the API must not regenerate or delete it.
	DeploymentAdmissionProvisioned bool
}

type PluginCapabilityRegistry interface {
	Replace(ctx context.Context, orgID, pluginID string, definitions []plugincapabilities.Definition) error
}

func (s *Server) MapRoutes(e *echo.Echo) {
	apiHandler := NewStrictHandler(s, []StrictMiddlewareFunc{
		adaptStrictMiddleware(hecho.OperationIdCollectorMiddleware),
		adaptStrictMiddleware(hecho.BuildContextTimeoutMiddlewareWithDuration(time.Second * 30)),
		adaptStrictMiddleware(hecho.AuthMiddleware("userIdHeader.Scopes")),
		adaptStrictMiddleware(middleware.NewAuthAsserter(regexp.MustCompile(`^(Internal.*|RegisterUser|LoginSession|LogoutSession|TemporaryLogin|Logout)$`))),
	})
	RegisterHandlers(e, apiHandler)
	e.GET("/platform-settings/sessions", s.getInstallationSessionPolicy, echomiddleware.ContextTimeout(30*time.Second))
	e.PUT("/platform-settings/sessions", s.putInstallationSessionPolicy, echomiddleware.ContextTimeout(30*time.Second))
	e.GET("/auth/session", s.browserSessionStatus)
	e.POST("/auth/session/activity", s.browserSessionActivity)
	adminapi.RegisterHandlers(e, adminapi.NewStrictHandler(s, nil))

	buildInfo, _ := debug.ReadBuildInfo()
	e.GET("/alive", func(c echo.Context) error {
		return c.String(200, fmt.Sprintf("%s %s", buildInfo.Main.Path, buildInfo.Main.Version))
	})
	e.GET("/health", func(c echo.Context) error {
		return c.JSON(200, map[string]string{
			"app":     buildInfo.Main.Path,
			"version": buildInfo.Main.Version,
			"status":  "OK",
		})
	})

	// Internal wildcard auth handlers. We MUST still have this handler so that we can skip authN for login and device
	// paths.
	e.Any("/internal/authenticate/*", s.buildInternalAuthenticateWildcard(apiHandler))

	// SCIM 2.0 routes are registered manually (not via oapi-codegen) because SCIM
	// wire format conflicts with our OpenAPI codegen conventions.
	s.registerScimRoutes(e)
}

// oapi-codegen v2.8 owns the strict middleware function type instead of
// aliasing the runtime package's otherwise identical type. Keep the shared
// hecho middleware reusable without baking generated API types into golib.
func adaptStrictMiddleware(middleware strictecho.StrictEchoMiddlewareFunc) StrictMiddlewareFunc {
	return func(next StrictHandlerFunc, operationID string) StrictHandlerFunc {
		adapted := middleware(strictecho.StrictEchoHandlerFunc(next), operationID)
		return StrictHandlerFunc(adapted)
	}
}

func OpenApiValidatorSkipper(c echo.Context) bool {
	return hecho.DefaultOAIValidationSkipper(c) ||
		c.Path() == "/internal/authenticate/*" ||
		c.Path() == "/platform-settings/sessions" ||
		c.Path() == "/auth/session" || c.Path() == "/auth/session/activity" ||
		strings.HasPrefix(c.Path(), "/scim/v2")
}

// StrictServerInterface is the interface that your Server implementation should generate methods for.
// This line should fail if you're missing some methods. If you want to add methods to the specification, without
// implementing them, consider tagging them with the "not-implemented" tag.
var _ StrictServerInterface = (*Server)(nil)

type authorizationPolicyReloader interface {
	ReloadPolicy() error
}

func (s *Server) reloadAuthorizationPolicy() error {
	if reloader, ok := s.Authorizer.(authorizationPolicyReloader); ok {
		if err := reloader.ReloadPolicy(); err != nil {
			return fmt.Errorf("failed to reload authorization policy: %w", err)
		}
	}
	return nil
}

type authorizationPolicyReloadScheduler interface {
	ScheduleReloadPolicy()
}

// scheduleAuthorizationPolicyReload coalesces policy reloads for mutations that
// only GRANT access: the user simply gains access a moment later, so a burst of
// provisioning calls (an IDP sync) collapses into a handful of reloads instead
// of one per user. Mutations that can REVOKE access must keep calling
// reloadAuthorizationPolicy synchronously — a delayed reload there means the
// revoked access keeps working out of the cached policy.
//
// Falls back to the synchronous reload when the authorizer does not support
// scheduling; a reload is never silently skipped.
func (s *Server) scheduleAuthorizationPolicyReload() error {
	if scheduler, ok := s.Authorizer.(authorizationPolicyReloadScheduler); ok {
		scheduler.ScheduleReloadPolicy()
		return nil
	}
	return s.reloadAuthorizationPolicy()
}

// MustDecodeOpenApiSpec returns the value from decodeSpec via the cached value in rawSpec and panics if there was an error.
func MustDecodeOpenApiSpec() []byte {
	raw, err := rawSpec()
	if err != nil {
		panic(err)
	}
	var main map[string]json.RawMessage
	if err := json.Unmarshal(raw, &main); err != nil {
		panic(err)
	}
	optional, err := adminapi.GetSpec()
	if err != nil {
		panic(err)
	}
	optionalRaw, err := json.Marshal(optional)
	if err != nil {
		panic(err)
	}
	var extension map[string]json.RawMessage
	if err := json.Unmarshal(optionalRaw, &extension); err != nil {
		panic(err)
	}
	for _, section := range []string{"paths", "components"} {
		if len(extension[section]) == 0 {
			continue
		}
		var current, additions map[string]json.RawMessage
		if err := json.Unmarshal(main[section], &current); err != nil {
			panic(err)
		}
		if err := json.Unmarshal(extension[section], &additions); err != nil {
			panic(err)
		}
		for key, value := range additions {
			if section == "components" && current[key] != nil {
				var entries, extra map[string]json.RawMessage
				_ = json.Unmarshal(current[key], &entries)
				_ = json.Unmarshal(value, &extra)
				for name, item := range extra {
					entries[name] = item
				}
				value, _ = json.Marshal(entries)
			}
			current[key] = value
		}
		main[section], err = json.Marshal(current)
		if err != nil {
			panic(err)
		}
	}
	merged, err := json.Marshal(main)
	if err != nil {
		panic(err)
	}
	return merged
}
