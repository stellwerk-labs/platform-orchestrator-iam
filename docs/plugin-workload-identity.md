# Plugin workload identity and platform principals

Contract level `v1alpha`. This page describes how IAM identifies native plugin
workloads and the Data Plane admission checker, and what Core receives.

## Platform principals

A service user has a scope:

| Scope | Belongs to | Roles | Credential | Managed by |
|---|---|---|---|---|
| `organization` | exactly one organization | only in that organization | static `SU-` token | the organization (`/orgs/{orgId}/service-users`) |
| `platform` | no organization | none, ever | a plugin workload principal: exchanged `PWT-` tokens only; a static-token principal: one `SU-` token | platform operators (`/platform-principals`, `/plugin-workload-bindings`) |

The database enforces the platform rules: a platform principal has no
organization, a role row must name its service user's own organization, and a
plugin workload principal never holds a static token. A platform principal
keeps the service user identity variant, so `userid.IsServiceUser` is true for
it.

Because it belongs to no organization, no organization route reaches a
platform principal: an organization's service user list never contains it, and
regenerate, delete and role replacement answer 404. Removing an organization's
access (`/internal/orgs/{orgId}/actions/remove-access`) expires only that
organization's service users. Every organization, project or environment
authorization check for a platform principal is denied, and it has no
organization memberships.

## Who manages them

Every `/platform-principals` and `/plugin-workload-bindings` route requires the
platform permission `plugin_workload_binding_write`, held only by the principals
in `PLUGIN_WORKLOAD_BINDING_WRITERS` and by IAM's internal system identity.
Organization roles never grant it. Creating a static-token principal and
regenerating its token additionally require a user or the internal system
identity: like service user creation, a service user may not mint a long-lived
credential. A plugin workload never holds a platform permission.

IAM logs every change with the operator: `created plugin workload binding`,
`revoked plugin workload binding`, `created static-token platform principal`,
`regenerated platform principal token` and `deleted platform principal`. The
principal itself records who created it or last regenerated its token
(`generated_by`, `generated_at`). Changes IAM makes at start from
`DEPLOYMENT_ADMISSION_TOKEN_FILE` use the same messages with IAM's internal
system identity as operator and `source` set to the setting's name.

## Plugin workloads

A plugin installation serves every organization it is enabled for through one
platform principal. Core confines each call to the organization of its path.

1. Bind the plugin's Kubernetes ServiceAccount and create its principal in one
   request:

   ```bash
   curl -X POST "${PO_API_URL}/plugin-workload-bindings" \
     -H "Authorization: Bearer ${PLATFORM_ORCHESTRATOR_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{
       "issuer": "https://kubernetes.default.svc.cluster.local",
       "namespace": "stellwerk-plugins",
       "service_account": "example-plugin-native-plugin-runtime",
       "audience": "platform-orchestrator-plugin-workload",
       "platform_principal": {"display_name": "example-plugin"},
       "plugin_id": "dev.stellwerk.example",
       "installation_id": "44444444-4444-4444-4444-444444444444"
     }'
   ```

   The answer names the new principal as `service_user_id` with
   `"service_user_scope": "platform"`. Record that UUID as the installation's
   `service_user_id` in the Core Plugin Manager.

2. The runtime's token sidecar exchanges the projected ServiceAccount token at
   `POST /auth/plugin-workload-token` and authenticates as the principal.

Exactly one of `platform_principal` and `service_user_id` is required.
`service_user_id` names an existing plugin workload principal without a
binding. Use it after a revocation or to move the plugin to another
ServiceAccount: the principal, and therefore the identity Core records, stays
the same. An organization service user or a static-token principal cannot be
bound. A ServiceAccount and a principal each have at most one binding.

Revoking the binding (`DELETE /plugin-workload-bindings/{bindingId}`) deletes
every token issued for it; the next request with such a token fails. The
principal stays without any credential until a new binding names it. Deleting
the principal (`DELETE /platform-principals/{principalId}`) also deletes its
binding and tokens.

A plugin workload principal holds no role, so it cannot register its plugin's
capabilities. Core registers them for every organization the installation is
enabled for, through `PUT /orgs/{orgId}/plugins/{pluginId}/capabilities` as
IAM's internal system identity.

### Bindings of organization service users

Bindings created before platform principals existed may name an organization
service user (`"service_user_scope": "organization"`). They keep working, with
these limits:

- While the service user holds any role, the exchange refuses it, its issued
  workload tokens stop authenticating at the next request, and the transitional
  static-token adapter (`PLUGIN_WORKLOAD_STATIC_TOKEN_ADAPTER`) does not keep
  its static token. A service user created without a `roles` field holds the
  organization's Admin role, so such a binding stops serving.
- No role can be assigned to a bound service user (409).
- Removing the organization's access expires the service user and stops the
  plugin for every organization.

Replace such a binding with a platform principal: revoke it, create a new
binding with `platform_principal`, and record the new principal in the
installation.

## The Data Plane admission checker

The Data Plane holds one admission checker token for the plugin dispatches of
every installation and organization. Make it a static-token platform principal:

```bash
curl -X POST "${PO_API_URL}/platform-principals" \
  -H "Authorization: Bearer ${PLATFORM_OPERATOR_USER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"display_name": "Data Plane admission checker", "expiry_in_days": 365}'
```

The answer contains the token once. Store it in the Secret behind the Data
Plane's `EXTERNAL_DEPLOYMENT_CORE_BEARER_TOKEN_FILE` and record the principal's
`id` as `admission_checker_id` of every installation in the Core Plugin
Manager.

- `POST /platform-principals/{principalId}/actions/regenerate` with
  `{"expiry_in_days": N}` issues a new token. The previous one stops
  authenticating; because of the authentication cache this can take up to a
  minute. Update the Secret and restart the Data Plane, which reads the file at
  startup.
- `DELETE /platform-principals/{principalId}` revokes it, again within the
  authentication cache TTL.
- The token expires like any service user token. Regenerate it in time.
- A plugin workload principal has no static token; regenerating it answers 409.

## The Deployment admission principal from a file

Core admits a Deployment only when the Data Plane calls it with the token of
the platform principal named in Core's `DEPLOYMENT_ADMISSION_IDENTITY`. IAM can
provision that principal at start from a token file, so an installation can
generate the token once and wire all three components without calling this
API:

| Component | Setting | Value |
|---|---|---|
| IAM | `DEPLOYMENT_ADMISSION_TOKEN_FILE` | path of the token file |
| Data Plane | `DEPLOYMENT_ADMISSION_CORE_BEARER_TOKEN_FILE` | path of the same token file |
| Core | `DEPLOYMENT_ADMISSION_IDENTITY` | `00000000-0000-7200-8000-000000000001` |

The UUID is fixed and reserved for this principal. It is a service user ID
that the API never generates. Its display name is `Deployment admission`.

The file holds one token: `SU-` followed by padded base64url that encodes at
least 33 bytes, the length of an API-issued token. IAM checks the length, not
whether the bytes are random: generate the token from a cryptographically
secure random source, with Helm (`printf "SU-%s" (randAlphaNum 64)`) or a shell
(`printf 'SU-%s' "$(openssl rand -base64 48 | tr '+/' '-_')"`). IAM ignores
surrounding whitespace and reads at most 16 KiB, like the Data Plane. IAM does
not start when the file is missing, larger than 16 KiB, empty, malformed or
too short, or when another service user already holds the token. In
particular, do not reuse the token of a principal created through this API.

The token is as sensitive as `SUPER_USER_TOKEN`: it authorizes Deployment
admission for every organization. Keep it in a Secret that only IAM and the
Data Plane can read.

A provisioning failure stops IAM, and with it every login and every API call
that IAM authenticates. Provisioning gives up after 30 seconds, for example
when another transaction holds a lock, and says what it waited for.

What IAM guarantees:

- The token is the principal's only token. IAM stores its SHA-256 hash like
  any service user token and never writes the token to a log, an error or the
  database.
- The token does not expire: its lifetime is the file's.
  `current_token_expires_at` reads `9999-01-01T00:00:00Z`.
- The principal belongs to no organization and holds no role, workload binding
  or platform permission. IAM does not start when its UUID appears in a
  platform permission list such as `PLUGIN_WORKLOAD_BINDING_WRITERS`. Core
  recognizes it by its UUID.
- While the setting is set, regenerating or deleting the principal through the
  API answers 409. The file is the only source of its token. The guard is per
  replica: an IAM replica without the setting, for example during a rollout
  that adds or removes it, lets a holder of `plugin_workload_binding_write`
  regenerate or delete the principal. The next start with the setting restores
  the file's token.
- When a static-token platform principal with the UUID already exists, IAM
  adopts it and replaces its token. IAM does not start when an organization
  service user or a plugin workload principal holds the UUID.
- IAM replicas that start at the same time agree: one creates the principal or
  replaces its token, the others find it current.

Unset, the setting changes nothing and IAM creates nothing.

**Rotation.** IAM reads the file only at start. Write the new token, then
restart IAM and the Data Plane together. A Secret mounted with `subPath` never
refreshes in a running pod, so the Data Plane keeps sending the old token until
it restarts. The first restarted IAM replica replaces the token. IAM replicas
still running may accept the old token for up to a minute (the authentication
cache). Admission fails between the IAM replacement and the Data Plane restart.
A Secret changed without restarting both changes nothing until the next
restart of either, which may be an unrelated one: from then on admission fails
until the other restarts too.

**Moving from an API-created principal.** Generate a new token for the file,
set Core's `DEPLOYMENT_ADMISSION_IDENTITY` to the UUID above, then delete the
old principal.

**Retiring.** Unsetting the setting does not revoke the token. Unset it,
restart IAM, then delete the principal through
`DELETE /platform-principals/00000000-0000-7200-8000-000000000001`.

## What Core receives

Authentication (`/internal/authenticate`) returns only `From` (the principal's
UUID) and `X-Token-Hash`. There is no organization claim for any principal. Core
recognizes the plugin and the checker by identity: the request's `From` must
equal the installation's `service_user_id` or `admission_checker_id`.

To verify an identity before recording it, Core reads:

- `GET /internal/plugin-workload-bindings?plugin_id=&installation_id=`: the
  installation's bindings with `service_user_id` and `service_user_scope`. The
  plugin's principal must appear there with scope `platform`.
- `GET /platform-principals/{principalId}` (as IAM's internal system identity):
  the checker must be a platform principal with `"credential": "static_token"`
  and no `workload_binding_id`.

## Gateway routes

Route `/auth/plugin-workload-token`, `/plugin-workload-bindings`,
`/plugin-workload-bindings/{bindingId}`, `/platform-principals`,
`/platform-principals/{principalId}` and
`/platform-principals/{principalId}/actions/regenerate` to IAM. Never route
`/internal/` paths through the gateway.
