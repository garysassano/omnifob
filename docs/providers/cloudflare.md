# Cloudflare

## How the official CLIs sign in

Studied in `cloudflare/workers-sdk` (wrangler) and `cloudflare/cf` on 2026-10-06.

- The auth layer moved out of wrangler into `@cloudflare/workers-auth` (internal package, v0.13.0) shared by wrangler and the new `cf` CLI (`npm i -g cf`, 1.0.0-beta.12, "the agentic CLI for the entire Cloudflare API").
- OAuth endpoints: `https://dash.cloudflare.com/oauth2/auth`, `/oauth2/token`, `/oauth2/revoke`, plus `/oauth2/device/auth` for device flow.
- wrangler client ID `54d11594-84e4-41aa-b438-e81b8fa78ee7`, callback `http://localhost:8976/oauth/callback`. `cf` client ID `cbca97e7-c331-4cdd-8fd8-e25a451b98bf`, callback port 8877.
- Both now have **auth profiles** (`wrangler auth create <name>`, `cf auth create <name>`) and **directory bindings** (`auth activate` binds a profile to a directory), stored in the OS keyring under service `cloudflare` (cf) or wrangler's own.
- The `cf` OAuth app registers the scope `account_api_tokens:create`, so a browser sign-in can mint account-owned API tokens.
- Variables read by the tools: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` (also `CLOUDFLARE_API_KEY` + `CLOUDFLARE_EMAIL` for the legacy global key).

## Third-party OAuth

From developers.cloudflare.com/fundamentals/oauth:

- Any account can register OAuth clients (dashboard: Manage Account > OAuth clients, or `POST /accounts/{id}/oauth_clients` with "OAuth Clients Write").
- CLI apps must use Authorization Code with PKCE (S256), `token_endpoint_auth_method = none`. **Device flow is not available to third-party clients.**
- Scope names correspond to API token permission names; `GET /oauth/scopes` lists them.
- A third-party client can request `account-api-tokens.write` ("Account API Tokens Write"), listed as a sensitive scope that the consent page leaves off until the user turns it on (checked 2026-10-09), even when the client registers it as required (seen 2026-12-17; Cloudflare's guides say required ones are selected, reported as [cloudflare-docs#36565](https://github.com/cloudflare/cloudflare-docs/issues/36565)). Nothing documented preselects accounts.

## Token API

- User-owned tokens: `POST /user/tokens`, permission groups from `GET /user/tokens/permission_groups`. The bootstrap token comes from the "Create additional tokens" template (User > API Tokens > Edit, only available in that template).
- Account-owned tokens: `POST /accounts/{id}/tokens`, groups from `GET /accounts/{id}/tokens/permission_groups`; bootstrap needs Account > Account API Tokens > Edit.
- Policies: resources `com.cloudflare.api.account.<id>: "*"`, zones of an account as `com.cloudflare.api.account.<id>: {"com.cloudflare.api.account.zone.*": "*"}`, single zones flat as `com.cloudflare.api.account.zone.<zone id>: "*"` (not nested under the account; [Create a token via the API](https://developers.cloudflare.com/fundamentals/api/how-to/create-via-api/), checked 2026-11-25), the user as `com.cloudflare.api.user.<tag>: "*"`. Permission groups carry their scope.
- Zone IDs are 32 lowercase hexadecimal digits. `GET /zones?name=<domain>&account.id=<id>` finds one by name, answering only zones the caller can read; an empty list means no such zone or no access to it.
- `expires_on` and `not_before` as `YYYY-MM-DDTHH:MM:SSZ`; optional `condition.request.ip` CIDR lists.
- Expired tokens stay listed until deleted.

## How omnifob does it

- `type = "cloudflare"` with `sign_in = "oauth"` (the default), a browser sign-in (below), or `sign_in = "token"`, a stored bootstrap token (`fob login <name>` prompts for it with instructions). Both share the configuration, templates and minting.
- Templates list permission _names_; names resolve to IDs at mint time, case-insensitive, with suggestions for typos.
- One policy per resource scope, limited to the profile's account; user-level permissions get the user tag from the bootstrap token's own policy (no extra permission needed).
- Built-in templates: `workers` (the full developer platform: the dashboard's "Edit Cloudflare Workers" set plus D1, Queues, Workers AI, Vectorize, Hyperdrive, Containers, Pipelines, and optional Browser Run, AI Gateway, Observability, Agents, Agent Memory, Artifacts, Flagship, Secrets Store, Workers CI, Cloudchamber, Images, AI Search, Email Sending), `dns-read`, `dns-edit`, `read`. Required names verified against the docs; optional names are guesses where the docs lag the dashboard, which is why they are optional.
- Checked when the config loads: `client_id` and mapped OAuth scopes for `sign_in = "oauth"`, `account_id` (implies an account-owned bootstrap token) and `account_name` only for `sign_in = "token"`, template names (letters, digits, `.`, `_` and `-`, as `fob cf add-template` requires), at least one permission per template and no empty names, IP addresses and CIDR ranges in `ips`, and every `ttl` longer than five minutes, since a token closer than that to expiry is minted again.
- Profiles are `<integration>/<slug(account name)>/<template>`; when the names of two accounts slug alike (`Acme (EU)` and `ACME EU`), every profile of both gets `-<account id>` on the segment.
- Dashboard "Edit" and API "Write" names are interchangeable in templates. An Edit permission includes read: a token with only "Workers Scripts Write" lists scripts (checked 2026-10-07).
- `fob cf add-template` groups the permission catalogue by service (the name without Read, Write or Edit) and asks for a level per service, after create-cf-token's service-grouped picker; user-level services are hidden for account-owned bootstraps.
- `ips` becomes the token's `condition.request_ip.in`. `"current"` asks `/cdn-cgi/trace` on the API host twice, bound once to IPv4 and once to IPv6, so whichever version a tool later uses is allowed. Checked live 2026-10-07: from another address the API answers "Cannot use the access token from location: <ip>".
- Bucket-level R2 permissions have the scope `com.cloudflare.edge.r2.bucket`; their resources are `com.cloudflare.edge.r2.bucket.<account>_<jurisdiction>_<bucket>`, with jurisdiction `default` or `eu`. R2's S3 access key is the token ID and the secret the SHA-256 of the token value. Checked live 2026-10-07 with two temporary buckets: `aws s3 cp` worked in the listed bucket and got AccessDenied in the other.
- `fob exec --revoke` mints outside the cache, runs the command as a child instead of replacing omnifob with it, and deletes the token by ID when the child ends. omnifob ignores Ctrl-C and hangups while it waits (the child receives them from the terminal) and forwards SIGTERM.
- The dashboard's own "Edit Cloudflare Workers" template (seen 2026-10-06): Workers Scripts, Workers Routes, Account Settings Read, User Details Read, Workers Tail Read, Workers R2 Storage, Cloudflare Pages, Workers Builds Configuration, Workers Agents Configuration, Memberships Read, Workers Observability, Containers. No D1, Queues, Workers AI, Vectorize, Hyperdrive or Browser Run.
- Tokens named `omnifob <template>`. They are tracked per profile in the catalog state file, each with its ID, its owner (the user or an account) and its expiry; expired ones are deleted after each mint and on `sync`, all of them on `logout`, and those of one profile on `revoke`. Tokens are deleted by ID at their recorded owner, whatever the config or the sign-in reaches by then, and no listing is asked for. An ID is forgotten once its token is deleted or the API says there is no such token, so one deleted elsewhere is forgotten when it would have expired. Asked for an account-owned token that was deleted, the API answers both `GET` and `DELETE` with 404 and error 1003 (checked live 2026-12-17); any other refusal keeps the ID. What it answers for a user-owned token is not known, so those are kept until a 404 after their expiry. Releases before 0.29 recorded the ID alone: `sync` looks such a token up in the accounts the sign-in reaches, and when none has it, keeps it and says so, since its account may no longer be selected. The catalog file (`cloudflare.<encoded-integration>.json`) uses a distinct prefix so that cleanup of pre-0.29 files cannot remove the destination of a rename. Names that differ only by ASCII case can share an old file and use one lock (`cloudflare-catalog-<lowercase-integration>`), held only while the file is read, merged and written, never across an API call: a mint, revocation or cleanup applies what it changed (IDs tracked and untracked, permission groups, the user tag) to the file as it is then, so parallel commands keep each other's IDs. The lock fails closed: after a minute without it, or with a catalog file that cannot be read or parsed, the update is an error and the file is left as it is. `fob rename` moves the IDs to the new profile IDs (`<new>/...`), so `fob revoke` still finds tokens minted before the rename. `logout` goes on past a token that fails and keeps those it could not delete, so a later sign-in can; when the catalog cannot be rewritten, it stays whole. The API can report an expired token as `active`, so expiry is judged by `expires_on`.
- Console: `https://dash.cloudflare.com/<account_id>`.

## Behaviour learned live

- New tokens reach D1 about 3 s after creation and flap before settling; omnifob waits for three consecutive acceptances when the token includes a D1 permission. Workers AI rejected a new token at once and accepted it 3 s later (2026-10-09), so omnifob waits for it the same way. Both waits run side by side, alongside the cleanup of expired tokens. Workers, KV, Queues, R2, Vectorize and Hyperdrive accept new tokens immediately.
- The `/user/tokens/verify` endpoint says "active" before D1 accepts the token, so it cannot be used to detect readiness.
- A "Create Additional Tokens" bootstrap token can list permission groups (413 on 2026-10-06) and create, list and delete user tokens.

## Bootstrap kinds (2026-10-07)

- User-owned and account-owned bootstraps both stay first-class. As in AWS, it is one identity for many accounts (user-owned) versus a role in one account (account-owned). No prompt to choose; the README documents both.
- Account-owned: template URL pre-fills name, `account_api_tokens` edit and the account; tested in the browser on 2026-10-07 (the dashboard's buttons are "Review token" then "Create token"; the docs still say "Continue to summary"). Tokens are `cfat_`-prefixed. Product support: everything omnifob's `workers` template needs; not Turnstile, Registrar, Page Rules, Super Bot Fight Mode, Intel Data Platform, Zero Trust Client Platform.
- The account token list has a "Created via" column ("Direct" for dashboard-made tokens); what it shows for API-minted tokens is still to be seen.
- No OAuth route for third parties: none of the 392 OAuth scopes creates API tokens. Corrected on 2026-10-09: the catalogue now has 393, including `account-api-tokens.write`; see Browser sign-in.
- Tokens created through the API cannot manage tokens: asking the bootstrap to mint a child with "Account API Tokens Write" fails with code 1001, "sub-token is not allowed to have permissions to manage other tokens" (2026-10-07). Only dashboard-made tokens can create, roll or delete tokens, so nothing omnifob mints can, and the bootstrap can only be retired in the dashboard or by rolling. Whether a dashboard-made token may delete itself is untested.

## Sessions (2026-10-07)

- A dashboard-made token with "Account API Tokens Edit" can edit itself: setting and removing its own `expires_on` worked live, and the token stayed active. `session` uses this right after login, keeping the token's name, policies and IP condition. Signing in with another token deletes the previous bootstrap only when it was a session's, and only once the new one is stored; a token without a session is the user's own. A new token also clears the cached user tag and permission groups, which may be another user's. Signing out after a session has expired deletes nothing, since Cloudflare ended it.
- An OAuth access token cut to the session's end is used until then rather than renewed, since a renewal could not outlast the session and would rotate the refresh token on every call. Signing out revokes the access token even when revoking the refresh token fails.
- The same holds for anyone holding the token, so a session limits a stolen copy's lifetime but cannot stop an intruder during the session from removing the expiry or minting long-lived tokens.
- Template URLs cannot pre-fill an expiry or IP filter (only `permissionGroupKeys`, `name`, and for user tokens `accountId` and `zoneId`), which is why fob sets the expiry itself.
- Cloudflare has no second factor for API token creation and (until the 2026-10-09 finding below) no OAuth scope that creates tokens for third-party clients; the dashboard sign-in is the only Cloudflare-enforced second factor, hence a new bootstrap per session.

## Browser sign-in (2026-10-09)

Checked live with a private client, two to four accounts approved on one consent page.

- The flow is wrangler's: Authorization Code with PKCE (S256), callback on `http://localhost:8977/callback`, `offline_access` for a refresh token. Access tokens last 3600 s. Each refresh returns a new refresh token, and the previous access token stops working (403).
- From another device (`--device-code`, `d`, and on its own over SSH, in containers and on Linux without a display) the same request is answered by pasting the address the browser ended on: fob requires the registered redirect exactly, this sign-in's `state` once, and one code or a denial, reads it locally and takes the granted scopes from the exchange only. Third-party clients get Authorization Code with PKCE and nothing else; [Wrangler's device flow](https://developers.cloudflare.com/changelog/post/2026-08-04-wrangler-login-device-flow/) is for Cloudflare's own client (checked in the docs on 2026-12-17). Revisit if that opens.
- The token endpoint sits behind Cloudflare's bot protection: a request without a user agent gets `403 error code: 1010`.
- `GET /accounts` with the access token lists exactly the accounts approved on the consent page.
- The access token can create, use and delete account-owned tokens (`POST /accounts/{id}/tokens`) in each approved account.
- **Minted tokens are limited to the granted scopes.** Asking for a permission outside them fails with code 1001, "The OAuth session does not include the scopes required for the requested permission groups", listing each one. The consent page therefore caps what a sign-in can mint, unlike a bootstrap token.
- Scope IDs do not follow permission names (`page.write` is Pages Write, `query-cache.write` Hyperdrive Write, `aig.write` AI Gateway Write), so omnifob keeps a table for the permissions its built-in templates use. The dashboard's scope picker shows "Workers" (Edit is `workers-scripts.edit`, "Workers Editor") but not `workers-scripts.read` or `.write`; the API sets them (`PATCH /accounts/{id}/oauth_clients/{client_id}` with `scopes` and `optional_scopes`, needing an API token with "OAuth Client Write", whose template URL key is `oauth_client`).
- No OAuth scope manages OAuth clients, so a sign-in cannot register or update its own client.
- `POST /oauth2/revoke` with `token_type_hint` revokes the refresh and access tokens; the access token then gets 403.

## Permission groups and errors (2026-11-25)

- The permission groups minting picks from are kept per account for account-owned tokens (`account/<id>` in the catalog) and once for user-owned ones (`user`), each refreshed after 24 hours or when a template names a group the stored list lacks. A product enabled in only one of a sign-in's accounts is offered there, and no longer missing from the others' tokens or left out of the second account's. Catalogs written before keep their token IDs and fetch the groups again.
- An answer that is not the API's JSON (a proxy's 502 page, a WAF block) is reported with its status and the first 200 characters of the body on one line.

## Browser sign-in renewal (2026-11-25)

- The refresh token rotates, so renewal runs under a lock shared by every omnifob process (`sign-in-<integration>`), which `fob login` also takes to store a new sign-in, and the sign-in is read again once the lock is held: a process that waited uses the token the first one stored instead of spending the old refresh token again.
- The stored sign-in records the `client_id` it went through, since its refresh token works only with that client. Once the config names another `client_id`, the sign-in is neither renewed nor kept by `fob login`, which signs in again, and `fob logout` still revokes its tokens with the client they were issued to. A sign-in stored before the client was recorded is taken to match.
- `invalid_grant`, `invalid_client` and `unauthorized_client` from the token endpoint end the sign-in: it is deleted if it still holds the refused refresh token, and `fob login` is asked for. Anything else (the network, a 5xx, another refusal) keeps it: the access token is handed out while it lasts, and once expired the call fails with a hint to run `fob login` if it persists.
- An API call answered 401, or 403 with error 10000 ("Authentication error"), renews the access token and is sent once more, since a token replaced by another process's renewal or revoked stops working before its time. Other 403s (a missing permission, code 9109) are not retried. Which code a replaced token gets has not been seen live; the mock tests use 403 with 10000.
- The listener and the masked paste prompt share a ten-minute deadline. Switching modes keeps that deadline. The client checks it again before exchanging the code, including when input was already queued.

## Agents (2026-11-25)

When `[agent] mark = true` is set, tokens minted for a coding agent are named `omnifob-agent <template>` instead of `omnifob <template>`, so the dashboard's token list shows which ones agents got; by default (`mark = false`) they are named `omnifob <template>`. Cleanup and revocation go by the catalog's IDs, not names, so both kinds are cleaned up alike. `[agent] auto_revoke = true` mints a token per agent command and deletes it when the command ends.
