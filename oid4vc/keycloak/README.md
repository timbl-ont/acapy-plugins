# Keycloak as the OID4VCI authorization server

This plugin and Keycloak extension enable Keycloak to act as the
wallet-facing OAuth authorization server for the OID4VC plugin's
**pre-authorized code flow** and **authorization code flow**. Keycloak checks
wallet attestation (attestation-based client authentication, "ABCA") and
DPoP, and in the authorization code flow also authenticates the holder.
The plugin stays the Credential Issuer and the resource server, and keeps
ownership of the offer, the pre-authorized code, the `tx_code`, the
credential configurations and the exchange.

Keycloak's experimental digital-credential features (`oid4vc-vci`,
`oid4vc-vci-preauth-code`) are **not** used. The pre-authorized code flow
does not need a Keycloak user per holder.

| Path | What |
|---|---|
| [`extension/`](extension) | Keycloak extension: a custom grant type for `urn:ietf:params:oauth:grant-type:pre-authorized_code`, and what the authorization code flow needs (Java, Keycloak 26.8.0) |
| [`oid4vc_keycloak/`](oid4vc_keycloak) | ACA-Py plugin that registers the `keycloak` authorization server provider with the OID4VC plugin |
| [`Dockerfile`](Dockerfile) | Keycloak image with the extension installed and the required features enabled |
| [`e2e/`](e2e) | End-to-end test: Keycloak + issuer + a scripted wallet |
| [`../demo-keycloak`](../demo-keycloak/README.md) | The UI demo with Keycloak as its authorization server |

## How it works

The pre-authorized code flow (for the authorization code flow, see
[Authorization code flow](#authorization-code-flow)):

```mermaid
sequenceDiagram
  autonumber
  participant C as Controller
  participant A as Plugin admin API
  participant P as Plugin OID4VCI port
  participant W as Wallet
  participant K as Keycloak
  C->>A: create exchange and offer
  A-->>W: offer with pre-authorized code
  W->>P: get issuer metadata
  P-->>W: authorization server = Keycloak realm
  W->>K: token request<br/>code, tx_code, attestation, DPoP proof
  K->>K: check DPoP proof and attestation
  K->>A: redeem code<br/>client assertion signed by the realm
  A->>A: check assertion, tx_code, attempts
  A-->>K: refresh_id, credential configuration
  K-->>W: DPoP-bound access token and refresh token
  W->>P: nonce request
  W->>P: credential request<br/>access token and DPoP proof
  P->>P: check token and DPoP proof
  P-->>W: credential
```

Why it is split this way:

- **The plugin owns the code and the `tx_code`.** The code is an opaque random
  string. Nothing in it lets anyone test a `tx_code` guess offline. Guesses can
  only be made online through Keycloak, and the plugin locks the code after
  `max_tx_code_attempts` failures (default 5).
- **Keycloak authenticates the wallet and binds the token.** The extension
  calls `checkClient()` (Keycloak's token endpoint skips it for this grant
  type), which runs the ABCA authenticator. It then requires the DPoP proof
  that Keycloak has already validated. Keycloak's DPoP protocol mapper adds
  `cnf.jkt` to the token.
- **Redemption is a trusted back channel.** Keycloak redeems the code on the
  plugin's **admin API**, not the public OID4VCI port. It authenticates as an
  OAuth client of the plugin (see [Redeem endpoint](#redeem-endpoint)), so it
  never holds ACA-Py admin credentials.
- **No per-holder users or sessions.** Every token is issued for one generic
  `oid4vci-holder` user in a *transient* session; nothing is persisted. The
  exchange is identified by the `refresh_id` claim (configurable), not `sub`.
- **Long-lived, key-bound refresh tokens.** The wallet also gets a refresh
  token (default lifetime one year), bound to its key and rotated on every
  use. See [Refresh tokens](#refresh-tokens).
- **The code is redeemed only after client authentication and DPoP pass**, so
  an unauthenticated request cannot burn a code or use up a `tx_code` attempt.

## Configuring Keycloak

### 1. Build and install the extension

```bash
cd oid4vc/keycloak/extension
mvn -B package
cp target/acapy-oid4vc-keycloak.jar /opt/keycloak/providers/
```

Or build the image in [`Dockerfile`](Dockerfile) (`docker build oid4vc/keycloak`).

The extension uses Keycloak's grant type, refresh token and admin REST
extension SPIs (`OAuth2GrantTypeSpi`, `RefreshTokenSpi`,
`AdminRealmResourceSpi`) and its cluster-aware task scheduler, which are
**internal** to Keycloak and may change between releases. Keep the Keycloak version pinned
(`keycloak.version` in `pom.xml`, currently 26.8.0) and re-test on every
upgrade (see [Integration tests](#integration-tests)). Keycloak logs a warning
at startup that the SPI is internal; this is expected.

The extension registers six providers:

| Package | Class | SPI | Provider id |
|---|---|---|---|
| `preauth` | `OID4VCIPreAuthGrantTypeFactory` | grant type | `urn:ietf:params:oauth:grant-type:pre-authorized_code` |
| `common` | `AcapyOID4VCIRefreshTokenProviderFactory` | refresh token | `acapy-oid4vci` |
| `preauth` | `OID4VCIRefreshClientHintAuthenticator` | client authenticator | `oid4vci-refresh-client-hint` |
| `preauth` | `OID4VCIAuthorizationDetailsProcessorFactory` | authorization details (RFC 9396) | `openid_credential` |
| `authcode` | `OID4VCIIssuerStateMapper` | protocol mapper | `oid4vci-issuer-state-mapper` |
| `authcode` | `OID4VCIAdminResourceProviderFactory` | admin REST extension | `oid4vci` |

The packages are under `org.openwallet.acapy.oid4vc.keycloak`:

- `common`: the realm configuration and the refresh token provider, which
  both flows use;
- `preauth`: the pre-authorized code grant and its redeem call,
  `authorization_details` and refresh client hint;
- `authcode`: the authorization code flow's `issuer_state` mapper and scope
  sync.

`preauth` and `authcode` use only `common`, and `common` uses neither: the
refresh token provider decides by the token request and its claims, not by
calling either flow.

**Renamed refresh token provider.** Earlier builds of the extension
registered the refresh token provider as `acapy-oid4vci-pre-auth`; it is now
`acapy-oid4vci`. Each refresh token names the provider that issued it, so
refresh tokens issued by an earlier build are rejected (`invalid_grant`) and
those wallets need a new offer.

### 2. Server features

| Feature | Setting | Why |
|---|---|---|
| `dpop` | on (Keycloak default) | DPoP proof validation and `cnf.jkt` binding |
| `client-auth-abca` | **on** (experimental) | Wallet attestation. Required by default; see `oid4vci.require.client.attestation` |
| `oid4vc-vci-preauth-code` | **off** | Registers a grant type with the same id as this extension |
| `oid4vc-vci` | **off** | Registers an `openid_credential` authorization details processor with the same id as this extension's |

```bash
kc.sh build --features=client-auth-abca,dpop
```

With `start-dev`, Keycloak re-runs the build at startup, so set the features
(`KC_FEATURES`) in the runtime environment too.

The extension logs a warning at startup if `oid4vc-vci-preauth-code` or
`oid4vc-vci` is enabled, or `client-auth-abca` is disabled.

The realm issuer URL appears in the access token `iss`, the ABCA PoP `aud`
and the redeem client assertion. Either set a fixed hostname (`KC_HOSTNAME`),
or, behind a reverse proxy, use `--proxy-headers=xforwarded` so the issuer
follows the public host the wallet used. Wallet-facing requests must all see
the same issuer.

### 3. Realm

Use one realm per issuer tenant. All settings are realm attributes, so each
realm can point at its own plugin tenant.

Realm attributes aren't shown in the Keycloak admin console. Set and inspect
them through a realm import (`attributes` in the realm JSON), the admin REST
API, or `kcadm.sh`, for example:

```bash
kcadm.sh update realms/oid4vci -s 'attributes."oid4vci.redeem.url"=http://issuer:3001/oid4vci/pre-auth/redeem'
kcadm.sh get realms/oid4vci --fields attributes
```

| Realm attribute | Default | Meaning |
|---|---|---|
| `oid4vci.redeem.url` | — (required for the pre-authorized code grant) | The plugin's redeem endpoint on its **admin API**, e.g. `http://issuer:3001/oid4vci/pre-auth/redeem`. The same endpoint serves every tenant. |
| `oid4vci.redeem.client.auth` | `private_key_jwt` | How Keycloak authenticates to the redeem endpoint: `private_key_jwt` (client assertion signed with the realm key), `client_secret_jwt` or `client_secret_post` |
| `oid4vci.redeem.client.id` | the realm issuer URL | Client id presented to the plugin |
| `oid4vci.redeem.client.secret` | unset | Secret for the `client_secret_*` methods. Can be a vault reference, e.g. `${vault.oid4vci-redeem}` |
| `oid4vci.credential.issuer` | — (required) | The plugin tenant's Credential Issuer Identifier (`credential_issuer` in the offer). Added to the access token `aud`, names the tenant in redeem requests, and locates the issuer metadata for the [scope sync](#credential-scopes). |
| `oid4vci.require.client.attestation` | `true` | Require ABCA. When `false`, wallets that present no client authentication use the anonymous client. |
| `oid4vci.anonymous.client.id` | unset | Public client used for wallets that present no client authentication. Honoured only when attestation is not required. |
| `oid4vci.require.dpop` | `true` | Require a DPoP proof on the token request. |
| `oid4vci.holder.username` | `oid4vci-holder` | The generic holder user. |
| `oid4vci.refresh.id.claim` | `refresh_id` | Access token claim that carries the plugin exchange's `refresh_id`. |
| `oid4vci.issuer.state.claim` | `issuer_state` | Access token claim that carries the Credential Offer's `issuer_state` (authorization code flow). |
| `oid4vci.issuer.metadata.url` | the credential issuer's metadata URL | Where the [scope sync](#credential-scopes) reads the issuer metadata, e.g. an internal address. The metadata must still name `oid4vci.credential.issuer`. |
| `oid4vci.redeem.timeout.ms` | `5000` | Timeout for the redeem call, and the time limit of the [scope sync](#credential-scopes)'s metadata fetch (kept between 1 and 10 s there). |
| `oid4vci.refresh.tokens` | `true` | Issue refresh tokens. |
| `oid4vci.refresh.token.lifespan` | `31536000` (1 year) | Refresh token lifetime in seconds. Absolute: rotated tokens keep the first token's expiry. |

Realm settings:

- **Revoke refresh token** on, with **maximum reuse** `0`
  (`revokeRefreshToken: true`, `refreshTokenMaxReuse: 0`), so refresh tokens
  rotate. FAPI 2.0 says otherwise; see
  [Refresh token rotation and FAPI 2.0](#limitations-and-open-questions).
- **Access token lifespan** short (e.g. 300 s): this is the lifetime of
  refreshed access tokens.

Also create:

- **The generic holder user** (`oid4vci-holder`): enabled, no credentials, no
  roles. It cannot log in.
- **A trusted attester for each wallet provider**: an identity provider of
  type `default-trust`, holding the attester's public keys, either inline
  (`useJwksUrl=false`, `publicKeySignatureVerifier` = a JWKS JSON) or as a JWKS
  URL (`useJwksUrl=true`, `jwksUrl`). X.509 trust (`useX509`,
  `trustedCertificates`) is also supported.
- **A client for each wallet provider**:
  - `clientAuthenticatorType: attestation-based`;
  - the attribute `attester_trust_idps` = the alias(es) of its trust IdP(s);
  - `dpop.bound.access.tokens: true`;
  - standard, direct and service-account flows all disabled;
  - no default client scopes, to keep the token small.
- **Optionally, a public anonymous client** (`publicClient: true`, no flows,
  `dpop.bound.access.tokens: true`) named in `oid4vci.anonymous.client.id`, for
  wallets without attestation. In that case also add the
  **`oid4vci-refresh-client-hint`** client authenticator to the realm's client
  authentication flow, as ALTERNATIVE and **first** (before "Client Id and
  Secret"). The built-in `clients` flow can't be changed: duplicate it (e.g.
  as `clients-oid4vci`), add the authenticator to the copy, and bind the copy
  as the realm's client authentication flow. See
  [Refresh tokens](#refresh-tokens).

The realm's client authentication flow must include the `attestation-based`
authenticator. Realms created while `client-auth-abca` is enabled get it
automatically.

[`e2e/realm-oid4vci.json`](e2e/realm-oid4vci.json) is a complete, importable
example. The main demo builds a realm per tenant through the Keycloak admin
API (`initialize()` in
[`../demo/frontend/auth/keycloak.js`](../demo/frontend/auth/keycloak.js)).

The access token carries:

- `iss`: the realm;
- `aud`: includes the credential issuer;
- `sub`: the generic holder user;
- `refresh_id`;
- `credential_configuration_ids`;
- `cnf.jkt`;
- `authorization_details`, when the token request had them.

Its lifetime is capped at the plugin's `expires_in` (300 s). The token
response also contains a `refresh_token` and `refresh_expires_in`, and no
`c_nonce`.

**`authorization_details`** (RFC 9396, OID4VCI 1.0 §5.1.1 and §6.2). A
wallet can name the credential configuration in the token request:

```json
[{"type": "openid_credential", "credential_configuration_id": "org.iso.18013.5.1.mDL",
  "locations": ["https://issuer.example/tenant/<wallet_id>"]}]
```

- Keycloak's RAR processing checks each entry with the extension's
  `openid_credential` processor: it needs a `credential_configuration_id`,
  and `locations`, if present, must include `oid4vci.credential.issuer`.
  Other types are rejected.
- Keycloak sends the requested ids to the plugin, which checks them against
  the offer **before** redeeming the code. A request for another
  configuration fails with `invalid_authorization_details`, and the code
  stays usable.
- The token response and the access token carry the entries with
  `credential_identifiers` (the configuration id, one credential per
  exchange), which the wallet can send as `credential_identifier`. Refreshed
  tokens keep them.
- Without `authorization_details` in the request, the response has none.

## Refresh tokens

DPoP adds little value to a five-minute access token that the wallet uses once,
seconds after it is issued. It matters for a long-lived refresh token, which
lets the wallet get new access tokens, and therefore refreshed credentials, without
a new offer.

```mermaid
sequenceDiagram
  autonumber
  participant C as Controller
  participant A as Plugin admin API
  participant P as Plugin OID4VCI port
  participant W as Wallet
  participant K as Keycloak
  C->>A: credential-refresh for the exchange (same refresh_id)
  W->>K: refresh token request<br/>refresh token, DPoP proof (and attestation)
  K->>K: check signature, expiry, key binding and rotation
  K-->>W: new DPoP-bound access token and rotated refresh token
  W->>P: nonce and credential request
  P-->>W: refreshed credential
```

How it works (`AcapyOID4VCIRefreshTokenProvider`, following the design of
Keycloak's own OID4VCI refresh tokens; for authorization code tokens see
[Authorization code flow](#refresh-in-the-authorization-code-flow)):

- **No sessions.** The refresh token is a self-contained JWT signed by the
  realm. It carries the `refresh_id`, the credential configuration ids and,
  for a wallet that sent an unregistered `client_id`, that `client_id`. Each
  refresh builds a throwaway transient session and copies those claims onto
  the new access token, so nothing is stored per holder and no protocol
  mappers are needed.
- **Bound to the wallet's key.** Keycloak binds the refresh token itself and
  checks the binding on every refresh:
  - public clients (the anonymous client): the DPoP key (RFC 9449 §5). The
    refresh request needs a DPoP proof from the same key. Without a DPoP proof
    on the token request, a public client gets no refresh token;
  - attestation-based clients: the attested wallet-instance key (ABCA §10.3).
    The refresh request needs a fresh attestation PoP from the same instance.
- **Rotation.** Each refresh returns a new refresh token, and reusing an
  earlier one is rejected. The rotation state is a small record per token
  family in Keycloak's single-use object store, kept for the token's lifetime.
- **Lifetime.** `oid4vci.refresh.token.lifespan`, absolute from the first
  token (default one year). After that the wallet needs a new offer.

Refreshing a token is not the same as getting a new credential. The plugin
issues a credential only if the controller has opened an exchange for the
`refresh_id` (`PATCH /oid4vci/credential-refresh/{refresh_id}`); otherwise
`/credential` returns an error, whatever the token. Credential revocation is
handled separately, by the token status list.

Revoking refresh tokens, if ever needed:

- one token family: Keycloak's revocation endpoint (marks the family
  revoked);
- everything issued before a point in time: the realm's or client's
  "not before" policy;
- all refreshes: disable the holder user, or set `oid4vci.refresh.tokens` to
  `false`.

**Wallets without attestation.** When attestation is not required, the
token request picks the wallet's client from the `client_id` it sends, and
that decides what the wallet must send when it refreshes:

| `client_id` in the token request | Token issued to | `client_id` in the refresh request |
|---|---|---|
| A public client of the realm | That client | The same `client_id` |
| None | The anonymous client | None |
| One the realm doesn't know | The anonymous client | The same `client_id`, or none |

Keycloak has to identify the client on every refresh request, but the
token response never tells the wallet the anonymous client's id. The
`oid4vci-refresh-client-hint` authenticator fills that gap, for this
extension's refresh tokens issued to a public client:

- **No `client_id`:** it takes the client from the refresh token's `azp`
  claim.
- **A `client_id` the realm doesn't know:** the refresh token records the
  unregistered `client_id` the wallet sent in its token request
  (`wallet_client_id`; access tokens don't carry it). If the refresh request
  sends that same `client_id`, the hint uses the refresh token's client
  instead.

Keycloak's "Client Id and Secret" authenticator then identifies the client
as usual. Any other unknown `client_id` is rejected with `invalid_client`,
so a refresh token is only accepted with the `client_id` it was issued for
(OAuth 2.1 §4.3.1).

To give a wallet its own client instead, register a public client with its
`client_id`, set up like the anonymous client. The wallet gets that client
from its next token request.

## Authorization code flow

The wallet gets the offer, then authorizes with Keycloak, where the holder
logs in (a local user, or through an identity provider Keycloak brokers).
No custom grant is involved: Keycloak's standard flow, with PAR, PKCE and
DPoP, plus three pieces of the extension.

```mermaid
sequenceDiagram
  autonumber
  participant C as Controller
  participant A as Plugin admin API
  participant P as Plugin OID4VCI port
  participant W as Wallet
  participant K as Keycloak
  C->>A: create exchange<br/>grant authorization_code, expected_identity
  A-->>W: offer with issuer_state
  W->>P: get issuer metadata
  P-->>W: authorization server, scope of each configuration
  W->>K: PAR<br/>scope, issuer_state, PKCE, DPoP proof (and attestation)
  W->>K: authorization request (request_uri)
  K->>K: holder logs in
  K-->>W: authorization code
  W->>K: token request<br/>code, PKCE verifier, DPoP proof (and attestation)
  K-->>W: DPoP-bound access token<br/>issuer_state, scope, identity claims, and refresh token
  W->>P: nonce and credential request
  P->>P: find the exchange by issuer_state<br/>check scope, identity, sub
  P-->>W: credential
```

- **`issuer_state` names the exchange.** The plugin puts a random
  `issuer_state` in the offer's `authorization_code` grant, and the wallet
  sends it in its authorization request. Keycloak keeps it on the client
  session, and the **`oid4vci-issuer-state-mapper`** copies it into the
  access token (claim `issuer_state`, realm attribute
  `oid4vci.issuer.state.claim`) and adds `oid4vci.credential.issuer` to
  `aud`.
- **The wallet asks for a credential configuration by its `scope`** (HAIP
  1.0: one scope per configuration). The plugin checks that the token's scope
  includes the configuration's. `authorization_details` are only accepted
  with the pre-authorized code grant: an authorization request with
  `openid_credential` entries is rejected at the authorization endpoint,
  before the holder logs in (Keycloak redirects back with `invalid_request`
  and the reason).
- **The plugin checks who logged in**: the token's claims against the
  exchange's `expected_identity`, and its `sub` on later issuances (see the
  plugin's [Authorization Code Flow](../README.md#authorization-code-flow)).
  The check is only as strong as the claims, so use claims that Keycloak
  takes from the login and that users can't change (see
  [Identity claims](#identity-claims)).

### Credential scopes

Keycloak rejects a scope that is not a client scope of the client
(`invalid_request` at PAR). The plugin owns the credential configurations,
so the extension copies their scopes into the realm:

- for each `scope` in the issuer metadata's
  `credential_configurations_supported`, it creates an empty client scope (no
  mappers, included in the token's scope, not on the consent screen, marked
  with the attribute `oid4vci.managed`), and adds it as an **optional** scope
  of every wallet client;
- it removes the scopes it created once no configuration lists them;
- client scopes it did not create are never changed or attached (reported as
  `unmanaged`);
- when the metadata can't be read, or names another credential issuer,
  nothing changes.

It reads the metadata from `oid4vci.issuer.metadata.url`, or by default from
the credential issuer's well-known URL (OID4VCI 1.0 §12.2.2: for
`https://issuer.example/tenant/abc` that is
`https://issuer.example/.well-known/openid-credential-issuer/tenant/abc`).
The whole fetch must finish within `oid4vci.redeem.timeout.ms`, kept between
1 and 10 s, and the metadata may be at most 1 MiB. Redirects are not followed.

It runs:

- **periodically**, every 300 s on one node of the cluster, for every realm
  with `oid4vci.credential.issuer` and at least one wallet client. Change the
  interval with
  `--spi-admin-realm-restapi-extension--oid4vci--scope-sync-interval=<seconds>`
  (`0` disables it). A realm whose sync fails is tried again on the next run;
  if it keeps failing it waits longer each time, up to 12 intervals (about an
  hour by default), until a sync succeeds;
- **on demand**, e.g. right after creating a credential configuration:
  `POST /admin/realms/{realm}/oid4vci/scopes/sync`, as an admin with
  `manage-clients`. It answers what changed:

  ```json
  {
    "metadata_url": "https://issuer.example/.well-known/openid-credential-issuer/tenant/abc",
    "scopes": ["mdl", "university_degree"],
    "created": ["mdl"],
    "attached": ["my-wallet:mdl"],
    "removed": [],
    "unmanaged": []
  }
  ```

  or `502` with `{"error": "scope_sync_failed", ...}` when the metadata could
  not be used. The reason is in the Keycloak log (WARN), not in the response.

### Wallet client

A wallet client is marked with the client attribute
`oid4vci.wallet.client=true`. It gets the credential scopes and the
extension's refresh tokens. Set it up like this (realm JSON):

```json
{
  "clientId": "my-wallet",
  "publicClient": true,
  "standardFlowEnabled": true,
  "implicitFlowEnabled": false,
  "directAccessGrantsEnabled": false,
  "serviceAccountsEnabled": false,
  "fullScopeAllowed": false,
  "redirectUris": ["https://wallet.example/callback"],
  "attributes": {
    "oid4vci.wallet.client": "true",
    "require.pushed.authorization.requests": "true",
    "pkce.code.challenge.method": "S256",
    "dpop.bound.access.tokens": "true"
  },
  "defaultClientScopes": ["basic", "email"],
  "protocolMappers": [
    {
      "name": "oid4vci issuer_state",
      "protocol": "openid-connect",
      "protocolMapper": "oid4vci-issuer-state-mapper",
      "config": {}
    }
  ]
}
```

- `redirectUris`: the wallet's redirect URI(s).
- `defaultClientScopes`: `basic` (for `sub`), plus the scopes whose claims
  the controller puts in `expected_identity` (here `email`). The credential
  scopes are added by the sync.
- Client authentication: with ABCA, as for the pre-authorized code flow
  (`publicClient: false`, `clientAuthenticatorType: attestation-based`,
  `attester_trust_idps`); HAIP 1.0 expects it. Without, a public client as
  above.
- Holders: local users, or an identity provider (brokering) with mappers that
  put the claims `expected_identity` checks on the Keycloak user.

### Refresh in the authorization code flow

A wallet client's tokens that carry `issuer_state` (the
`oid4vci-issuer-state-mapper` copies it from the authorization request) get
the extension's refresh tokens if they are bound to the wallet's key: a
DPoP proof for a public client, or a confidential (e.g. attestation-based)
client. Otherwise Keycloak issues its own refresh token, which needs the login
session. The extension's refresh tokens are, as in the pre-authorized code flow
([Refresh tokens](#refresh-tokens)): sessionless, bound to the wallet's key,
rotated, and valid for `oid4vci.refresh.token.lifespan`. Keycloak's SSO
session idle and max lifetimes don't apply. The refresh token carries
`issuer_state` and the granted scope. On refresh:

- the new access token gets the granted scope. A refresh request's `scope`
  can narrow it; a scope that was never granted is dropped, and one that is
  not a scope of the client is rejected (`invalid_scope`). The rotated refresh
  token keeps the granted scope;
- the client's mappers run again for the token's user, so identity claims
  follow the Keycloak user (e.g. a changed `email`). A brokered user's claims
  change only when the user logs in through the identity provider again;
- the holder user must still exist and be enabled.

Requests for `offline_access`, and tokens without `issuer_state`, get
Keycloak's own refresh tokens.

### Login sessions

The holder logs in through Keycloak's browser flow, so Keycloak's single
sign-on applies. While the holder's Keycloak session in that browser lasts
(the realm's SSO Session Idle and SSO Session Max, by default 30 minutes and
10 hours), a new offer's authorization request gets a code without showing a
login page. Each offer still has its own PAR, code and token requests, and the
plugin still checks the token against the offer's `expected_identity`, so the
skipped login only helps the holder whose session it is, in that browser.
With brokering, the identity provider's session counts too: realms that
broker to the same identity provider share one login there until it ends.

The extension's refresh tokens play no part. They need no session
([Refresh in the authorization code flow](#refresh-in-the-authorization-code-flow)),
so they can't replace a login for a new offer, and refreshing doesn't keep a
session alive.

To require a login for every offer, either:

- shorten the realm's SSO Session Idle and Max, and the identity provider's
  when brokering. Refresh is unaffected; or
- give the wallet client a browser flow without the Cookie step (the client's
  authentication flow override for the browser flow), and when brokering, set
  the identity provider's Prompt to `login`.

A wallet can also send `prompt=login` in its authorization request. Keycloak
then skips the Cookie step, and passes `prompt` on to an OIDC identity
provider that has no Prompt of its own. That is up to the wallet, so an issuer
can't rely on it.

## Configuring the plugin

Load the provider plugin next to `oid4vc`:

```bash
aca-py start ... --plugin oid4vc --plugin oid4vc_keycloak
```

Select Keycloak, either for the whole agent:

```bash
OID4VCI_AUTH_SERVER='{"type": "keycloak", "public_url": "https://kc.example.com/realms/oid4vci"}'
```

or per tenant, with `PUT /oid4vci/issuer/configuration`:

```json
{
  "authorization_servers": [
    {
      "type": "keycloak",
      "public_url": "https://kc.example.com/realms/issuer-abc123",
      "private_url": "http://keycloak:8080/realms/issuer-abc123"
    }
  ]
}
```

| Setting | Default | Meaning |
|---|---|---|
| `public_url` | — (required) | Realm issuer URL. Advertised in `authorization_servers` and checked against the token `iss`. |
| `private_url` | `public_url` | Internal realm URL used to fetch the JWKS. |
| `jwks_uri` | `{private_url}/protocol/openid-connect/certs` | Realm JWKS. |
| `issuer` | `public_url` | Expected `iss`, if it differs from `public_url`. |
| `audience` | credential issuer URL | Expected `aud`. |
| `refresh_id_claim` | `refresh_id` | Must match the realm's `oid4vci.refresh.id.claim`. |
| `issuer_state_claim` | `issuer_state` | Must match the realm's `oid4vci.issuer.state.claim`. |
| `require_dpop` | `true` | Reject access tokens that are not DPoP-bound. |
| `redeem_client.auth_method` | `private_key_jwt` | Must match the realm's `oid4vci.redeem.client.auth`. |
| `redeem_client.client_id` | `issuer` | Must match the realm's `oid4vci.redeem.client.id`. |
| `redeem_client.client_secret` | unset | For the `client_secret_*` methods. |
| `redeem_client.jwks_uri` | `jwks_uri` | Keys for `private_key_jwt`. |
| `redeem_client.audience` | the redeem URL as received | Expected assertion `aud`, if a proxy changes the URL. |

Only access tokens are accepted (Keycloak's `typ` claim `Bearer`, or `DPoP`
when bound; initial and refreshed alike): ID and logout tokens signed with the
same realm keys are rejected whatever the `audience` setting. Refresh tokens
go to Keycloak's token endpoint, never to the plugin; one presented to the
plugin fails signature verification, since Keycloak signs refresh tokens with
the realm's internal HMAC key, which the JWKS does not publish.

Keep the Nonce Endpoint enabled (`enable_nonce_endpoint`, the default),
because Keycloak does not return `c_nonce`.

For the authorization code flow, set up the credential configurations and
exchanges as in the plugin's
[Authorization Code Flow](../README.md#authorization-code-flow). Besides
OpenID Connect's standard scopes, the provider reserves Keycloak's built-in
client scopes, which a realm can give any client: `roles`, `web-origins`,
`acr`, `basic`, `microprofile-jwt`, `organization` and `service_account`. A
credential configuration can't use them as its `scope`.

### Identity claims

The claims in `expected_identity` decide who gets the credential (see the
plugin's [Identity Claims](../README.md#identity-claims)), so choose claims
the holder can't set themselves:

- **Keycloak sets them from the login.** With brokering, an identity provider
  mapper copies the claim from the upstream login (sync mode FORCE), and the
  wallet client's default client scopes or mappers put it in the access
  token.
- **Users can't edit them.** In the realm's user profile, give the
  attribute edit permission for `admin` only. By default users can change
  their own email in the account console, which also sets `email_verified`
  to false.
- **Email only when verified.** Match `email` together with
  `email_verified: true`, and set the identity provider's `trustEmail` only
  if the upstream verifies email. A stable identifier from the upstream
  login (e.g. a national ID number) is stronger than an email address.

The plugin's `required_identity_claims` makes every authorization code
exchange check the claims you choose (see the plugin's
[Identity Claims](../README.md#identity-claims)). Keycloak still has to put
them in the token and keep users from changing them.

### Redeem endpoint

`POST /oid4vci/pre-auth/redeem` is on the plugin's **admin API**, and one
endpoint serves every tenant.

It does not take ACA-Py admin credentials (API key or tenant token).
Instead, Keycloak is an OAuth client of the plugin, the same way the plugin is
a client of the reference authorization server. It authenticates with RFC
7523 / RFC 6749 client authentication in the form body:

- **`private_key_jwt`** (default): `client_assertion_type` =
  `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and a
  `client_assertion` signed with the realm's key, checked against the realm
  JWKS. No shared secret.
- **`client_secret_jwt`**: the same assertion, HMAC-signed with a shared
  secret.
- **`client_secret_post`**: `client_id` + `client_secret`.

Assertions must have `iss` = `sub` = the client id, `aud` = the redeem URL,
a lifetime of at most 5 minutes, and a single-use `jti`. Credentials go in the
body because on the admin port in multitenant mode ACA-Py reserves the
`Authorization` header for tenant tokens.

**Which tenant.** As elsewhere on the admin API, the tenant is carried in the
authentication rather than the path. Keycloak names the credential issuer it
acts for (the realm's `oid4vci.credential.issuer`) in a `credential_issuer`
claim of its signed assertion; with `client_secret_post`, as a form parameter
of the same name. The plugin:

1. maps it to the base wallet (`{endpoint}`) or a tenant
   (`{endpoint}/tenant/{wallet_id}`);
2. verifies the credentials against **that tenant's** Keycloak entry;
3. checks the verified `credential_issuer` is that tenant's.

So a realm can only redeem codes for the tenant whose configuration trusts
it, and no tenant can redirect another tenant's realm to itself: an
assertion names its tenant under the realm's signature. Unknown issuers,
tenants not using Keycloak, and failed authentication all return 401
`invalid_client`.

`oid4vci.credential.issuer` must be the plugin's own URL for the tenant
(`{endpoint}` or `{endpoint}/tenant/{wallet_id}`), even if the tenant's
`IssuerConfiguration` overrides the `credential_issuer` published in its
metadata: the plugin finds the tenant, and checks the access token `aud`,
by that URL.

**Requested credential configurations.** With `authorization_details` in the
wallet's token request, Keycloak adds `credential_configuration_ids`, a JSON
array of the requested ids. The plugin checks them against the offer before
redeeming, and answers `invalid_authorization_details` (400) on a mismatch
without consuming the code.

Why not ACA-Py admin credentials: a tenant token can do everything the tenant
can (issue credentials, create DIDs), and ACA-Py keeps only one valid token
per tenant, so the controller and Keycloak would have to share it and any
token refresh would break Keycloak. With client authentication, a realm can
only redeem codes for the tenant configured for it.

Keep the admin port internal as usual; only Keycloak needs to reach the
redeem endpoint.

## Integration tests

[`extension/src/it`](extension/src/it) runs the extension in a real Keycloak
using Keycloak's test framework (distribution mode, with the extension
deployed from the project), against stubs of the plugin's redeem endpoint and
issuer metadata. `OID4VCIPreAuthGrantTypeTest` covers the pre-authorized code
grant on the anonymous (no attestation) path:
- the DPoP requirement;
- the redeem call and its client assertion;
- access token claims and binding;
- `authorization_details`: response and token claims with
  `credential_identifiers`, kept on refresh; invalid entries rejected before
  redeeming; another configuration rejected by the plugin;
- an invalid `oid4vci.redeem.url` reported as not configured;
- refresh claims, key binding and rotation;
- the refresh client hint.

`OID4VCIAuthorizationCodeTest` drives a wallet client through PAR, the login
form and the token endpoint, and covers:
- the scope sync: scopes created and attached to wallet clients only,
  removed with their configuration, unmanaged scopes left alone, the metadata
  URL override, failures that change nothing, admin authentication;
- `issuer_state`, `aud`, scope and key binding in the access token;
- refresh without a session: claims kept, rotation, key binding, narrowing
  the scope, identity claims mapped again;
- Keycloak's own refresh tokens without `issuer_state`;
- `authorization_details` rejected before login, unknown scopes rejected at PAR.

The tests need Java 21 and free ports 8080, 8443, 9001 and 8500. They're in a
Maven profile so the normal build and the Docker image don't download the test
framework:

```bash
cd oid4vc/keycloak/extension
mvn -B -Pit verify
```

Or in a container:

```bash
podman run --rm -v "$PWD":/build:Z -v kc-it-m2:/root/.m2 -w /build docker.io/library/maven:3.9-eclipse-temurin-21 mvn -B -Pit verify
```

## End-to-end test

[`e2e/`](e2e) runs Keycloak (built with the extension), an issuer agent and a
scripted wallet on one Docker network:

```bash
cd oid4vc/keycloak/e2e
docker compose up --build -d keycloak issuer
docker compose run --rm wallet
docker compose down
```

The wallet script ([`e2e/test_wallet.py`](e2e/test_wallet.py)):

1. creates a credential configuration and an offer with a `tx_code`
   through the admin API;
2. discovers Keycloak from the issuer metadata;
3. checks that a token request **without** a wallet attestation, one with a
   **wrong** `tx_code`, and one with `authorization_details` for a
   configuration the offer doesn't include, are rejected;
4. gets a DPoP-bound token with a wallet attestation, its PoP, a DPoP proof,
   the `tx_code` and `authorization_details`, and checks the returned
   `credential_identifiers`;
5. calls `/nonce` and `/credential` (by `credential_identifier`) with the
   token and a DPoP proof;
6. refreshes:
   - a refresh from a different wallet instance is rejected;
   - a refresh while no new credential is offered gives a token but no
     credential;
   - after the controller triggers `credential-refresh`, the rotated refresh
     token gets a new access token and the refreshed credential;
   - reusing a rotated refresh token is rejected;
7. checks that a refresh token is rejected as an access token, that the
   DPoP-bound token is rejected when sent as a `Bearer` token, that the
   public port has no redeem endpoint, and that the admin redeem endpoint
   rejects calls without Keycloak's client authentication;
8. runs the authorization code flow:
   - creates a credential configuration with a `scope` and calls the scope
     sync, which adds the scope to Keycloak and attaches it to `demo-wallet`;
   - creates an offer with `grant: authorization_code` and
     `expected_identity: {"email": "alice@e2e.example"}`;
   - checks that a pushed authorization request without a wallet
     attestation is rejected, and that a token without the configuration's
     scope gets `insufficient_scope`;
   - sends a pushed authorization request with the scope, the offer's
     `issuer_state`, PKCE, a wallet attestation and a DPoP proof; logs in
     as `alice` (password `alice`); checks `state` and `iss` in the
     redirect;
   - exchanges the code (wallet attestation, DPoP) and checks the token's
     `issuer_state`, scope, email and audience, and that the refresh token
     comes from the `acapy-oid4vci` provider;
   - requests the credential by `credential_configuration_id`, and checks
     that a second request for the same offer gets none;
   - checks that `alice` gets `credential_request_denied` for an offer
     created for `bob@e2e.example`;
   - after `credential-refresh`, refreshes the token (no Keycloak session)
     and gets the new credential.

The test realm's `demo-wallet` client allows both flows: the authorization
code flow with PAR, PKCE S256, the redirect URI
`https://wallet.e2e.example/callback` (never opened: the script reads the
code from the redirect), and the issuer_state mapper. The realm has the users
`alice` and `bob`.

To run the same flow with DPoP off (realm, wallet client and plugin are
switched first; Bearer tokens, and refresh tokens bound to the attested
instance key only):

```bash
E2E_DPOP=false docker compose run --rm wallet
```

The Keycloak admin console is at <http://localhost:8180> (`admin` / `admin`).

`e2e/attester-demo-key.json` is a **test-only** wallet attester key. Its
public half is trusted by the test realm. Never reuse it.

## Demo with a real wallet

[`../demo-keycloak`](../demo-keycloak/README.md) is the UI demo (JWT, SD-JWT
and mdoc issuance) with Keycloak as the authorization server instead of the
reference authorization server.

## Limitations and open questions

- **Internal SPI.** The grant type SPI may break on Keycloak upgrades. Pin
  the version.
- **ABCA is experimental in Keycloak.** Keycloak 26.8.0 verifies the
  attestation PoP's signature, `iss` and `aud`, but does not check its `jti`
  for reuse or its `iat` for age. It supports neither server-provided
  challenges nor the DPoP combined mode (ABCA §5.2). A captured attestation
  and PoP can therefore be replayed, from any client, until the attestation
  expires. Keycloak also writes both headers to its DEBUG log, so keep DEBUG
  off for Keycloak's client authenticators in production. Still open
  upstream as of 26.8.1: replay protection
  ([keycloak#44770](https://github.com/keycloak/keycloak/issues/44770)),
  challenges ([#44769](https://github.com/keycloak/keycloak/issues/44769)),
  combined mode ([#51575](https://github.com/keycloak/keycloak/issues/51575))
  and the DEBUG logging
  ([#52508](https://github.com/keycloak/keycloak/issues/52508)).
- **`alg` required in the attestation's `cnf.jwk`.** Keycloak 26.8.0 takes
  the PoP signature algorithm from the `alg` member of the attestation's
  `cnf.jwk` and does not infer it from the curve. If `alg` is missing, the
  token request fails with `invalid_client_attestation` ("Key with algorithm
  null ..."). Wallet attesters must include it; the test wallet does.
- **Plugin replay caches are per process.** The plugin's DPoP `jti` cache and its
  redeem client-assertion `jti` cache are held in memory. Multiple plugin
  instances behind a load balancer need shared storage for full replay
  protection.
- **No resource-server `DPoP-Nonce`** (RFC 9449 §9) yet.
- **Refresh rotation state is in memory.** The rotation records live in
  Keycloak's single-use object store (Infinispan), not the database. After a
  full Keycloak cluster restart (without external Infinispan), replay
  detection starts over: the next use of each existing refresh token is
  accepted as its first. The tokens stay valid and bound to the wallet's key.
- **Wallet behaviour.** With attestation required, wallets must send
  `client_id` and the ABCA headers in the pre-authorized code token request.
  Wallets without attestation need `oid4vci.require.client.attestation=false`.
  A wallet whose `client_id` names a public client of the realm gets that
  client. Any other wallet gets the anonymous client
  (`oid4vci.anonymous.client.id`). Its `client_id`, if sent, is not
  authenticated: it is logged and recorded in the refresh token. See
  [Refresh tokens](#refresh-tokens) for how each refreshes.
- **AS metadata.** Keycloak's discovery document does not list the custom
  grant in `grant_types_supported`. Most wallets just use the
  `token_endpoint`.
- **Wallets that skip parts of OID4VCI 1.0.** Some wallets send
  `authorization_details` without `locations`, although §5.1.1 requires it
  (set to the credential issuer) whenever the issuer metadata lists
  `authorization_servers`, as it does with Keycloak. They then request the
  credential by `credential_configuration_id`, although §8.2 requires
  `credential_identifier` once the token response returned
  `credential_identifiers`. Both are accepted: a realm serves a single
  credential issuer, so a missing `locations` is unambiguous (one naming
  another issuer is rejected), and the token's `authorization_details` still
  limit which configuration can be issued.
- **Credential refresh under another configuration.** Tokens issued with
  `authorization_details` name the original credential configuration, so if
  the controller refreshes a credential under a different configuration, the
  plugin refuses those tokens and the wallet needs a new offer.
- **Unknown scope values are rejected.** OID4VCI 1.0 §5.1.2 says an
  authorization request's unknown scope values are ignored. Keycloak instead
  rejects a request with any scope the wallet client doesn't have:
  `invalid_request` ("Invalid scopes") at PAR, `invalid_scope` at the
  authorization endpoint. A wallet that adds a scope of its own fails, and so
  does a new credential configuration's scope until the next
  [scope sync](#credential-scopes). Call the sync endpoint after creating
  configurations, or wait for the periodic run.
- **`redirect_uri` is optional at PAR.** FAPI 2.0 §5.3.2.2, which HAIP 1.0
  §4 applies, requires it in pushed authorization requests. Keycloak 26.8
  accepts a request without it. The authorization response still goes only
  to a redirect URI registered for the client.
- **Refresh token rotation and FAPI 2.0.** The [realm settings](#3-realm)
  turn on rotation. FAPI 2.0 §5.3.2.1, which HAIP 1.0 §4 applies, says the
  authorization server does not rotate refresh tokens except in
  extraordinary circumstances. The extension's refresh tokens are always
  bound to the wallet's key, so a realm whose wallet clients all use DPoP or
  wallet attestation can turn **Revoke refresh token** off. Keep it on where
  public wallet clients without DPoP get Keycloak's own refresh tokens in the
  authorization code flow: those are not key-bound.
- **`issuer_state` within one login session.** The `issuer_state` mapper
  reads the value from Keycloak's client session. There is one client
  session per login session and wallet client. Each authorization adds its
  request parameters to it, and Keycloak never removes old ones. So within
  one login session ([Login sessions](#login-sessions)):
  - an authorization request without `issuer_state` gets a token with the
    previous authorization's;
  - if a second authorization finishes before the first one's code is
    redeemed, the token for the first code carries the second
    `issuer_state`;
  - Keycloak's own refresh tokens, which public wallet clients without DPoP
    get, read the client session again on each refresh, so they can pick up
    a later authorization's `issuer_state`.

  The token still belongs to the holder who logged in, and the plugin still
  checks it against the offer's `expected_identity`, so no other holder's
  offer can be redeemed. At worst the wallet gets the credential of another
  of the holder's offers, or is denied. To avoid it, wallets should redeem
  each code before starting the next authorization and use DPoP, so refresh
  doesn't use the client session. Pre-authorized code tokens and the
  extension's refresh tokens are not affected: each starts from a new
  session.
