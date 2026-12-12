## OID4VC ACA-Py Plugin Demo with Keycloak

The same demo as [`../demo`](../demo/README.md) (JWT, SD-JWT and mdoc
issuance through a UI, status lists, credential refresh), with **Keycloak** as
the OAuth authorization server instead of the reference authorization server.
The reference authorization server and its database are not started.
**Do not use for production deployments.**

You will need ngrok with a valid authentication token (the ngrok config uses
three tunnels, which needs a paid plan).

```
cp .env.example .env    # set NGROK_AUTHTOKEN
docker compose up --build
```

Services:

| Service | What |
|---|---|
| `issuer` | ACA-Py with the OID4VC plugins, including `oid4vc_keycloak` |
| `keycloak` | Keycloak built from [`../keycloak`](../keycloak/README.md) with the OID4VCI extension |
| `demo-app` | The demo UI. It is shared with `../demo` and built from [`../demo/frontend`](../demo/frontend); `AUTH_SERVER=keycloak` selects Keycloak |
| `ngrok` | Public tunnels for the issuer, the demo UI and Keycloak ([`ngrok.yml`](ngrok.yml)) |
| `webhook-listener` | Echoes the issuer's webhooks |

At startup the demo app:

1. creates a realm `oid4vci-<wallet id>` for its issuer tenant through the
   Keycloak admin API, with the generic holder user, the wallet client(s),
   refresh token rotation, and the extension's refresh client hint in the
   client authentication flow;
2. sets the tenant's authorization server to that realm
   (`PUT /oid4vci/issuer/configuration` with `"type": "keycloak"`).

With `KEYCLOAK_WALLET_REDIRECT_URIS` set, it also sets up the
[authorization code flow](#authorization-code-flow).

Wallets get their access token from Keycloak, through its ngrok URL.
Keycloak redeems the pre-authorized code on the issuer's admin API
(`/oid4vci/pre-auth/redeem`), authenticating with a client assertion signed by
the realm key that names the tenant's credential issuer. The wallet also gets
a DPoP-bound refresh token (one year by default, rotated on each use), so
credential refresh works as in `../demo`. The navigation bar shows which
authorization server is in use.

### Settings

In `.env` (see `.env.example`):

| Variable | Default | Meaning |
|---|---|---|
| `NGROK_AUTHTOKEN` | — | Your ngrok token |
| `KEYCLOAK_REQUIRE_ATTESTATION` | `false` | Require wallet attestation (ABCA). Off so any wallet works. |
| `KEYCLOAK_WALLET_CLIENT_ID` | — (`oid4vci-wallet` in the authorization code flow) | Your wallet's `client_id`: the attestation-based client, and the authorization code flow's client |
| `KEYCLOAK_WALLET_REDIRECT_URIS` | — | Your wallet's redirect URI(s), comma separated. Enables the authorization code flow. |
| `KEYCLOAK_ATTESTER_JWKS` / `KEYCLOAK_ATTESTER_JWKS_URL` | — | Your wallet provider's attester public keys (a one-line JWKS JSON, or a JWKS URL) |
| `KEYCLOAK_REQUIRE_DPOP` | `true` | Require DPoP on the token request. Set `false` for wallets that don't send DPoP. |
| `KEYCLOAK_REFRESH_TOKEN_LIFESPAN` | `31536000` (1 year) | Lifetime of the refresh tokens. They are bound to the wallet's key and rotated on each use. |
| `KEYCLOAK_ADMIN_USERNAME` / `KEYCLOAK_ADMIN_PASSWORD` | `admin` / `admin` | Keycloak admin account |
| `KEYCLOAK_NGROK_URL` | from ngrok | Static Keycloak URL, if you have one |

To use wallet attestation, set `KEYCLOAK_REQUIRE_ATTESTATION=true`,
`KEYCLOAK_WALLET_CLIENT_ID` and one of the attester settings. The demo app
then adds a trust identity provider for the attester and an
attestation-based client for the wallet. Wallets without attestation are
rejected in that mode.

### Authorization code flow

Set `KEYCLOAK_WALLET_REDIRECT_URIS` to your wallet's redirect URI(s), and
`KEYCLOAK_WALLET_CLIENT_ID` to the `client_id` it sends if that isn't
`oid4vci-wallet`. The demo app then:

- creates a realm `oid4vci-holders` (once, shared by all issuer tenants) with
  two test holders, `alice` / `alice` and `bob` / `bob`, and a client for the
  issuer realms;
- adds it to the issuer realm as the identity provider `holders`, with the
  browser flow's Identity Provider Redirector pointed at it, so the wallet's
  login goes straight to the holders realm. Email and name are copied to the
  issuer realm's user on every login;
- registers the wallet client: standard flow, PAR, PKCE `S256`, DPoP, the
  `oid4vci-issuer-state-mapper`, and the `basic` and `email` scopes. With
  attestation configured, the attestation-based client is the wallet client;
  otherwise it is a public client;
- gives the credential configurations a `scope` (`university_degree`,
  `id_card`, `mdl`), and has Keycloak copy them from the issuer metadata
  before each authorization code offer.

On the issue page, pick **Authorization code** and the holder the credential
is for. The exchange expects that holder's email (`expected_identity`), so
the wallet's user must log in as that holder; anyone else gets
`credential_request_denied`. Credential refresh keeps the grant and the
holder.

Your wallet must support the authorization code flow with PAR, PKCE and
DPoP, and its redirect must reach it from the phone's browser (a custom
scheme, or an `https` link the wallet app has claimed).

The Keycloak admin console is at <http://localhost:8180>. The scripted
end-to-end test for the same flow is in
[`../keycloak/e2e`](../keycloak/README.md#end-to-end-test).

`../demo` and `demo-keycloak` use the same ports and image names, so run one
at a time.
