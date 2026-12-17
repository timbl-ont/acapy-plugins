## OID4VC ACA-Py Plugin Demo with Keycloak

The same demo as [the Reference AS demo](../reference-as/README.md) (JWT, SD-JWT and mdoc
issuance through a UI, status lists, credential refresh), with **Keycloak** as
the OAuth authorization server instead of the reference authorization server.
The reference authorization server and its database are not started.
**Do not use for production deployments.**

The default launcher, `zrok.sh`, needs the zrok CLI installed and enrolled
(`zrok enable`). The alternative, `ngrok.sh`, needs an ngrok account and token.

From this directory:

```
cp .env.example .env
./zrok.sh up --build
```

Both launchers default to `docker compose`. See the [demo README](../README.md)
for Podman, nerdctl, and other Compose engines.

`./zrok.sh up` starts three host-side public shares for the issuer (`8082`),
demo UI (`3002`) and Keycloak (`8180`). It reports that it is waiting for their
public URLs, then prints them and starts Compose. Open the printed `APP_URL`
in a browser, or use <http://localhost:3002> locally.
ngrok and nginx are not started. Stop it with
`./zrok.sh down`. If a share stops responding, restart the demo with `down`
followed by `up`; there is no watchdog.

By default, zrok creates ephemeral shares, so their URLs change on each run.
For stable URLs, reserve three unique names in your enrolled zrok environment
(public namespace). Use a personal prefix to avoid name collisions:

```sh
zrok create name -n public your-prefix-issuer
zrok create name -n public your-prefix-app
zrok create name -n public your-prefix-auth
```

Set the matching values in `.env`:

```dotenv
ZROK_ISSUER_NAME=your-prefix-issuer
ZROK_APP_NAME=your-prefix-app
ZROK_AUTH_NAME=your-prefix-auth
```

Then use `./zrok.sh up --build` and `./zrok.sh down`. Each setting is
optional; an unset name uses an ephemeral share for that service. The name
reservations persist, but the share processes still run only while the
launcher is active. Clear the settings to return to ephemeral URLs. Use
`zrok list names` to review reservations and
`zrok delete name -n public <name>` to remove one after stopping its share.

To use ngrok instead, set `NGROK_AUTHTOKEN` in `.env` and run
`./ngrok.sh up --build`. It discovers the `issuer` tunnel URL before starting
the stack; open the printed `PUBLIC_URL`. Stop it with `./ngrok.sh down`. Use
the same script to start and stop a demo.

In ngrok mode, the nginx proxy routes `/realms/`, `/resources/` and the realms' RFC 8414
discovery documents (`/.well-known/oauth-authorization-server/realms/...`) to
Keycloak, `/tenant/` and other `/.well-known/` paths to the issuer, and
everything else to the demo UI. Wallet-facing endpoints share one hostname to avoid the
cross-host HTTP/2 connection reuse associated with ngrok's `421 Misdirected
Request` errors. In zrok mode each service has a separate hostname. To use a fixed ngrok domain, set `domain` on the single
`issuer` tunnel in [`ngrok.yml`](ngrok.yml) and set `PUBLIC_URL` in `.env`.

Services:

| Service | What |
|---|---|
| `issuer` | ACA-Py with the OID4VC plugins, including `oid4vc_keycloak` |
| `keycloak` | Keycloak built from [`auth_servers/keycloak`](../../auth_servers/keycloak/README.md) with the OID4VCI pre-authorized code extension |
| `demo-app` | The UI built from the [shared app](../app); `AUTH_SERVER=keycloak` selects Keycloak |
| `ngrok` | In ngrok mode, one public tunnel to nginx ([`ngrok.yml`](ngrok.yml)) |
| `proxy` | In ngrok mode, routes the shared public hostname by path ([`nginx.conf`](nginx.conf)) |
| `webhook-listener` | Echoes the issuer's webhooks |

At startup the demo app:

1. creates a realm `oid4vci-<wallet id>` for its issuer tenant through the
   Keycloak admin API, with the generic holder user, the wallet client(s),
   refresh token rotation, and the extension's refresh client hint in the
   client authentication flow;
2. sets the tenant's authorization server to that realm
   (`PUT /oid4vci/issuer/configuration` with `"type": "keycloak"`).

Wallets get their access token from Keycloak through its public URL.
Keycloak redeems the pre-authorized code on the issuer's admin API
(`/oid4vci/pre-auth/redeem`), authenticating with a client assertion signed by
the realm key that names the tenant's credential issuer. The wallet also gets
a DPoP-bound refresh token (one year by default, rotated on each use), so
credential refresh works as in the [Reference AS demo](../reference-as/README.md). The navigation bar shows which
authorization server is in use.

### Settings

In `.env` (see `.env.example`):

| Variable | Default | Meaning |
|---|---|---|
| `NGROK_AUTHTOKEN` | — | Your ngrok token; only for `./ngrok.sh` |
| `ZROK_ISSUER_NAME` / `ZROK_APP_NAME` / `ZROK_AUTH_NAME` | unset | Optional reserved names for stable zrok URLs; see the setup above |
| `KEYCLOAK_REQUIRE_ATTESTATION` | `false` | Require wallet attestation (ABCA). Off so any wallet works. |
| `KEYCLOAK_WALLET_CLIENT_ID` | — | Your wallet's `client_id`, registered as an attestation-based client |
| `WALLET_ATTESTATION_JWKS` / `WALLET_ATTESTATION_JWKS_URI` | — | Your wallet provider's attester public keys (a one-line JWKS JSON, or a JWKS URL) |
| `KEY_ATTESTATION_*` | — | Optional key attestation at the issuer, as in [the Reference AS demo](../reference-as/README.md#wallet-and-key-attestation) |
| `KEYCLOAK_REQUIRE_DPOP` | `true` | Require DPoP on the token request. Set `false` for wallets that don't send DPoP. |
| `KEYCLOAK_REFRESH_TOKEN_LIFESPAN` | `31536000` (1 year) | Lifetime of the refresh tokens. They are bound to the wallet's key and rotated on each use. |
| `KEYCLOAK_ADMIN_USERNAME` / `KEYCLOAK_ADMIN_PASSWORD` | `admin` / `admin` | Keycloak admin account |

To use wallet attestation, set `KEYCLOAK_REQUIRE_ATTESTATION=true`,
`KEYCLOAK_WALLET_CLIENT_ID` and one of the attester settings. The demo app
then adds a trust identity provider for the attester and an
attestation-based client for the wallet. Wallets without attestation are
rejected in that mode.

The Keycloak admin console is at <http://localhost:8180>. The scripted
end-to-end test for the same flow is in
[the Keycloak extension documentation](../../auth_servers/keycloak/README.md#end-to-end-test).

The reference and Keycloak demos use the same ports and image names, so run one
at a time.
