## OID4VC ACA-Py Plugin Demo with the Reference AS

This demo uses the [reference authorization server](../../auth_servers/reference/README.md).
For the same demo with Keycloak as the authorization server, see
[the Keycloak demo](../keycloak/README.md). Run only one demo at a time because they share host ports.

This is a demo for developers to test and validate the current plugin functionality and to provide a fully working example of the functionality including w3c and ietf status lists. **Do not use for production deployments** 

The default launcher, `zrok.sh`, needs the zrok CLI installed and enrolled
(`zrok enable`). The alternative, `ngrok.sh`, needs an ngrok account and token.

From this directory:

```
cp .env.example .env
./zrok.sh up --build
```

Both launchers default to `docker compose`. See the [demo README](../README.md)
for Podman, nerdctl, and other Compose engines.

The `.env` file contains token secrets for the Auth Server. `TENANT_SECRET`
(the issuer's client secret at the Auth Server) must be at least 32 characters.

`./zrok.sh up` starts three host-side public shares for the issuer (`8082`),
demo UI (`3002`) and reference auth server (`9001`). It reports that it is
waiting for their public URLs, then prints them and starts Compose. Open the
printed `APP_URL` in a browser. ngrok and nginx are not
started. Stop it with `./zrok.sh down`. If a share
stops responding, restart the demo with `down` followed by `up`; there is no
watchdog. Other Compose commands, such as `logs` or `ps`, pass through.

By default, zrok creates ephemeral shares, so their URLs change on each run.
To use stable URLs, reserve three unique names in your enrolled zrok
environment's public namespace. Use a personal prefix to avoid name
collisions:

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

Then start and stop the demo with `./zrok.sh up --build` and
`./zrok.sh down`. Each setting is optional; an unset name uses an ephemeral
share for that service. The name reservations persist, but the share processes
still run only while the launcher is active. Clear the settings to return to
ephemeral URLs. Use `zrok list names` to review reservations and
`zrok delete name -n public <name>` to remove one after stopping its share.

To use ngrok instead, set `NGROK_AUTHTOKEN` in `.env` and run
`./ngrok.sh up --build`. It starts the ngrok and nginx services, discovers the
`issuer` tunnel URL and passes it to all three public services. Stop it with
`./ngrok.sh down`. For a fixed ngrok domain, set `domain:` in `ngrok.yml` and
`PUBLIC_URL=https://your-domain` in `.env`; the launcher then skips URL
discovery. Use the same script to start and stop a demo.

In ngrok mode, the issuer, reference auth server and demo UI share one public
hostname. The `proxy` service (`nginx.conf`) routes `/tenants/...` and the auth
server's `.well-known` documents to the auth server, `/tenant/...` and the
issuer's `.well-known` documents to the issuer, and the remaining paths to the
demo UI. This avoids separate ngrok hostnames, which can cause intermittent
`421 Misdirected Request` errors when a wallet reuses an HTTP/2 connection
across hosts. In zrok mode, each service has its own public hostname. The UI
is also available locally at http://localhost:3002. Public URLs change on each
run unless you use a fixed ngrok domain.

On startup, the demo app creates a new issuer wallet. With the reference auth server, it names the matching tenant `demo-<wallet-id>` so a restart can provision a new tenant without clearing the database. It then creates every supported credential and the JWT VC and SD-JWT status lists. An option whose setup fails is logged and rejected when issued.

The demo offers SD-JWT in two signer variants, as separate supported credentials sharing the `ExampleIDCard` type:

| Issue page option | Configuration ID | Credential and status-list JWTs |
|---|---|---|
| SD-JWT VC (DID) | `IDCard` | Signed by the issuer's `did:jwk`, identified by a `kid` header |
| SD-JWT VC (multikey, x5c) | `IDCardMultikey` | Signed by a P-256 wallet key, with its certificate in an `x5c` header |

Wallets that verify the multikey variant must trust the built-in test CA (`iaca_certificate_pem` in [`app/src/config.js`](../app/src/config.js)). JWT VC is signed only by the DID, and mDOC only by a multikey. The issuer image fetches the status-list plugin from upstream `main` when it is built; rebuild it with `./zrok.sh up --build` (or `./ngrok.sh up --build`) if an older image predates certificate-backed status-list signing.

### Demo Functionality

* Issue credentials via OpendID4VCI 1.0 - JWT, SD-JWT and mDOC
* Present Proof via OpendID4VP - JWT, SD-JWT (Not working, in development)
* Update the status of a JWT or SD-JWT credential
* Refresh an SD-JWT credential
* Display credential records

### Current Status of the Demo

This demo is used with the Multipaz wallet. For mDOC, the demo creates a wallet key at startup, has a built-in TEST-ONLY IACA sign its document signer certificate (through `/x509/csr`), and registers the IACA as the `iaca` trust anchor. A wallet that verifies the mDOC must trust that IACA: copy `iaca_certificate_pem` from [`app/src/config.js`](../app/src/config.js), or regenerate the constants with [`generate_mdoc_certs.py`](../generate_mdoc_certs.py) (the previous IACA is not retained, so wallets that trusted it need the new one).

Verification in the oid4vc plugin is still supporting an earlier draft of OID4VP and won't likely work with any modern wallet.

The shared demo app code is in [`app/src/`](../app/src/):

| File | Contents |
|---|---|
| `config.js` | Logger, environment settings, the test IACA, and the admin API helper |
| `init.js` | Startup: issuer wallet, auth server, issuer metadata, signing keys, supported credentials and status lists |
| `index.js` | Express routes and the issuance and presentation flows |
| `templates/` | EJS views |

Both Compose files mount `../app/src/`, so `./zrok.sh restart demo-app` (or `./ngrok.sh restart demo-app`) picks up edits without a rebuild.

### Wallet and key attestation

Both are optional and set in `.env` (see `.env.example`). Each group needs `*_ISS` and one of `*_JWKS` (one-line JSON) or `*_JWKS_URI`; `*_NAME` is optional.

| Settings | Trusted by | Effect |
|---|---|---|
| `WALLET_ATTESTATION_*` | Reference auth server (`POST /admin/wallet-providers`) | `/token` accepts wallet attestations signed by this provider. The registry is shared by all tenants and kept across restarts, so the demo app updates an existing entry for the same `iss`. `TENANT_ATTESTATION_REQUIRED=true` rejects token requests without one. |
| `KEY_ATTESTATION_*` | Issuer tenant (`POST /oid4vci/wallet-providers`) | Every supported credential offers the `attestation` proof type (OID4VCI 1.0 Appendix F.3) next to `jwt`. `KEY_ATTESTATION_REQUIRED=true` offers only `attestation`, with `key_attestations_required: {}`. |

The issuer does not check a `key_attestation` header in `jwt` proofs (Appendix F.1). The Keycloak demo uses `WALLET_ATTESTATION_JWKS` / `WALLET_ATTESTATION_JWKS_URI` for its attester; see [the Keycloak demo](../keycloak/README.md).

### Credential Refresh

When a credential is refreshed it is updated and made available to the /credential endpoint.

To refresh an SD-JWT credential from the demo:

1. On the Issue page, choose either SD-JWT option and tick **Refresh Credential**.
2. Check the **Refresh ID** (required). It is pre-filled with the Refresh ID of the last credential
   of that SD-JWT option the demo offered since the demo app started; the issuance output shows it as
   `refresh_id`.
3. Change the credential data if needed and submit. The page confirms the refresh, or shows why it
   failed.
4. Refresh the credential in the wallet.

Until a refresh has been submitted, the wallet's credential request is rejected, even with a valid
token.

To retrieve the credential a refresh token is required. In the future, dPOP will also be required.

You will need a mechanism to trigger the refresh in your wallet. One mechanism is to monitor the status of the credential via the credential status list. Some wallets support this option if configured to do so.
