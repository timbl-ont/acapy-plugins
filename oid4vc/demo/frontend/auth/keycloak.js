// Keycloak authorization server, AUTH_SERVER=keycloak (../demo-keycloak).
// One realm per issuer tenant. Keycloak runs the extension in ../keycloak:
// it authenticates the wallet (optionally with wallet attestation), requires
// DPoP, and redeems the pre-authorized code on the issuer's admin API.
//
// With KEYCLOAK_WALLET_REDIRECT_URIS set, the authorization code flow too:
// test holders log in to a second realm (oid4vci-holders), which every issuer
// realm brokers as its only identity provider, and the wallet client gets the
// credential scopes the extension copies from the issuer metadata.

import axios from "axios";

const API_BASE_URL = process.env.API_BASE_URL || "http://localhost:3001";
const ISSUER_NGROK_URL = process.env.ISSUER_NGROK_URL;
const KEYCLOAK_URL = process.env.KEYCLOAK_URL || "http://keycloak:8080";
const KEYCLOAK_NGROK_URL = process.env.KEYCLOAK_NGROK_URL;
const KEYCLOAK_ADMIN_USERNAME = process.env.KEYCLOAK_ADMIN_USERNAME || "admin";
const KEYCLOAK_ADMIN_PASSWORD = process.env.KEYCLOAK_ADMIN_PASSWORD || "admin";
const KEYCLOAK_REQUIRE_ATTESTATION = process.env.KEYCLOAK_REQUIRE_ATTESTATION === "true";
const KEYCLOAK_REQUIRE_DPOP = process.env.KEYCLOAK_REQUIRE_DPOP !== "false";
const KEYCLOAK_WALLET_CLIENT_ID = process.env.KEYCLOAK_WALLET_CLIENT_ID;
const KEYCLOAK_ATTESTER_JWKS = process.env.KEYCLOAK_ATTESTER_JWKS;
const KEYCLOAK_ATTESTER_JWKS_URL = process.env.KEYCLOAK_ATTESTER_JWKS_URL;
const KEYCLOAK_ANONYMOUS_CLIENT_ID = "oid4vci-wallet-public";
// The wallet's redirect URIs (comma separated); enables the authorization code flow.
const KEYCLOAK_WALLET_REDIRECT_URIS = (process.env.KEYCLOAK_WALLET_REDIRECT_URIS || "")
  .split(",").map((uri) => uri.trim()).filter(Boolean);
const AUTHORIZATION_CODE = KEYCLOAK_WALLET_REDIRECT_URIS.length > 0;
// The wallet's client_id in the authorization code flow, when it is not the
// attestation-based client.
const KEYCLOAK_PUBLIC_WALLET_CLIENT_ID = KEYCLOAK_WALLET_CLIENT_ID || "oid4vci-wallet";
// Where Keycloak reads the issuer metadata for the scope sync (compose network).
const ISSUER_INTERNAL_URL = process.env.ISSUER_INTERNAL_URL || "http://issuer:8082";
const KEYCLOAK_HOLDERS_REALM = "oid4vci-holders";
// The holders realm's client for the issuer realms' identity provider.
const KEYCLOAK_HOLDERS_CLIENT_ID = "oid4vci-issuer-realms";
const KEYCLOAK_HOLDERS_IDP = "holders";
// Demo users of the holders realm. The issue page offers them as the holder
// an authorization code offer is for (the exchange's expected_identity).
const TEST_HOLDERS = [
  { username: "alice", password: "alice", firstName: "Alice", lastName: "Anderson", email: "alice@holders.example" },
  { username: "bob", password: "bob", firstName: "Bob", lastName: "Brown", email: "bob@holders.example" },
];
// Lifetime of the DPoP-bound refresh tokens Keycloak issues (seconds, default 1 year).
const KEYCLOAK_REFRESH_TOKEN_LIFESPAN = process.env.KEYCLOAK_REFRESH_TOKEN_LIFESPAN || "31536000";

const realmName = (walletId) => `oid4vci-${walletId}`;

// Configure a Keycloak realm for the tenant.
export async function initialize({ walletId, logger }) {
  const KEYCLOAK_REALM = realmName(walletId);
  try {
    const headers = await adminHeaders();

    const attesterConfigured = Boolean(
      KEYCLOAK_WALLET_CLIENT_ID && (KEYCLOAK_ATTESTER_JWKS || KEYCLOAK_ATTESTER_JWKS_URL)
    );
    if (KEYCLOAK_REQUIRE_ATTESTATION && !attesterConfigured) {
      logger.warn(
        "KEYCLOAK_REQUIRE_ATTESTATION=true but no KEYCLOAK_WALLET_CLIENT_ID and " +
        "KEYCLOAK_ATTESTER_JWKS / KEYCLOAK_ATTESTER_JWKS_URL: all token requests will be rejected"
      );
    }

    const realm = {
      realm: KEYCLOAK_REALM,
      displayName: `OID4VCI issuer ${walletId}`,
      enabled: true,
      sslRequired: "external",
      accessTokenLifespan: 300,
      // Refresh token rotation: each refresh returns a new refresh token and the
      // previous one stops working.
      revokeRefreshToken: true,
      refreshTokenMaxReuse: 0,
      attributes: {
        // The issuer's admin API, reached over the compose network.
        // One endpoint for all tenants: Keycloak's signed client assertion names
        // the tenant through oid4vci.credential.issuer.
        "oid4vci.redeem.url": `${API_BASE_URL}/oid4vci/pre-auth/redeem`,
        "oid4vci.redeem.client.auth": "private_key_jwt",
        "oid4vci.credential.issuer": `${ISSUER_NGROK_URL}/tenant/${walletId}`,
        "oid4vci.require.client.attestation": String(KEYCLOAK_REQUIRE_ATTESTATION),
        "oid4vci.require.dpop": String(KEYCLOAK_REQUIRE_DPOP),
        "oid4vci.anonymous.client.id": KEYCLOAK_ANONYMOUS_CLIENT_ID,
        "oid4vci.holder.username": "oid4vci-holder",
        "oid4vci.refresh.tokens": "true",
        "oid4vci.refresh.token.lifespan": String(KEYCLOAK_REFRESH_TOKEN_LIFESPAN),
        // The scope sync reads the metadata over the compose network; it must
        // still name oid4vci.credential.issuer.
        "oid4vci.issuer.metadata.url":
          `${ISSUER_INTERNAL_URL}/.well-known/openid-credential-issuer/tenant/${walletId}`,
      },
      users: [
        {
          username: "oid4vci-holder",
          enabled: true,
          email: "oid4vci-holder@invalid.example",
          emailVerified: true,
          firstName: "OID4VCI",
          lastName: "Holder",
          credentials: [],
        },
      ],
      clients: [
        {
          // Wallets that present no client authentication (attestation off).
          clientId: KEYCLOAK_ANONYMOUS_CLIENT_ID,
          name: "Wallets without client authentication",
          enabled: true,
          protocol: "openid-connect",
          publicClient: true,
          standardFlowEnabled: false,
          implicitFlowEnabled: false,
          directAccessGrantsEnabled: false,
          fullScopeAllowed: false,
          defaultClientScopes: [],
          optionalClientScopes: [],
          attributes: {
            // Public client: its refresh tokens must be DPoP-bound (RFC 9449 §5).
            "dpop.bound.access.tokens": String(KEYCLOAK_REQUIRE_DPOP),
          },
        },
      ],
      identityProviders: [],
    };

    if (attesterConfigured) {
      // Trust the wallet provider's attester and register its wallet client
      // with attestation-based client authentication.
      realm.identityProviders.push({
        alias: "wallet-attester",
        displayName: "Wallet attester",
        providerId: "default-trust",
        enabled: true,
        hideOnLogin: true,
        config: KEYCLOAK_ATTESTER_JWKS_URL
          ? { useJwksUrl: "true", jwksUrl: KEYCLOAK_ATTESTER_JWKS_URL }
          : { useJwksUrl: "false", publicKeySignatureVerifier: KEYCLOAK_ATTESTER_JWKS },
      });
      realm.clients.push({
        clientId: KEYCLOAK_WALLET_CLIENT_ID,
        name: "Wallet (attestation-based client authentication)",
        enabled: true,
        protocol: "openid-connect",
        publicClient: false,
        clientAuthenticatorType: "attestation-based",
        standardFlowEnabled: false,
        implicitFlowEnabled: false,
        directAccessGrantsEnabled: false,
        serviceAccountsEnabled: false,
        fullScopeAllowed: false,
        defaultClientScopes: [],
        optionalClientScopes: [],
        attributes: {
          attester_trust_idps: "wallet-attester",
          "dpop.bound.access.tokens": String(KEYCLOAK_REQUIRE_DPOP),
        },
      });
    }

    if (AUTHORIZATION_CODE) {
      // The attestation-based client also serves the authorization code flow;
      // without attestation, a public wallet client does.
      let wallet = realm.clients.find((c) => attesterConfigured && c.clientId === KEYCLOAK_WALLET_CLIENT_ID);
      if (!wallet) {
        wallet = {
          clientId: KEYCLOAK_PUBLIC_WALLET_CLIENT_ID,
          name: "Wallet (authorization code flow)",
          enabled: true,
          protocol: "openid-connect",
          publicClient: true,
          implicitFlowEnabled: false,
          directAccessGrantsEnabled: false,
          serviceAccountsEnabled: false,
          fullScopeAllowed: false,
          optionalClientScopes: [],
          attributes: { "dpop.bound.access.tokens": String(KEYCLOAK_REQUIRE_DPOP) },
        };
        realm.clients.push(wallet);
      }
      Object.assign(wallet, {
        standardFlowEnabled: true,
        redirectUris: KEYCLOAK_WALLET_REDIRECT_URIS,
        // basic: sub; email: the claim the issuer checks against the
        // exchange's expected_identity. Credential scopes come from the sync.
        defaultClientScopes: ["basic", "email"],
        protocolMappers: [
          {
            name: "oid4vci issuer_state",
            protocol: "openid-connect",
            protocolMapper: "oid4vci-issuer-state-mapper",
            config: {},
          },
        ],
      });
      Object.assign(wallet.attributes, {
        "oid4vci.wallet.client": "true",
        "require.pushed.authorization.requests": "true",
        "pkce.code.challenge.method": "S256",
      });

      // Holders log in to the holders realm, brokered as this realm's only
      // identity provider.
      const secret = await ensureHoldersRealm(headers, logger);
      realm.identityProviders.push(holdersIdentityProvider(secret));
    }

    try {
      await axios.post(`${KEYCLOAK_URL}/admin/realms`, realm, { headers });
      logger.info(`Keycloak realm created: ${KEYCLOAK_REALM}`);
    } catch (err) {
      if (err?.response?.status === 409) {
        logger.info(`Keycloak realm already exists: ${KEYCLOAK_REALM}`);
      } else {
        throw err;
      }
    }
    await addRefreshClientHint(KEYCLOAK_REALM, headers, logger);
    if (AUTHORIZATION_CODE) {
      await redirectToHolders(KEYCLOAK_REALM, headers, logger);
      logger.info(
        `Keycloak authorization code flow: wallet client ` +
        `${attesterConfigured ? KEYCLOAK_WALLET_CLIENT_ID : KEYCLOAK_PUBLIC_WALLET_CLIENT_ID}, ` +
        `redirect URIs ${KEYCLOAK_WALLET_REDIRECT_URIS.join(", ")}, holders from realm ${KEYCLOAK_HOLDERS_REALM}`
      );
    }
    logger.info(
      `Keycloak authorization server: ${KEYCLOAK_NGROK_URL}/realms/${KEYCLOAK_REALM} ` +
      `(wallet attestation ${KEYCLOAK_REQUIRE_ATTESTATION ? "required" : "off"}, ` +
      `DPoP ${KEYCLOAK_REQUIRE_DPOP ? "required" : "optional"})`
    );
  } catch (err) {
    const detail = err?.response?.data ? JSON.stringify(err.response.data) : err.message;
    logger.error(`Keycloak initialization failed: ${err?.config?.method?.toUpperCase() || ""} ${err?.config?.url || ""} ${detail}`);
  }
}

async function adminHeaders() {
  const tokenRes = await axios.post(
    `${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token`,
    new URLSearchParams({
      grant_type: "password",
      client_id: "admin-cli",
      username: KEYCLOAK_ADMIN_USERNAME,
      password: KEYCLOAK_ADMIN_PASSWORD,
    }),
  );
  return { Authorization: `Bearer ${tokenRes.data.access_token}` };
}

// The holders realm, shared by all issuer realms: the test holders, and one
// confidential client the issuer realms' identity providers use. Returns that
// client's secret. The redirect URIs follow the current Keycloak ngrok URL.
async function ensureHoldersRealm(headers, logger) {
  const base = `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_HOLDERS_REALM}`;
  const redirectUris = [`${KEYCLOAK_NGROK_URL}/realms/*`];
  try {
    await axios.post(`${KEYCLOAK_URL}/admin/realms`, {
      realm: KEYCLOAK_HOLDERS_REALM,
      displayName: "Demo holders",
      enabled: true,
      sslRequired: "external",
      users: TEST_HOLDERS.map((h) => ({
        username: h.username,
        enabled: true,
        email: h.email,
        emailVerified: true,
        firstName: h.firstName,
        lastName: h.lastName,
        credentials: [{ type: "password", value: h.password, temporary: false }],
      })),
      clients: [
        {
          clientId: KEYCLOAK_HOLDERS_CLIENT_ID,
          name: "OID4VCI issuer realms",
          enabled: true,
          protocol: "openid-connect",
          publicClient: false,
          clientAuthenticatorType: "client-secret",
          standardFlowEnabled: true,
          implicitFlowEnabled: false,
          directAccessGrantsEnabled: false,
          serviceAccountsEnabled: false,
          redirectUris,
          attributes: { "pkce.code.challenge.method": "S256" },
        },
      ],
    }, { headers });
    logger.info(`Keycloak holders realm created: ${KEYCLOAK_HOLDERS_REALM}`);
  } catch (err) {
    if (err?.response?.status !== 409) {
      throw err;
    }
  }
  const client = (await axios.get(`${base}/clients`, {
    headers, params: { clientId: KEYCLOAK_HOLDERS_CLIENT_ID },
  })).data[0];
  if (JSON.stringify(client.redirectUris) !== JSON.stringify(redirectUris)) {
    await axios.put(`${base}/clients/${client.id}`, { ...client, redirectUris }, { headers });
  }
  return (await axios.get(`${base}/clients/${client.id}/client-secret`, { headers })).data.value;
}

// The issuer realm's identity provider for the holders realm. The browser
// goes through the Keycloak ngrok URL; Keycloak calls itself for the rest.
function holdersIdentityProvider(clientSecret) {
  const browser = `${KEYCLOAK_NGROK_URL}/realms/${KEYCLOAK_HOLDERS_REALM}/protocol/openid-connect`;
  const internal = `${KEYCLOAK_URL}/realms/${KEYCLOAK_HOLDERS_REALM}/protocol/openid-connect`;
  return {
    alias: KEYCLOAK_HOLDERS_IDP,
    displayName: "Demo holders",
    providerId: "oidc",
    enabled: true,
    // Email, first and last name are copied from the holders realm's ID token
    // on every login, and trusted as verified.
    trustEmail: true,
    storeToken: false,
    config: {
      authorizationUrl: `${browser}/auth`,
      tokenUrl: `${internal}/token`,
      jwksUrl: `${internal}/certs`,
      useJwksUrl: "true",
      validateSignature: "true",
      disableUserInfo: "true",
      clientId: KEYCLOAK_HOLDERS_CLIENT_ID,
      clientSecret,
      clientAuthMethod: "client_secret_post",
      defaultScope: "openid profile email",
      pkceEnabled: "true",
      pkceMethod: "S256",
      syncMode: "FORCE",
    },
  };
}

// Skip the issuer realm's own login page: the browser flow's Identity Provider
// Redirector sends every login to the holders realm.
async function redirectToHolders(realm, headers, logger) {
  const base = `${KEYCLOAK_URL}/admin/realms/${realm}/authentication`;
  const executions = (await axios.get(`${base}/flows/browser/executions`, { headers })).data;
  const redirector = executions.find((e) => e.providerId === "identity-provider-redirector");
  if (!redirector) {
    logger.warn(`Keycloak realm ${realm}: no Identity Provider Redirector in the browser flow`);
    return;
  }
  if (!redirector.authenticationConfig) {
    await axios.post(`${base}/executions/${redirector.id}/config`, {
      alias: `${KEYCLOAK_HOLDERS_IDP}-redirector`,
      config: { defaultProvider: KEYCLOAK_HOLDERS_IDP },
    }, { headers });
  }
}

// Copy the credential configurations' scopes into the realm now, instead of
// waiting for the extension's periodic sync (POST .../oid4vci/scopes/sync).
export async function syncScopes({ walletId, logger }) {
  if (!AUTHORIZATION_CODE) {
    return;
  }
  const realm = realmName(walletId);
  try {
    const headers = await adminHeaders();
    const result = (await axios.post(
      `${KEYCLOAK_URL}/admin/realms/${realm}/oid4vci/scopes/sync`, null, { headers },
    )).data;
    logger.info(`Keycloak realm ${realm} credential scopes: ${result.scopes.join(", ")}`);
  } catch (err) {
    const detail = err?.response?.data ? JSON.stringify(err.response.data) : err.message;
    logger.error(`Keycloak scope sync for ${realm} failed: ${detail}`);
  }
}

// The test holders an authorization code offer can be for (none without the flow).
export function testHolders() {
  if (!AUTHORIZATION_CODE) {
    return [];
  }
  return TEST_HOLDERS.map((h) => ({
    username: h.username,
    password: h.password,
    email: h.email,
    name: `${h.firstName} ${h.lastName}`,
  }));
}

// Wallets using the anonymous client never learn its client_id, so their
// refresh requests carry none. The extension's "oid4vci-refresh-client-hint"
// client authenticator identifies the client from the refresh token; it must
// run first in the realm's client authentication flow. Keycloak's built-in
// "clients" flow can't be modified, so copy it, add the hint to the copy and
// make the copy the realm's client authentication flow.
const KEYCLOAK_CLIENT_AUTH_FLOW = "clients-oid4vci";

async function addRefreshClientHint(realm, headers, logger) {
  const realmUrl = `${KEYCLOAK_URL}/admin/realms/${realm}`;
  const base = `${realmUrl}/authentication`;
  const provider = "oid4vci-refresh-client-hint";
  const flow = encodeURIComponent(KEYCLOAK_CLIENT_AUTH_FLOW);

  const flows = (await axios.get(`${base}/flows`, { headers })).data;
  if (!flows.some((f) => f.alias === KEYCLOAK_CLIENT_AUTH_FLOW)) {
    await axios.post(`${base}/flows/clients/copy`, { newName: KEYCLOAK_CLIENT_AUTH_FLOW }, { headers });
  }

  let executions = (await axios.get(`${base}/flows/${flow}/executions`, { headers })).data;
  let hint = executions.find((e) => e.providerId === provider);
  if (!hint) {
    await axios.post(`${base}/flows/${flow}/executions/execution`, { provider }, { headers });
    executions = (await axios.get(`${base}/flows/${flow}/executions`, { headers })).data;
    hint = executions.find((e) => e.providerId === provider);
  }
  if (hint.requirement !== "ALTERNATIVE") {
    await axios.put(`${base}/flows/${flow}/executions`, { ...hint, requirement: "ALTERNATIVE" }, { headers });
  }
  for (let i = executions.indexOf(hint); i > 0; i--) {
    await axios.post(`${base}/executions/${hint.id}/raise-priority`, {}, { headers });
  }

  await axios.put(realmUrl, { clientAuthenticationFlow: KEYCLOAK_CLIENT_AUTH_FLOW }, { headers });
  logger.info(`Keycloak client authentication flow: ${KEYCLOAK_CLIENT_AUTH_FLOW} (with ${provider})`);
}

// The issuer's authorization_servers configuration. Keycloak redeems codes on
// the issuer admin API, authenticated with a client assertion signed by the
// realm key (private_key_jwt, the default).
export function authorizationServers({ walletId }) {
  const KEYCLOAK_REALM = realmName(walletId);
  return [
    {
      type: "keycloak",
      public_url: `${KEYCLOAK_NGROK_URL}/realms/${KEYCLOAK_REALM}`,
      private_url: `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`,
      require_dpop: KEYCLOAK_REQUIRE_DPOP
    }
  ];
}
