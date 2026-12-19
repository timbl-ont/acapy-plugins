import axios from "axios";

import path from "node:path";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { ECDH, randomBytes } from "node:crypto";
import { promisify } from "node:util";

import {
  logger, postAdminApi, iaca_certificate_pem, iaca_private_key_pem,
  API_BASE_URL, API_KEY, AUTHSERVER_NGROK_URL, ADMIN_MANAGE_AUTH_TOKEN, TENANT_SECRET,
  AUTH_SERVER, ISSUER_NGROK_URL, KEYCLOAK_URL, KEYCLOAK_NGROK_URL, KEYCLOAK_ADMIN_USERNAME,
  KEYCLOAK_ADMIN_PASSWORD, KEYCLOAK_REQUIRE_ATTESTATION, KEYCLOAK_REQUIRE_DPOP,
  KEYCLOAK_WALLET_CLIENT_ID, KEYCLOAK_ANONYMOUS_CLIENT_ID, KEYCLOAK_REFRESH_TOKEN_LIFESPAN,
  WALLET_ATTESTATION_ISS, WALLET_ATTESTATION_JWKS, WALLET_ATTESTATION_JWKS_URI,
  WALLET_ATTESTATION_NAME, KEY_ATTESTATION_ISS, KEY_ATTESTATION_JWKS, KEY_ATTESTATION_JWKS_URI,
  KEY_ATTESTATION_NAME, KEY_ATTESTATION_REQUIRED,
} from "./config.js";

const AUTHSERVER_ADMIN_URL = "http://auth-server:9000";

// Set by initializeCredentialConfigurations; empty means that option is not available.
let jwtVcSupportedCredID = "";
let mdocSupportedCredID = "";
let jwtStatusListID = "";

// Set by initializeKeyAttestation once its Wallet Provider is registered.
let keyAttestationEnabled = false;

// Set by createIssuerWallet.
let KEYCLOAK_REALM = null;

// SD-JWT is offered twice, as separate supported credentials, because status list
// entries are assigned per supported credential: once signed by the issuer DID
// (kid header) and once by a certified wallet key (x5c header).
// lastRefreshId is the refresh_id of the variant's last exchange, to pre-fill the refresh form.
const sdJwtVariants = {
  "sdjwt": { label: "SD-JWT VC (DID)", signer: "did", configId: "IDCard", supportedCredID: "", statusListID: "", lastRefreshId: "" },
  "sdjwt-multikey": { label: "SD-JWT VC (multikey)", signer: "multikey", configId: "IDCardMultikey", supportedCredID: "", statusListID: "", lastRefreshId: "" },
};

// Request bodies for the supported credentials and status lists created at startup.
// Key attestation is the OID4VCI 1.0 Appendix F.3 attestation proof type.
function proofTypesSupported() {
  const jwt = { proof_signing_alg_values_supported: ["ES256"] };
  if (!keyAttestationEnabled) {
    return { jwt };
  }
  // The algorithms the issuer's Key Attestation verifier accepts.
  const attestation = { proof_signing_alg_values_supported: ["ES256", "ES384", "ES256K", "EdDSA"] };
  if (KEY_ATTESTATION_REQUIRED) {
    // Empty: a key attestation is required, without key_storage or user_authentication policy.
    return { attestation: { ...attestation, key_attestations_required: {} } };
  }
  return { jwt, attestation };
}

function jwtVcSupportedCredential() {
  return {
    cryptographic_binding_methods_supported: ["did"],
    credential_signing_alg_values_supported: ["ES256"],
    format: "jwt_vc_json",
    id: "UniversityDegreeCredential",
    proof_types_supported: proofTypesSupported(),
    credential_definition: {
      "@context": [
        "https://www.w3.org/2018/credentials/v1",
        "https://www.w3.org/2018/credentials/examples/v1",
      ],
      type: [
        "VerifiableCredential",
        "UniversityDegreeCredential"
      ],
    },
    credential_metadata: {
      display: [
        {
          name: "University Credential",
          locale: "en-US",
          logo: {
            uri: "https://w3c-ccg.github.io/vc-ed/plugfest-1-2022/images/JFF_LogoLockup.png",
            alt_text: "a square logo of a university",
          },
          background_color: "#12107c",
          text_color: "#FFFFFF",
        },
      ],
      claims: [
        {
           path: [
            "degree"
           ],
           display: [
              {
                name: "Degree",
                locale: "en-US",
              },
           ],
        },
        {
          path: [
            "given_name"
          ],
          display: [
            {
              name: "Given Name",
              locale: "en-US",
            },
          ],
        },
        {
          path: [
            "gpa"
          ],
          display: [
            {
              name: "GPA Score",
              locale: "en-US",
            },
          ],
        },
        {
          path: [
            "last_name"
          ],
          display: [
            {
              name: "Surname",
              locale: "en-US",
            },
          ],
        },
      ],
    },
  };
}

function sdJwtSupportedCredential(configId) {
  return {
    format: "dc+sd-jwt",
    id: configId,
    proof_types_supported: proofTypesSupported(),
    cryptographic_binding_methods_supported: ["jwk"],
    credential_signing_alg_values_supported: ["ES256"],
    vct: "ExampleIDCard",
    sd_list: [
        "/given_name",
        "/family_name",
        "/age_is_over_12",
        "/age_is_over_14",
        "/age_is_over_16",
        "/age_is_over_18",
        "/age_is_over_21",
        "/age_is_over_65"
      ],
    credential_metadata: {  
      display: [
        {
          "name": "ID Card",
          "locale": "en-US",
          "background_color": "#12107c",
          "text_color": "#FFFFFF"
        }
      ],
      "claims": [
        {
        "path": ["given_name"],
        "display": [
          {
            "name": "Given Name",
            "locale": "en-US"
          }
        ]
        },
        {
          "path": ["family_name"],
          "display": [
            {
              "name": "Family Name",
              "locale": "en-US"
            }
          ]
        },
        {
          "path": ["something_nested", "key1", "key2", "key3"],
          "display": [
            {
              "name": "Something Nested",
              "locale": "en-US"
            }
          ]
        },
        {
          "path": ["is_over_12"],
          "display": [
            {
              "name": "Age 12 or Over",
              "locale": "en-US"
            }
          ]
        },
        {
          "path": ["is_over_14"],
          "display": [
            {
              "name": "Age 14 or Over",
              "locale": "en-US"
            }
          ]
        },
        {
          "path": ["is_over_16"],
          "display": [
            {
              "name": "Age 16 or Over",
              "locale": "en-US"
            }
          ]
        },
        {
          "path": ["is_over_18"],
          "display": [
            {
              "name": "Age 18 or Over",
              "locale": "en-US"
            }
          ]
        },
        {
          "path": ["is_over_21"],
          "display": [
            {
              "name": "Age 21 or Over",
              "locale": "en-US"
            }
          ]
        },
        {
          "path": ["is_over_65"],
          "display": [
            {
              "name": "Age 65 or Over",
              "locale": "en-US"
            }
          ]
        }
      ],
    }
  };
}

function mdocSupportedCredential() {
  return {
    format: "mso_mdoc",
    id: "org.iso.18013.5.1.mDL",
    doctype: "org.iso.18013.5.1.mDL",
    cryptographic_binding_methods_supported: ["jwk"],
    credential_signing_alg_values_supported: [
      "ES256"
    ],
    proof_types_supported: proofTypesSupported(),
    "credential_metadata": {
      claims: [
        { path: ["org.iso.18013.5.1", "given_name"], display: [{ name: "Given Name", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "family_name"], display: [{ name: "Family Name", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "birth_date"], display: [{ name: "Birth Date", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "issue_date"], display: [{ name: "Issue Date", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "expiry_date"], display: [{ name: "Expiry Date", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "issuing_authority"], display: [{ name: "Issuing Authority", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "document_number"], display: [{ name: "Document Number", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "issuing_country"], display: [{ name: "Issuing Country", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "un_distinguishing_sign"], display: [{ name: "UN Distinguishing Sign", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "portrait"], display: [{ name: "Portrait", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "age_over_18"], display: [{ name: "Age Over 18", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "age_over_19"], display: [{ name: "Age Over 19", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "age_over_21"], display: [{ name: "Age Over 21", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "age_over_65"], display: [{ name: "Age Over 65", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "birth_place"], display: [{ name: "Birth Place", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "sex"], display: [{ name: "Sex", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "resident_address"], display: [{ name: "Resident Address", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "resident_city"], display: [{ name: "Resident City", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "resident_state"], display: [{ name: "Resident State", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "resident_postal_code"], display: [{ name: "Resident Postal Code", locale: "en-US" }] },
        { path: ["org.iso.18013.5.1", "resident_country"], display: [{ name: "Resident Country", locale: "en-US" }] }
      ],
      display: [
        {
          name: "Sample Driving License",
          locale: "en-US",
          background_image: {
            // Must be complete base64: wallets such as Multipaz decode data: URIs
            // while loading the offer, and a truncated value makes that fail.
            // OID4VCI 1.0 §12.2.4 defines only "uri" here (alt_text is defined for
            // logo); the OpenID conformance suite warns on undefined members.
            uri: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
          }
        }
      ],
    },
  };
}

function statusListDefinition(supportedCredId, fields) {
  return {
    list_size: 131072,
    shard_size: 131072,
    status_message: [
      { status: "0x00", message: "active" },
      { status: "0x01", message: "inactive" },
    ],
    status_purpose: "revocation",
    status_size: 1,
    supported_cred_id: supportedCredId,
    ...fields,
  };
}

const fetchApiData = async (url, options) => {
  const response = await fetch(url, options);
  return await response.json();
};

let token = null;
let WALLET_ID = null;
async function createIssuerWallet() {
  token = await fetchApiData(
    `${API_BASE_URL}/multitenancy/wallet`,
    {
      method: "POST",
      headers: {
        accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(
        {
            "label": "Alice",
            "wallet_type": "askar",
        }
      )
    }
  );

  console.log("_______TOKEN________\n\n\n");
  console.log(token);

  WALLET_ID = token.settings["wallet.id"];
  KEYCLOAK_REALM = `oid4vci-${WALLET_ID}`;
}

// Configure Auth server tenant
async function initializeAuthServer() {
  try {
    const AUTHSERVER = AUTHSERVER_ADMIN_URL;

    const commonHeaders = {
      accept: "application/json",
      "Authorization": "Bearer " + ADMIN_MANAGE_AUTH_TOKEN,
      "Content-Type": "application/json",
    };

    // Create tenant
    const tenantRes = await axios.post(
      `${AUTHSERVER}/admin/tenants`,
      {
        uid: WALLET_ID,
        name: `demo-${WALLET_ID}`,
        active: true,
        notes: "demo tenant"
      },
      { headers: commonHeaders }
    );
    logger.info(`Tenant created: ${JSON.stringify(tenantRes.data)}`);

    // Create key for tenant
    const notBefore = new Date();
    const notAfter = new Date(new Date().setFullYear(new Date().getFullYear() + 1));
    console.log("Not before:", notBefore.toISOString());
    console.log("Not after:", notAfter.toISOString());
    

    const keyRes = await axios.post(
      `${AUTHSERVER}/admin/tenants/${WALLET_ID}/keys`,
      {
        alg: "ES256",
        not_before: notBefore.toISOString(),
        not_after: notAfter.toISOString(),
        status: "active"
      },
      { headers: commonHeaders }
    );
    logger.info(`Key created: ${JSON.stringify(keyRes.data)}`);

    // Create client for tenant
    const clientRes = await axios.post(
      `${AUTHSERVER}/admin/tenants/${WALLET_ID}/clients`,
      {
        client_id: "client1",
        client_auth_method: "client_secret_basic",
        client_secret: TENANT_SECRET,
      },
      { headers: commonHeaders }
    );
    logger.info(`Client created: ${JSON.stringify(clientRes.data)}`);

  } catch (err) {
    // pino ignores extra arguments, so put the details in the message.
    const status = err?.response?.status ?? "no response";
    const detail = err?.response?.data ? JSON.stringify(err.response.data) : err.message;
    logger.error(`Auth server initialization failed (${err?.config?.url ?? "auth server"}, ${status}): ${detail}`);
  }
}

// Wallet Provider registration body from one *_ATTESTATION_* settings group, or null
// when the group is unset. Throws on an incomplete group or invalid JWKS JSON.
function walletProviderBody(prefix, iss, jwks, jwksUri, name) {
  if (!iss && !jwks && !jwksUri) {
    return null;
  }
  if (!iss || (!jwks && !jwksUri) || (jwks && jwksUri)) {
    throw new Error(`${prefix}_ISS and exactly one of ${prefix}_JWKS or ${prefix}_JWKS_URI are required`);
  }
  const body = { iss, name: name || iss };
  if (jwks) {
    try {
      body.jwks = JSON.parse(jwks);
    } catch (err) {
      throw new Error(`${prefix}_JWKS is not valid JSON: ${err.message}`);
    }
  } else {
    body.jwks_uri = jwksUri;
  }
  return body;
}

// Trust WALLET_ATTESTATION_* at the reference auth server. Its provider registry is shared
// by all tenants and survives restarts, so an existing entry for the iss is updated.
async function initializeWalletAttestation() {
  try {
    const body = walletProviderBody(
      "WALLET_ATTESTATION", WALLET_ATTESTATION_ISS, WALLET_ATTESTATION_JWKS,
      WALLET_ATTESTATION_JWKS_URI, WALLET_ATTESTATION_NAME,
    );
    if (!body) {
      return;
    }
    const url = `${AUTHSERVER_ADMIN_URL}/admin/wallet-providers`;
    const headers = { Authorization: "Bearer " + ADMIN_MANAGE_AUTH_TOKEN };
    try {
      await axios.post(url, body, { headers });
      logger.info(`Wallet attestation provider registered: ${body.iss}`);
    } catch (err) {
      if (err?.response?.status !== 409) {
        throw err;
      }
      const { data: providers } = await axios.get(url, { headers });
      const existing = providers.find((p) => p.iss === body.iss);
      const { data: updated } = await axios.patch(
        `${url}/${existing.id}`, { ...body, active: true }, { headers },
      );
      // PATCH ignores null fields, so it cannot remove the other key source.
      if (updated.jwks && updated.jwks_uri) {
        logger.warn(
          `Wallet attestation provider ${body.iss} has both jwks and jwks_uri; ` +
          "the auth server uses the inline jwks. Delete the provider to switch.",
        );
      }
      logger.info(`Wallet attestation provider updated: ${body.iss}`);
    }
  } catch (err) {
    const detail = err?.response?.data ? JSON.stringify(err.response.data) : err.message;
    logger.error(`Wallet attestation provider registration failed: ${detail}`);
  }
}

// Trust KEY_ATTESTATION_* at the issuer tenant, which enables the attestation proof type.
async function initializeKeyAttestation() {
  try {
    const body = walletProviderBody(
      "KEY_ATTESTATION", KEY_ATTESTATION_ISS, KEY_ATTESTATION_JWKS,
      KEY_ATTESTATION_JWKS_URI, KEY_ATTESTATION_NAME,
    );
    if (!body) {
      if (KEY_ATTESTATION_REQUIRED) {
        logger.error("KEY_ATTESTATION_REQUIRED=true but KEY_ATTESTATION_* is not set: offering jwt proofs only");
      }
      return;
    }
    await postAdminApi(token, "/oid4vci/wallet-providers", body);
    keyAttestationEnabled = true;
    logger.info(
      `Key attestation provider registered: ${body.iss} ` +
      `(key attestation ${KEY_ATTESTATION_REQUIRED ? "required" : "optional"})`,
    );
  } catch (err) {
    logger.error(`Key attestation provider registration failed, offering jwt proofs only: ${err.message}`);
  }
}

// Configure a Keycloak realm for the tenant (AUTH_SERVER=keycloak).
// One realm per issuer tenant. Keycloak runs the extension in oid4vc/auth_servers/keycloak:
// it authenticates the wallet (optionally with wallet attestation), requires
// DPoP, and redeems the pre-authorized code on the issuer's admin API.
async function initializeKeycloak() {
  try {
    const tokenRes = await axios.post(
      `${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token`,
      new URLSearchParams({
        grant_type: "password",
        client_id: "admin-cli",
        username: KEYCLOAK_ADMIN_USERNAME,
        password: KEYCLOAK_ADMIN_PASSWORD,
      }),
    );
    const headers = { Authorization: `Bearer ${tokenRes.data.access_token}` };

    const attesterConfigured = Boolean(
      KEYCLOAK_WALLET_CLIENT_ID && (WALLET_ATTESTATION_JWKS || WALLET_ATTESTATION_JWKS_URI)
    );
    if (KEYCLOAK_REQUIRE_ATTESTATION && !attesterConfigured) {
      logger.warn(
        "KEYCLOAK_REQUIRE_ATTESTATION=true but no KEYCLOAK_WALLET_CLIENT_ID and " +
        "WALLET_ATTESTATION_JWKS / WALLET_ATTESTATION_JWKS_URI: all token requests will be rejected"
      );
    }

    const realm = {
      realm: KEYCLOAK_REALM,
      displayName: `OID4VCI issuer ${WALLET_ID}`,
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
        "oid4vci.credential.issuer": `${ISSUER_NGROK_URL}/tenant/${WALLET_ID}`,
        "oid4vci.require.client.attestation": String(KEYCLOAK_REQUIRE_ATTESTATION),
        "oid4vci.require.dpop": String(KEYCLOAK_REQUIRE_DPOP),
        "oid4vci.anonymous.client.id": KEYCLOAK_ANONYMOUS_CLIENT_ID,
        "oid4vci.holder.username": "oid4vci-holder",
        "oid4vci.refresh.tokens": "true",
        "oid4vci.refresh.token.lifespan": String(KEYCLOAK_REFRESH_TOKEN_LIFESPAN),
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
        config: WALLET_ATTESTATION_JWKS_URI
          ? { useJwksUrl: "true", jwksUrl: WALLET_ATTESTATION_JWKS_URI }
          : { useJwksUrl: "false", publicKeySignatureVerifier: WALLET_ATTESTATION_JWKS },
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
    await addRefreshClientHint(headers);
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

// Wallets using the anonymous client never learn its client_id, so their
// refresh requests carry none. The extension's "oid4vci-refresh-client-hint"
// client authenticator identifies the client from the refresh token; it must
// run first in the realm's client authentication flow. Keycloak's built-in
// "clients" flow can't be modified, so copy it, add the hint to the copy and
// make the copy the realm's client authentication flow.
const KEYCLOAK_CLIENT_AUTH_FLOW = "clients-oid4vci";

async function addRefreshClientHint(headers) {
  const realmUrl = `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}`;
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

// Configure the Issuer to use the use the Auth server and define issuer metadata.
async function initializeIssuerMetadata() {
  try {
    const commonHeaders = {
      accept: "application/json",
      "Content-Type": "application/json",
      "Authorization": "Bearer " + token.token,
    };
    if (API_KEY) {
      commonHeaders["X-API-KEY"] = API_KEY;
    }

    const authorizationServers = {
      reference: [
        {
          type: "reference",
          public_url: `${AUTHSERVER_NGROK_URL}/tenants/${WALLET_ID}`,
          //private_url: `http://auth-server:9001/tenants/${WALLET_ID}`,
          auth_type: "client_secret_basic",
          client_credentials: {
            client_id: "client1",
            client_secret: TENANT_SECRET
          }
        }
      ],
      // Keycloak redeems codes on the issuer admin API, authenticated with a
      // client assertion signed by the realm key (private_key_jwt, the default).
      keycloak: [
        {
          type: "keycloak",
          public_url: `${KEYCLOAK_NGROK_URL}/realms/${KEYCLOAK_REALM}`,
          private_url: `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`,
          require_dpop: KEYCLOAK_REQUIRE_DPOP
        }
      ],
      builtin: [],
    }[AUTH_SERVER];
    if (!authorizationServers) {
      throw new Error(`Unknown AUTH_SERVER '${AUTH_SERVER}' (reference | keycloak | builtin)`);
    }
    const payload = { authorization_servers: authorizationServers };

    const response = await axios.put(
      `${API_BASE_URL}/oid4vci/issuer/configuration`,
      payload,
      { headers: commonHeaders }
    );
    logger.info("Issuer metadata initialized:", response.data);
  } catch (err) {
    logger.error("Issuer metadata initialization failed:", err?.response?.data || err.message);
  }
}

// The JWT VC, the DID-signed SD-JWT, and their status lists share this DID.
let issuerDID = null;
async function initializeSigningDid() {
  try {
    const commonHeaders = {
      accept: "application/json",
      "Content-Type": "application/json",
      "Authorization": "Bearer " + token.token,
    }
    const createDidUrl = `${API_BASE_URL}/did/jwk/create`;
    const createDidOptions = {
      method: "POST",
      headers: commonHeaders,
      body: JSON.stringify({
        key_type: "p256",
      }),
    };
    logger.info(`Posting Create DID Request to: ${createDidUrl}`);
    logger.info("Request options", createDidOptions);
    const didData = await fetchApiData(createDidUrl, createDidOptions);
    const { did } = didData;
    issuerDID = did;
    logger.info(`Created signing DID: ${issuerDID}`);
  } catch (err) {
    logger.error("Signing DID initialization failed:", err?.response?.data || err.message);
  }
}

const execFileAsync = promisify(execFile);
async function issueDemoCertificate(csrPem, extensions, days) {
  const dir = await mkdtemp(path.join(tmpdir(), "demo-signer-"));
  try {
    const file = (name) => path.join(dir, name);
    await writeFile(file("iaca.pem"), iaca_certificate_pem);
    await writeFile(file("iaca.key"), iaca_private_key_pem, { mode: 0o600 });
    await writeFile(file("ds.csr"), csrPem);
    await writeFile(
      file("ds.ext"),
      [
        "keyUsage = critical, digitalSignature",
        "subjectKeyIdentifier = hash",
        "authorityKeyIdentifier = keyid",
        ...extensions,
        "",
      ].join("\n")
    );
    await execFileAsync("openssl", [
      "x509", "-req", "-in", file("ds.csr"),
      "-CA", file("iaca.pem"), "-CAkey", file("iaca.key"),
      "-set_serial", "0x" + randomBytes(16).toString("hex"),
      "-days", String(days), "-sha256", "-extfile", file("ds.ext"),
      "-out", file("ds.pem"),
    ]);
    return await readFile(file("ds.pem"), "utf8");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function provisionDemoSigningKey({ commonName, purpose, anchorPurpose, extensions, days }) {
  const { multikey } = await postAdminApi(token, "/wallet/keys", { alg: "p256" });
  const { csr } = await postAdminApi(token, "/x509/csr", {
    multikey,
    subject: {
      common_name: commonName,
      organization: "ACA-Py OID4VC Demo",
      country: "CA",
    },
  });
  const certificate = await issueDemoCertificate(csr, extensions, days);
  await postAdminApi(token, "/x509/certificates", {
    chain: certificate + iaca_certificate_pem,
    purpose,
  });
  await postAdminApi(token, "/x509/trust-anchors", {
    certificate_pem: iaca_certificate_pem,
    purpose: anchorPurpose,
  });
  logger.info(`Provisioned ${purpose} signing key: ${multikey}`);
  return multikey;
}

let mdocMultikey = null;
async function initializeMdocSigningKey() {
  try {
    mdocMultikey = await provisionDemoSigningKey({
      commonName: "ACA-Py OID4VC Demo Document Signer (TEST ONLY)",
      purpose: "mdoc_ds",
      anchorPurpose: "iaca",
      extensions: [
        "extendedKeyUsage = critical, 1.0.18013.5.1.2",
        "issuerAltName = URI:https://issuer.example.com",
        "crlDistributionPoints = URI:https://issuer.example.com/crl",
      ],
      days: 365,
    });
  } catch (err) {
    logger.error(`mDOC signing key initialization failed: ${err.message}`);
  }
}

let sdJwtMultikey = null;
function sdJwtIssuerId() {
  return new URL(`/tenant/${WALLET_ID}`, ISSUER_NGROK_URL).href;
}

async function initializeSdJwtSigningKey() {
  try {
    sdJwtMultikey = await provisionDemoSigningKey({
      commonName: "ACA-Py OID4VC Demo SD-JWT Signer (TEST ONLY)",
      purpose: "sd_jwt_vc_issuer",
      anchorPurpose: "sd_jwt_vc_ca",
      extensions: [`subjectAltName = URI:${sdJwtIssuerId()}`],
      // SD-JWT credentials are valid for one year from issuance, not startup.
      days: 730,
    });
  } catch (err) {
    logger.error(`SD-JWT signing key initialization failed: ${err.message}`);
  }
}

// did:jwk of a P-256 wallet key, from its multikey ("z" + base58btc(0x8024 + compressed point)).
// The issuer signs with a did:jwk verification method; for a key created through
// /wallet/keys it finds the key from the public JWK in the DID.
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function p256MultikeyToDidJwk(multikey) {
  if (!multikey.startsWith("z")) {
    throw new Error(`Multikey is not base58btc ("z" prefix): ${multikey}`);
  }
  let n = 0n;
  for (const c of multikey.slice(1)) {
    const digit = BASE58_ALPHABET.indexOf(c);
    if (digit < 0) {
      throw new Error(`Invalid base58 character "${c}" in multikey: ${multikey}`);
    }
    n = n * 58n + BigInt(digit);
  }
  const bytes = Buffer.from(n.toString(16).padStart(70, "0"), "hex");
  if (bytes[0] !== 0x80 || bytes[1] !== 0x24 || bytes.length !== 35) {
    throw new Error(`Not a P-256 multikey: ${multikey}`);
  }
  const point = ECDH.convertKey(bytes.subarray(2), "prime256v1", undefined, undefined, "uncompressed");
  const jwk = {
    crv: "P-256",
    kty: "EC",
    x: point.subarray(1, 33).toString("base64url"),
    y: point.subarray(33).toString("base64url"),
  };
  return "did:jwk:" + Buffer.from(JSON.stringify(jwk)).toString("base64url");
}

// OID4VP verifier identity. Without one the issuer signs presentation requests with a
// did:jwk (kid header), which wallets that only accept x5c-signed requests (Multipaz) treat
// as unsigned: they ignore client_id and put "web-origin:" in the KB-JWT aud.
// With it, requests carry the certificate as x5c and client_id = x509_san_dns:<issuer host>.
// The identity is per tenant, so it applies to every presentation type of the demo.
async function initializeVerifierIdentity() {
  try {
    const dnsName = new URL(ISSUER_NGROK_URL).hostname;
    const { multikey } = await postAdminApi(token, "/wallet/keys", { alg: "p256" });
    const { csr } = await postAdminApi(token, "/x509/csr", {
      multikey,
      subject: {
        common_name: "ACA-Py OID4VC Demo Verifier (TEST ONLY)",
        organization: "ACA-Py OID4VC Demo",
        country: "CA",
      },
    });
    // x509_san_dns: the dNSName SAN must equal the client_id and the response_uri host.
    const certificate = await issueDemoCertificate(csr, [`subjectAltName = DNS:${dnsName}`], 365);
    await postAdminApi(token, "/oid4vp/x509-identity", {
      // Leaf only: the x5c of a request must not include the trust anchor (the demo IACA).
      cert_chain_pem: certificate,
      verification_method: `${p256MultikeyToDidJwk(multikey)}#0`,
      client_id: dnsName,
    });
    logger.info(`Registered OID4VP verifier identity: x509_san_dns:${dnsName}`);
  } catch (err) {
    logger.error(`OID4VP verifier identity initialization failed: ${err.message}`);
  }
}

// Creates each issuance option's supported credential and, except for mDL, its status list.
// An option whose signer is missing or whose setup fails stays unset and is rejected on issue.
async function initializeCredentialConfigurations() {
  const configure = async (label, signerReady, setup) => {
    if (!signerReady) {
      logger.error(`${label} is not available: its signing key or DID failed to initialize.`);
      return;
    }
    try {
      await setup();
      logger.info(`Configured ${label}`);
    } catch (err) {
      logger.error(`${label} configuration failed: ${err.message}`);
    }
  };

  await configure("JWT VC", issuerDID, async () => {
    const { supported_cred_id } = await postAdminApi(token, "/oid4vci/credential-supported/create/jwt", jwtVcSupportedCredential());
    const { id } = await postAdminApi(token, "/status-list/defs", statusListDefinition(supported_cred_id, {
      issuer_did: issuerDID,
      verification_method: issuerDID + "#0",
      list_type: "w3c",
    }));
    jwtStatusListID = id;
    jwtVcSupportedCredID = supported_cred_id;
  });

  for (const variant of Object.values(sdJwtVariants)) {
    const useMultikey = variant.signer === "multikey";
    await configure(variant.label, useMultikey ? sdJwtMultikey : issuerDID, async () => {
      const { supported_cred_id } = await postAdminApi(token, "/oid4vci/credential-supported/create/sd-jwt", sdJwtSupportedCredential(variant.configId));
      const signer = useMultikey
        ? { issuer_id: sdJwtIssuerId(), signing_multikey: sdJwtMultikey, certificate_purpose: "sd_jwt_vc_issuer" }
        : { issuer_did: issuerDID, verification_method: issuerDID + "#0" };
      const { id } = await postAdminApi(token, "/status-list/defs", statusListDefinition(supported_cred_id, {
        ...signer,
        list_type: "ietf",
        token_format: "jwt",
      }));
      variant.statusListID = id;
      variant.supportedCredID = supported_cred_id;
    });
  }

  await configure("mDL", mdocMultikey, async () => {
    ({ supported_cred_id: mdocSupportedCredID } = await postAdminApi(token, "/oid4vci/credential-supported/create/mso-mdoc", mdocSupportedCredential()));
  });
}

// Sets up the issuer wallet and everything the issuance flows need.
export async function initialize() {
  await createIssuerWallet();
  logger.info(`Authorization server: ${AUTH_SERVER}`);
  if (AUTH_SERVER === "reference") {
    await initializeAuthServer();
    await initializeWalletAttestation();
  } else if (AUTH_SERVER === "keycloak") {
    await initializeKeycloak();
  }
  await initializeIssuerMetadata();
  await initializeSigningDid();
  await initializeMdocSigningKey();
  await initializeSdJwtSigningKey();
  await initializeVerifierIdentity();
  await initializeKeyAttestation();
  await initializeCredentialConfigurations();

  return {
    token,
    issuerDID,
    sdJwtMultikey,
    mdocMultikey,
    sdJwtIssuerId: sdJwtIssuerId(),
    jwtVcSupportedCredID,
    jwtStatusListID,
    mdocSupportedCredID,
    sdJwtVariants,
  };
}
