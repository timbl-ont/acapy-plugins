// Reference authorization server (oid4vc/auth_server), AUTH_SERVER=reference,
// the default (../demo).

import axios from "axios";

const AUTHSERVER_NGROK_URL = process.env.AUTHSERVER_NGROK_URL;
const ADMIN_MANAGE_AUTH_TOKEN = process.env.ADMIN_MANAGE_AUTH_TOKEN;
const TENANT_SECRET = process.env.TENANT_SECRET;

const AUTHSERVER = "http://auth-server:9000";

// Configure Auth server tenant
export async function initialize({ walletId, logger }) {
  try {
    const commonHeaders = {
      accept: "application/json",
      "Authorization": "Bearer " + ADMIN_MANAGE_AUTH_TOKEN,
      "Content-Type": "application/json",
    };

    // Create tenant
    const tenantRes = await axios.post(
      `${AUTHSERVER}/admin/tenants`,
      {
        uid: walletId,
        name: "tenant1",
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
      `${AUTHSERVER}/admin/tenants/${walletId}/keys`,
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
      `${AUTHSERVER}/admin/tenants/${walletId}/clients`,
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

// The issuer's authorization_servers configuration.
export function authorizationServers({ walletId }) {
  return [
    {
      type: "reference",
      public_url: `${AUTHSERVER_NGROK_URL}/tenants/${walletId}`,
      private_url: `http://auth-server:9001/tenants/${walletId}`,
      auth_type: "client_secret_basic",
      client_credentials: {
        client_id: "client1",
        client_secret: TENANT_SECRET
      }
    }
  ];
}
