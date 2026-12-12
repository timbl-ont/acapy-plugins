// Authorization server modules, selected by AUTH_SERVER. Each exports
//   initialize({ walletId, logger })    set up the AS for the issuer tenant
//   authorizationServers({ walletId })  the issuer's authorization_servers config

import * as builtin from "./builtin.js";
import * as keycloak from "./keycloak.js";
import * as reference from "./reference.js";

const modules = { builtin, keycloak, reference };

export function authServerModule(name) {
  const module = modules[name];
  if (!module) {
    throw new Error(`Unknown AUTH_SERVER '${name}' (${Object.keys(modules).join(" | ")})`);
  }
  return module;
}
