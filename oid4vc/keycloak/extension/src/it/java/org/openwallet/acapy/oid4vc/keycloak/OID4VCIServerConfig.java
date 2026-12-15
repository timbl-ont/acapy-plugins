package org.openwallet.acapy.oid4vc.keycloak;

import org.keycloak.testframework.server.KeycloakServerConfig;
import org.keycloak.testframework.server.KeycloakServerConfigBuilder;

import org.openwallet.acapy.oid4vc.keycloak.authcode.OID4VCIAdminResourceProviderFactory;

/**
 * The Keycloak server of every integration test (one server for all): the
 * extension deployed from this project, and no periodic scope sync, so tests
 * see only the syncs they trigger.
 */
public class OID4VCIServerConfig implements KeycloakServerConfig {
    @Override
    public KeycloakServerConfigBuilder configure(KeycloakServerConfigBuilder config) {
        return config.dependencyCurrentProject()
                .spiOption("admin-realm-restapi-extension", OID4VCIAdminResourceProviderFactory.PROVIDER_ID,
                        "scope-sync-interval", "0");
    }
}
