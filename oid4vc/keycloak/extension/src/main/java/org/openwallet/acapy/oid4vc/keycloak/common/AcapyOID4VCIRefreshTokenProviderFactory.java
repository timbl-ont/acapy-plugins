package org.openwallet.acapy.oid4vc.keycloak.common;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProviderFactory;

/** Registers {@link AcapyOID4VCIRefreshTokenProvider}. */
public class AcapyOID4VCIRefreshTokenProviderFactory implements RefreshTokenProviderFactory {

    public static final String PROVIDER_ID = "acapy-oid4vci";

    @Override
    public RefreshTokenProvider create(KeycloakSession session) {
        return new AcapyOID4VCIRefreshTokenProvider(session);
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public int order() {
        // Ahead of Keycloak's default (0) and OID4VCI (10) providers; supports()
        // only matches pre-authorized code tokens and authorization code tokens
        // of wallet clients that carry an issuer_state.
        return 100;
    }
}
