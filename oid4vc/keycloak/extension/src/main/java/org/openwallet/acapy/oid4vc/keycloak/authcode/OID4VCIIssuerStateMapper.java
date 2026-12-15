package org.openwallet.acapy.oid4vc.keycloak.authcode;

import java.util.List;

import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.endpoints.AuthorizationEndpoint;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.TokenIntrospectionTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.AccessToken;

import org.openwallet.acapy.oid4vc.keycloak.common.OID4VCIConfig;

/**
 * Access token mapper for wallet clients in the OID4VCI authorization code flow.
 * <ul>
 *   <li>Copies the Credential Offer's {@code issuer_state}, which the wallet sends
 *       in its (pushed) authorization request, into an access token claim
 *       (realm attribute {@code oid4vci.issuer.state.claim}, default
 *       {@code issuer_state}). The plugin finds the exchange by it.
 *       Keycloak keeps unknown authorization request parameters as client-session
 *       notes ({@code client_request_param_<name>}); its built-in User Session
 *       Note mapper only reads user-session notes.</li>
 *   <li>Adds the realm's credential issuer ({@code oid4vci.credential.issuer}) to
 *       the audience, which the plugin requires. The pre-authorized code grant
 *       adds it in code; standard-flow tokens need this mapper.</li>
 * </ul>
 * For a wallet client, the {@code issuer_state} claim also gets the token a
 * sessionless refresh token (the {@code acapy-oid4vci} refresh token provider).
 * Refreshed tokens have no authorization request, so that provider carries
 * {@code issuer_state} over itself.
 */
public class OID4VCIIssuerStateMapper extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, TokenIntrospectionTokenMapper {

    public static final String PROVIDER_ID = "oid4vci-issuer-state-mapper";
    /** Authorization request parameter carrying the Credential Offer's issuer_state. */
    private static final String ISSUER_STATE_PARAM = "issuer_state";
    private static final String ISSUER_STATE_NOTE =
            AuthorizationEndpoint.LOGIN_SESSION_NOTE_ADDITIONAL_REQ_PARAMS_PREFIX + ISSUER_STATE_PARAM;

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayCategory() {
        return TOKEN_MAPPER_CATEGORY;
    }

    @Override
    public String getDisplayType() {
        return "OID4VCI issuer_state and credential issuer audience";
    }

    @Override
    public String getHelpText() {
        return "Copies the issuer_state of the wallet's authorization request into the access token and adds "
                + "the realm's credential issuer (oid4vci.credential.issuer) to the audience.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }

    @Override
    public AccessToken transformAccessToken(AccessToken token, ProtocolMapperModel mappingModel,
                                            KeycloakSession session, UserSessionModel userSession,
                                            ClientSessionContext clientSessionCtx) {
        apply(token, mappingModel, clientSessionCtx);
        return token;
    }

    @Override
    public AccessToken transformIntrospectionToken(AccessToken token, ProtocolMapperModel mappingModel,
                                                   KeycloakSession session, UserSessionModel userSession,
                                                   ClientSessionContext clientSessionCtx) {
        apply(token, mappingModel, clientSessionCtx);
        return token;
    }

    private static void apply(AccessToken token, ProtocolMapperModel mappingModel,
                              ClientSessionContext clientSessionCtx) {
        OID4VCIConfig config = OID4VCIConfig.of(clientSessionCtx.getClientSession().getRealm());
        String issuerState = issuerState(clientSessionCtx);
        if (issuerState != null) {
            token.setOtherClaims(config.issuerStateClaim, issuerState);
        }
        if (config.credentialIssuer != null) {
            token.addAudience(config.credentialIssuer);
        }
    }

    /** The issuer_state of the authorization request behind this client session, if any. */
    private static String issuerState(ClientSessionContext clientSessionCtx) {
        String issuerState = clientSessionCtx.getClientSession().getNote(ISSUER_STATE_NOTE);
        return issuerState == null || issuerState.isBlank() ? null : issuerState;
    }
}
