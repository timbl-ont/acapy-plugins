package org.openwallet.acapy.oid4vc.keycloak.common;

import java.net.URI;
import java.net.URISyntaxException;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;

import org.jboss.logging.Logger;

/**
 * Per-realm configuration, read from realm attributes so each realm (one per
 * issuer tenant) can point at its own plugin instance, and the access token
 * claims both flows share.
 */
public final class OID4VCIConfig {

    private static final Logger LOGGER = Logger.getLogger(OID4VCIConfig.class);

    /**
     * Plugin redeem endpoint on its admin API (required), e.g.
     * http://issuer:3001/oid4vci/pre-auth/redeem. The same endpoint serves all
     * tenants; the tenant is the credential issuer named in the request.
     */
    public static final String REDEEM_URL = "oid4vci.redeem.url";
    /**
     * How Keycloak authenticates to the redeem endpoint: private_key_jwt (default,
     * realm key), client_secret_jwt or client_secret_post.
     */
    public static final String REDEEM_CLIENT_AUTH = "oid4vci.redeem.client.auth";
    /** Client id presented to the plugin (default: the realm issuer URL). */
    public static final String REDEEM_CLIENT_ID = "oid4vci.redeem.client.id";
    /** Secret for the client_secret_* methods; may be a ${vault.key} reference. */
    public static final String REDEEM_CLIENT_SECRET = "oid4vci.redeem.client.secret";
    /**
     * Credential Issuer Identifier of the plugin tenant (required). Added to the
     * access token audience, and names the tenant in redeem requests.
     */
    public static final String CREDENTIAL_ISSUER = "oid4vci.credential.issuer";
    /** Require attestation-based client authentication (default true). */
    public static final String REQUIRE_CLIENT_ATTESTATION = "oid4vci.require.client.attestation";
    /** Require a DPoP proof and issue DPoP-bound tokens (default true). */
    public static final String REQUIRE_DPOP = "oid4vci.require.dpop";
    /**
     * Public client used for wallets that do not present a client attestation.
     * Only honoured when client attestation is not required; unset means such
     * requests are rejected.
     */
    public static final String ANONYMOUS_CLIENT_ID = "oid4vci.anonymous.client.id";
    /** Username of the generic, credential-less holder user (default oid4vci-holder). */
    public static final String HOLDER_USERNAME = "oid4vci.holder.username";
    /** Access token claim carrying the plugin exchange refresh_id (default refresh_id). */
    public static final String REFRESH_ID_CLAIM = "oid4vci.refresh.id.claim";
    /**
     * Access token claim carrying the Credential Offer's issuer_state in the
     * authorization code flow (default issuer_state). Must match the plugin's
     * issuer_state_claim setting.
     */
    public static final String ISSUER_STATE_CLAIM = "oid4vci.issuer.state.claim";
    /**
     * Client attribute marking a wallet client of the authorization code flow
     * ("true"): it gets the credential scopes and long-lived refresh tokens.
     */
    public static final String WALLET_CLIENT = "oid4vci.wallet.client";
    /**
     * Where the scope sync reads the issuer metadata, e.g. an internal address
     * (default: the credential issuer's well-known metadata URL). The metadata
     * must still name the realm's credential issuer.
     */
    public static final String ISSUER_METADATA_URL = "oid4vci.issuer.metadata.url";
    /** Issue refresh tokens (default true). */
    public static final String REFRESH_TOKENS = "oid4vci.refresh.tokens";
    /**
     * Refresh token lifetime in seconds (default one year). Absolute: rotated
     * refresh tokens keep the expiry of the first one.
     */
    public static final String REFRESH_TOKEN_LIFESPAN = "oid4vci.refresh.token.lifespan";
    /** Timeout for the redeem call in milliseconds (default 5000). */
    public static final String REDEEM_TIMEOUT_MS = "oid4vci.redeem.timeout.ms";

    /**
     * Access token claim with the credential configuration ids a pre-authorized
     * code grants; refresh tokens carry it over.
     */
    public static final String CREDENTIAL_CONFIGURATION_IDS_CLAIM = "credential_configuration_ids";

    public final URI redeemUrl;
    public final String redeemClientAuth;
    public final String redeemClientId;
    public final String redeemClientSecret;
    public final String credentialIssuer;
    public final String issuerMetadataUrl;
    public final boolean requireClientAttestation;
    public final boolean requireDpop;
    public final String anonymousClientId;
    public final String holderUsername;
    public final String refreshIdClaim;
    public final String issuerStateClaim;
    public final int redeemTimeoutMs;
    public final boolean refreshTokens;
    public final int refreshTokenLifespan;

    private OID4VCIConfig(RealmModel realm) {
        this.redeemUrl = httpUrl(realm, REDEEM_URL, realm.getAttribute(REDEEM_URL));
        this.redeemClientAuth = orDefault(realm.getAttribute(REDEEM_CLIENT_AUTH), "private_key_jwt");
        this.redeemClientId = trimToNull(realm.getAttribute(REDEEM_CLIENT_ID));
        this.redeemClientSecret = trimToNull(realm.getAttribute(REDEEM_CLIENT_SECRET));
        this.credentialIssuer = trimToNull(realm.getAttribute(CREDENTIAL_ISSUER));
        URI metadataUrl = httpUrl(realm, ISSUER_METADATA_URL, realm.getAttribute(ISSUER_METADATA_URL));
        this.issuerMetadataUrl = metadataUrl == null ? null : metadataUrl.toString();
        this.requireClientAttestation = bool(realm.getAttribute(REQUIRE_CLIENT_ATTESTATION), true);
        this.requireDpop = bool(realm.getAttribute(REQUIRE_DPOP), true);
        this.anonymousClientId = trimToNull(realm.getAttribute(ANONYMOUS_CLIENT_ID));
        this.holderUsername = orDefault(realm.getAttribute(HOLDER_USERNAME), "oid4vci-holder");
        this.refreshIdClaim = orDefault(realm.getAttribute(REFRESH_ID_CLAIM), "refresh_id");
        this.issuerStateClaim = orDefault(realm.getAttribute(ISSUER_STATE_CLAIM), "issuer_state");
        this.redeemTimeoutMs = intOr(realm.getAttribute(REDEEM_TIMEOUT_MS), 5000);
        this.refreshTokens = bool(realm.getAttribute(REFRESH_TOKENS), true);
        this.refreshTokenLifespan = intOr(realm.getAttribute(REFRESH_TOKEN_LIFESPAN), 31_536_000);
    }

    public static OID4VCIConfig of(RealmModel realm) {
        return new OID4VCIConfig(realm);
    }

    public boolean isComplete() {
        return redeemUrl != null && credentialIssuer != null;
    }

    /** Whether the client is a wallet client of the authorization code flow. */
    public static boolean isWalletClient(ClientModel client) {
        return client != null && bool(client.getAttribute(WALLET_CLIENT), false);
    }

    /** An absolute http(s) URL, or null (logged) when the attribute is unusable. */
    private static URI httpUrl(RealmModel realm, String attribute, String value) {
        String trimmed = trimToNull(value);
        if (trimmed == null) {
            return null;
        }
        try {
            URI uri = new URI(trimmed);
            String scheme = uri.getScheme();
            if (uri.getHost() == null || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))) {
                throw new URISyntaxException(trimmed, "not an absolute http(s) URL");
            }
            return uri;
        } catch (URISyntaxException e) {
            LOGGER.warnf("Realm '%s': ignoring invalid %s '%s': %s", realm.getName(), attribute, trimmed,
                    e.getReason());
            return null;
        }
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static String orDefault(String value, String fallback) {
        String trimmed = trimToNull(value);
        return trimmed == null ? fallback : trimmed;
    }

    private static boolean bool(String value, boolean fallback) {
        String trimmed = trimToNull(value);
        return trimmed == null ? fallback : Boolean.parseBoolean(trimmed);
    }

    private static int intOr(String value, int fallback) {
        try {
            String trimmed = trimToNull(value);
            return trimmed == null ? fallback : Integer.parseInt(trimmed);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
