package org.openwallet.acapy.oid4vc.keycloak.authcode;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import jakarta.ws.rs.core.Response;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.keycloak.admin.client.Keycloak;
import org.keycloak.representations.RefreshToken;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.ProtocolMapperRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.testframework.annotations.InjectAdminClient;
import org.keycloak.testframework.annotations.InjectHttpServer;
import org.keycloak.testframework.annotations.InjectKeycloakUrls;
import org.keycloak.testframework.annotations.InjectRealm;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.realm.ClientBuilder;
import org.keycloak.testframework.realm.ManagedRealm;
import org.keycloak.testframework.realm.RealmBuilder;
import org.keycloak.testframework.realm.RealmConfig;
import org.keycloak.testframework.realm.UserBuilder;
import org.keycloak.testframework.server.KeycloakUrls;
import org.keycloak.util.JsonSerialization;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import org.openwallet.acapy.oid4vc.keycloak.OID4VCIServerConfig;
import org.openwallet.acapy.oid4vc.keycloak.OID4VCITestSupport.Wallet;
import org.openwallet.acapy.oid4vc.keycloak.common.AcapyOID4VCIRefreshTokenProviderFactory;
import org.openwallet.acapy.oid4vc.keycloak.common.OID4VCIConfig;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.openwallet.acapy.oid4vc.keycloak.OID4VCITestSupport.assertAudience;
import static org.openwallet.acapy.oid4vc.keycloak.OID4VCITestSupport.claims;
import static org.openwallet.acapy.oid4vc.keycloak.OID4VCITestSupport.json;
import static org.openwallet.acapy.oid4vc.keycloak.OID4VCITestSupport.parseForm;

/**
 * The authorization code flow of a wallet client: the scope sync from the
 * issuer metadata (served by a stub on the test framework's HTTP server), the
 * issuer_state mapper, sessionless refresh of authorization code tokens, and
 * authorization_details, which only the pre-authorized code grant accepts.
 * <p>
 * The wallet side (PAR with PKCE and DPoP, the login form, the token request)
 * is driven over HTTP; cookies are handled by hand because Keycloak marks them
 * Secure and the test server runs on plain http.
 */
@KeycloakIntegrationTest(config = OID4VCIServerConfig.class)
public class OID4VCIAuthorizationCodeTest {

    // The test framework's HttpServer listens on 127.0.0.1:8500.
    static final String CREDENTIAL_ISSUER = "http://127.0.0.1:8500/tenant/t1";
    /** Where the scope sync looks by default (OID4VCI §12.2.2 path insertion). */
    static final String METADATA_PATH = "/.well-known/openid-credential-issuer/tenant/t1";
    static final String INTERNAL_METADATA_PATH = "/internal/tenant/t1/metadata";
    static final String WALLET = "oid4vci-wallet";
    static final String OTHER_CLIENT = "not-a-wallet";
    static final String REDIRECT_URI = "https://wallet.example/cb";
    static final String USERNAME = "alice";
    static final String PASSWORD = "alice-password";
    static final String EMAIL = "alice@example.org";
    /** A client scope the sync did not create; never changed or attached by it. */
    static final String UNMANAGED_SCOPE = "legacy_cred";

    @InjectHttpServer
    HttpServer httpServer;

    @InjectRealm(config = WalletRealm.class)
    ManagedRealm realm;

    @InjectAdminClient
    Keycloak adminClient;

    @InjectKeycloakUrls
    KeycloakUrls keycloakUrls;

    private final HttpClient http = HttpClient.newHttpClient();
    private final SecureRandom random = new SecureRandom();
    private volatile Map<String, Object> metadata;
    private volatile int metadataStatus = 200;

    public static class WalletRealm implements RealmConfig {
        @Override
        public RealmBuilder configure(RealmBuilder realm) {
            ProtocolMapperRepresentation issuerState = new ProtocolMapperRepresentation();
            issuerState.setName("oid4vci issuer_state");
            issuerState.setProtocol("openid-connect");
            issuerState.setProtocolMapper(OID4VCIIssuerStateMapper.PROVIDER_ID);
            issuerState.setConfig(Map.of());
            return realm
                    .revokeRefreshToken(true)
                    .refreshTokenMaxReuse(0)
                    .attribute(OID4VCIConfig.CREDENTIAL_ISSUER, CREDENTIAL_ISSUER)
                    .users(UserBuilder.create(USERNAME).enabled(true).name("Alice", "Holder")
                            .email(EMAIL).emailVerified(true).password(PASSWORD))
                    .clients(
                            ClientBuilder.create(WALLET).publicClient()
                                    .redirectUris(REDIRECT_URI)
                                    .attribute(OID4VCIConfig.WALLET_CLIENT, "true")
                                    .attribute("require.pushed.authorization.requests", "true")
                                    .attribute("pkce.code.challenge.method", "S256")
                                    .attribute("dpop.bound.access.tokens", "true")
                                    .fullScopeEnabled(false)
                                    .defaultClientScopes("basic", "email")
                                    .protocolMappers(issuerState),
                            ClientBuilder.create(OTHER_CLIENT).publicClient()
                                    .redirectUris(REDIRECT_URI));
        }
    }

    @BeforeEach
    void reset() {
        metadataStatus = 200;
        metadata = metadata(Map.of("CredA", "cred_a", "CredB", "cred_b"));
        for (String path : List.of(METADATA_PATH, INTERNAL_METADATA_PATH)) {
            try {
                httpServer.removeContext(path);
            } catch (IllegalArgumentException ignored) {
                // not registered yet
            }
            httpServer.createContext(path, this::handleMetadata);
        }

        // Start every test from a realm without synced scopes.
        var scopes = realm.admin().clientScopes();
        for (ClientScopeRepresentation scope : scopes.findAll()) {
            if (scope.getAttributes() != null && "true".equals(scope.getAttributes().get(OID4VCIScopeSync.MANAGED))) {
                for (var client : realm.admin().clients().findAll()) {
                    var resource = realm.admin().clients().get(client.getId());
                    if (resource.getOptionalClientScopes().stream().anyMatch(s -> s.getId().equals(scope.getId()))) {
                        resource.removeOptionalClientScope(scope.getId());
                    }
                }
                scopes.get(scope.getId()).remove();
            }
        }
        if (scopes.findAll().stream().noneMatch(s -> UNMANAGED_SCOPE.equals(s.getName()))) {
            ClientScopeRepresentation legacy = new ClientScopeRepresentation();
            legacy.setName(UNMANAGED_SCOPE);
            legacy.setProtocol("openid-connect");
            try (Response response = scopes.create(legacy)) {
                assertEquals(201, response.getStatus());
            }
        }
    }

    private void handleMetadata(HttpExchange exchange) throws IOException {
        byte[] bytes = JsonSerialization.writeValueAsBytes(metadataStatus == 200 ? metadata : Map.of("error", "down"));
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(metadataStatus, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    /** Issuer metadata with the given configuration id → scope entries. */
    private static Map<String, Object> metadata(Map<String, String> scopes) {
        Map<String, Object> configurations = new LinkedHashMap<>();
        scopes.forEach((id, scope) -> configurations.put(id, Map.of("format", "dc+sd-jwt", "scope", scope)));
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("credential_issuer", CREDENTIAL_ISSUER);
        metadata.put("credential_endpoint", CREDENTIAL_ISSUER + "/credential");
        metadata.put("credential_configurations_supported", configurations);
        return metadata;
    }

    // --- Scope sync (K3) --------------------------------------------------------------------------------------

    @Test
    public void scopeSyncCopiesCredentialScopesToWalletClients() throws Exception {
        Map<String, Object> configurations = new LinkedHashMap<>();
        configurations.put("CredA", Map.of("format", "dc+sd-jwt", "scope", "cred_a"));
        configurations.put("CredB", Map.of("format", "mso_mdoc", "scope", "cred_b"));
        configurations.put("Legacy", Map.of("format", "jwt_vc_json", "scope", UNMANAGED_SCOPE));
        configurations.put("NoScope", Map.of("format", "jwt_vc_json"));
        configurations.put("BadScope", Map.of("format", "jwt_vc_json", "scope", "two words"));
        metadata.put("credential_configurations_supported", configurations);

        HttpResponse<String> response = syncScopes();
        assertEquals(200, response.statusCode(), response.body());
        Map<?, ?> result = json(response.body());
        assertEquals("http://127.0.0.1:8500" + METADATA_PATH, result.get("metadata_url"));
        assertEquals(List.of("cred_a", "cred_b", UNMANAGED_SCOPE), result.get("scopes"));
        assertEquals(List.of("cred_a", "cred_b"), result.get("created"));
        assertEquals(List.of(WALLET + ":cred_a", WALLET + ":cred_b"), result.get("attached"));
        assertEquals(List.of(), result.get("removed"));
        assertEquals(List.of(UNMANAGED_SCOPE), result.get("unmanaged"));

        // Empty scopes, in the token's scope, optional on the wallet client only
        ClientScopeRepresentation credA = clientScope("cred_a");
        assertEquals("true", credA.getAttributes().get("include.in.token.scope"));
        assertEquals("false", credA.getAttributes().get("display.on.consent.screen"));
        assertTrue(credA.getProtocolMappers() == null || credA.getProtocolMappers().isEmpty());
        assertEquals(Set.of("cred_a", "cred_b"), optionalCredentialScopes(WALLET));
        assertEquals(Set.of(), optionalCredentialScopes(OTHER_CLIENT));

        // Nothing to do the second time
        Map<?, ?> again = json(syncScopes().body());
        assertEquals(List.of(), again.get("created"));
        assertEquals(List.of(), again.get("attached"));
        assertEquals(List.of(), again.get("removed"));

        // A configuration removed from the metadata takes its scope with it
        configurations.remove("CredB");
        Map<?, ?> removed = json(syncScopes().body());
        assertEquals(List.of("cred_b"), removed.get("removed"));
        assertEquals(Set.of("cred_a"), optionalCredentialScopes(WALLET));
        assertNull(clientScope("cred_b"));
        assertNotNull(clientScope(UNMANAGED_SCOPE), "unmanaged scopes are never removed");
    }

    @Test
    public void scopeSyncKeepsScopesWhenTheMetadataCannotBeUsed() throws Exception {
        assertEquals(200, syncScopes().statusCode());

        metadata.put("credential_issuer", "https://another-issuer.example");
        HttpResponse<String> otherIssuer = syncScopes();
        assertEquals(502, otherIssuer.statusCode(), otherIssuer.body());
        assertEquals("scope_sync_failed", json(otherIssuer.body()).get("error"));
        // What was fetched stays in the log: the response must not echo it
        assertFalse(otherIssuer.body().contains("another-issuer"), otherIssuer.body());

        metadataStatus = 500;
        HttpResponse<String> down = syncScopes();
        assertEquals(502, down.statusCode(), down.body());
        assertEquals("scope_sync_failed", json(down.body()).get("error"));

        assertEquals(Set.of("cred_a", "cred_b"), optionalCredentialScopes(WALLET));
    }

    @Test
    public void scopeSyncReadsTheMetadataUrlOverride() throws Exception {
        String override = "http://127.0.0.1:8500" + INTERNAL_METADATA_PATH;
        setRealmAttribute(OID4VCIConfig.ISSUER_METADATA_URL, override);
        try {
            HttpResponse<String> response = syncScopes();
            assertEquals(200, response.statusCode(), response.body());
            assertEquals(override, json(response.body()).get("metadata_url"));
        } finally {
            setRealmAttribute(OID4VCIConfig.ISSUER_METADATA_URL, null);
        }
    }

    @Test
    public void scopeSyncGivesUpOnSlowOrOversizedMetadata() throws Exception {
        String slow = "/internal/slow-metadata";
        String large = "/internal/large-metadata";
        // A byte every 400 ms: no single read times out, but the whole fetch must
        serve(slow, out -> {
            for (int i = 0; i < 20; i++) {
                out.write(' ');
                out.flush();
                try {
                    Thread.sleep(400);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        });
        serve(large, out -> {
            byte[] chunk = new byte[64 * 1024];
            java.util.Arrays.fill(chunk, (byte) ' ');
            for (int i = 0; i < 20; i++) {
                out.write(chunk);
            }
        });
        setRealmAttribute(OID4VCIConfig.REDEEM_TIMEOUT_MS, "1000");
        try {
            setRealmAttribute(OID4VCIConfig.ISSUER_METADATA_URL, "http://127.0.0.1:8500" + slow);
            long start = System.nanoTime();
            HttpResponse<String> response = syncScopes();
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertEquals(502, response.statusCode(), response.body());
            assertTrue(elapsedMs < 4000, "gave up after " + elapsedMs + " ms");

            setRealmAttribute(OID4VCIConfig.ISSUER_METADATA_URL, "http://127.0.0.1:8500" + large);
            HttpResponse<String> tooLarge = syncScopes();
            assertEquals(502, tooLarge.statusCode(), tooLarge.body());
        } finally {
            setRealmAttribute(OID4VCIConfig.ISSUER_METADATA_URL, null);
            setRealmAttribute(OID4VCIConfig.REDEEM_TIMEOUT_MS, null);
            httpServer.removeContext(slow);
            httpServer.removeContext(large);
        }
    }

    @Test
    public void scopeSyncNeedsAnAdmin() throws Exception {
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(syncUrl()))
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(401, response.statusCode(), response.body());
    }

    // --- Authorization code tokens (K1, K4) --------------------------------------------------------------------

    @Test
    public void tokensCarryIssuerStateAndRefreshWithoutASession() throws Exception {
        syncScopes();
        Wallet wallet = new Wallet();
        Authorization authorization = authorize(wallet, "cred_a", "state-" + randomString());
        assertEquals(realm.getBaseUrl(), authorization.iss(), "RFC 9207 iss in the authorization response");
        HttpResponse<String> response = authorization.tokenResponse();
        assertEquals(200, response.statusCode(), response.body());
        Map<?, ?> token = json(response.body());
        assertEquals("DPoP", token.get("token_type"));
        assertTrue(scopes(token.get("scope")).contains("cred_a"), "scope " + token.get("scope"));

        Map<?, ?> access = claims((String) token.get("access_token"));
        assertEquals(authorization.issuerState(), access.get("issuer_state"));
        assertAudience(access, CREDENTIAL_ISSUER);
        assertTrue(scopes(access.get("scope")).contains("cred_a"));
        assertEquals(wallet.thumbprint(), ((Map<?, ?>) access.get("cnf")).get("jkt"));
        assertEquals(WALLET, access.get("azp"));
        assertEquals(EMAIL, access.get("email"));
        String sub = (String) access.get("sub");
        assertNotNull(sub);

        // The extension's long-lived, self-contained refresh token
        String refreshToken = (String) token.get("refresh_token");
        Map<?, ?> refreshClaims = claims(refreshToken);
        assertEquals(AcapyOID4VCIRefreshTokenProviderFactory.PROVIDER_ID, refreshClaims.get(RefreshToken.PROVIDER));
        assertEquals(authorization.issuerState(), refreshClaims.get("issuer_state"));
        assertTrue(((Number) token.get("refresh_expires_in")).longValue() > 300L * 24 * 3600,
                "refresh_expires_in " + token.get("refresh_expires_in"));

        HttpResponse<String> refreshed = refresh(wallet, refreshToken, null);
        assertEquals(200, refreshed.statusCode(), refreshed.body());
        Map<?, ?> refreshedToken = json(refreshed.body());
        Map<?, ?> refreshedAccess = claims((String) refreshedToken.get("access_token"));
        assertEquals(authorization.issuerState(), refreshedAccess.get("issuer_state"));
        assertTrue(scopes(refreshedAccess.get("scope")).contains("cred_a"), "scope " + refreshedAccess.get("scope"));
        assertAudience(refreshedAccess, CREDENTIAL_ISSUER);
        assertEquals(wallet.thumbprint(), ((Map<?, ?>) refreshedAccess.get("cnf")).get("jkt"));
        assertEquals(sub, refreshedAccess.get("sub"));
        assertNotEquals(refreshToken, refreshedToken.get("refresh_token"), "refresh token rotated");

        // The rotated-out refresh token is rejected
        HttpResponse<String> reused = refresh(wallet, refreshToken, null);
        assertEquals(400, reused.statusCode(), reused.body());
        assertEquals("invalid_grant", json(reused.body()).get("error"));
    }

    @Test
    public void refreshTokenIsBoundToTheWalletKey() throws Exception {
        syncScopes();
        Authorization authorization = authorize(new Wallet(), "cred_a", "state-" + randomString());
        String refreshToken = (String) json(authorization.tokenResponse().body()).get("refresh_token");
        HttpResponse<String> response = refresh(new Wallet(), refreshToken, null);
        assertEquals(400, response.statusCode(), response.body());
        assertEquals("invalid_grant", json(response.body()).get("error"));
    }

    @Test
    public void refreshCanNarrowButNotWidenTheScope() throws Exception {
        syncScopes();
        Wallet wallet = new Wallet();
        Authorization authorization = authorize(wallet, "cred_a cred_b", "state-" + randomString());
        String refreshToken = (String) json(authorization.tokenResponse().body()).get("refresh_token");

        // Narrowed access token; the new refresh token keeps the granted scope
        Map<?, ?> narrowed = json(refresh(wallet, refreshToken, "cred_a").body());
        Set<String> narrowedScope = scopes(claims((String) narrowed.get("access_token")).get("scope"));
        assertTrue(narrowedScope.contains("cred_a"), "scope " + narrowedScope);
        assertFalse(narrowedScope.contains("cred_b"), "scope " + narrowedScope);
        String rotated = (String) narrowed.get("refresh_token");
        assertTrue(scopes(claims(rotated).get("scope")).containsAll(Set.of("cred_a", "cred_b")));

        Map<?, ?> full = json(refresh(wallet, rotated, null).body());
        assertTrue(scopes(claims((String) full.get("access_token")).get("scope"))
                .containsAll(Set.of("cred_a", "cred_b")));

        // A scope of the client that was not granted: Keycloak drops it
        Authorization credA = authorize(wallet, "cred_a", "state-" + randomString());
        String credAToken = (String) json(credA.tokenResponse().body()).get("refresh_token");
        HttpResponse<String> wider = refresh(wallet, credAToken, "cred_b");
        assertEquals(200, wider.statusCode(), wider.body());
        assertFalse(scopes(claims((String) json(wider.body()).get("access_token")).get("scope")).contains("cred_b"));

        // Not a scope of the client at all
        String latest = (String) json(wider.body()).get("refresh_token");
        HttpResponse<String> unknown = refresh(wallet, latest, UNMANAGED_SCOPE);
        assertEquals(400, unknown.statusCode(), unknown.body());
        assertEquals("invalid_scope", json(unknown.body()).get("error"));
    }

    @Test
    public void refreshMapsTheUsersClaimsAgain() throws Exception {
        syncScopes();
        Wallet wallet = new Wallet();
        Authorization authorization = authorize(wallet, "cred_a", "state-" + randomString());
        String refreshToken = (String) json(authorization.tokenResponse().body()).get("refresh_token");

        String changed = "alice.changed@example.org";
        setEmail(changed);
        try {
            Map<?, ?> refreshed = json(refresh(wallet, refreshToken, null).body());
            assertEquals(changed, claims((String) refreshed.get("access_token")).get("email"));
        } finally {
            setEmail(EMAIL);
        }
    }

    @Test
    public void withoutIssuerStateKeycloakIssuesItsOwnRefreshToken() throws Exception {
        syncScopes();
        Authorization authorization = authorize(new Wallet(), "cred_a", null);
        HttpResponse<String> response = authorization.tokenResponse();
        assertEquals(200, response.statusCode(), response.body());
        Map<?, ?> token = json(response.body());
        assertNull(claims((String) token.get("access_token")).get("issuer_state"));
        Object provider = claims((String) token.get("refresh_token")).get(RefreshToken.PROVIDER);
        assertNotEquals(AcapyOID4VCIRefreshTokenProviderFactory.PROVIDER_ID, provider);
    }

    @Test
    public void publicClientWithoutDpopGetsKeycloaksRefreshToken() throws Exception {
        syncScopes();
        setClientAttribute(WALLET, "dpop.bound.access.tokens", "false");
        try {
            Authorization authorization = authorize(null, "cred_a", "state-" + randomString());
            HttpResponse<String> response = authorization.tokenResponse();
            assertEquals(200, response.statusCode(), response.body());
            Map<?, ?> token = json(response.body());
            Map<?, ?> access = claims((String) token.get("access_token"));
            assertEquals(authorization.issuerState(), access.get("issuer_state"));
            assertNull(access.get("cnf"), "not key-bound");
            // Not the long-lived sessionless one: nothing would bind it to the wallet
            Object provider = claims((String) token.get("refresh_token")).get(RefreshToken.PROVIDER);
            assertNotEquals(AcapyOID4VCIRefreshTokenProviderFactory.PROVIDER_ID, provider);
        } finally {
            setClientAttribute(WALLET, "dpop.bound.access.tokens", "true");
        }
    }

    // --- One login session, several authorizations ------------------------------------------------------------

    @Test
    @Disabled("Known limitation: issuer_state within one login session (README, Limitations and open questions)")
    public void issuerStateDoesNotCarryOverToALaterAuthorization() throws Exception {
        syncScopes();
        Wallet wallet = new Wallet();
        Map<String, String> cookies = new HashMap<>();
        String issuerState = "state-" + randomString();
        Code first = authorizationCode(cookies, wallet, "cred_a", issuerState);
        assertEquals(issuerState, issuerState(redeem(wallet, first)));

        // The same browser, still logged in, authorizes without an issuer_state
        Code second = authorizationCode(cookies, wallet, "cred_a", null);
        assertFalse(second.loginShown(), "single sign-on");
        HttpResponse<String> response = redeem(wallet, second);
        assertNull(issuerState(response), "issuer_state of the earlier authorization");
        Object provider = claims((String) json(response.body()).get("refresh_token")).get(RefreshToken.PROVIDER);
        assertNotEquals(AcapyOID4VCIRefreshTokenProviderFactory.PROVIDER_ID, provider);
    }

    @Test
    @Disabled("Known limitation: issuer_state within one login session (README, Limitations and open questions)")
    public void interleavedAuthorizationsKeepTheirOwnIssuerState() throws Exception {
        syncScopes();
        Wallet wallet = new Wallet();
        Map<String, String> cookies = new HashMap<>();
        String a = "state-a-" + randomString();
        String b = "state-b-" + randomString();
        Code codeA = authorizationCode(cookies, wallet, "cred_a", a);
        Code codeB = authorizationCode(cookies, wallet, "cred_b", b);
        assertFalse(codeB.loginShown(), "single sign-on");

        // Code A is redeemed after B's authorization
        assertEquals(a, issuerState(redeem(wallet, codeA)));
        assertEquals(b, issuerState(redeem(wallet, codeB)));
    }

    private static Object issuerState(HttpResponse<String> tokenResponse) throws IOException {
        assertEquals(200, tokenResponse.statusCode(), tokenResponse.body());
        return claims((String) json(tokenResponse.body()).get("access_token")).get("issuer_state");
    }

    @Test
    public void unknownCredentialScopeIsRejectedAtPar() throws Exception {
        HttpResponse<String> response = par(new Wallet(), "cred_unsynced", "state-" + randomString(), null,
                pkceChallenge(randomString()));
        assertEquals(400, response.statusCode(), response.body());
    }

    // --- authorization_details (K5) ----------------------------------------------------------------------------

    @Test
    public void authorizationDetailsAreRejectedBeforeLogin() throws Exception {
        syncScopes();
        String details = "[{\"type\":\"openid_credential\",\"credential_configuration_id\":\"CredA\"}]";
        HttpResponse<String> par = par(new Wallet(), "cred_a", "state-" + randomString(), details,
                pkceChallenge(randomString()));
        assertEquals(201, par.statusCode(), par.body());

        // Keycloak checks authorization_details at the authorization endpoint, not at PAR
        HttpResponse<String> response = browse(new HashMap<>(), "GET", oidc("auth") + "?" + form(Map.of(
                "client_id", WALLET, "request_uri", (String) json(par.body()).get("request_uri"))), null);
        String location = response.headers().firstValue("Location").orElse("");
        assertTrue(location.startsWith(REDIRECT_URI + "?"), response.statusCode() + " " + location);
        // Keycloak reports a rejected entry at the authorization endpoint as invalid_request
        Map<String, String> error = parseForm(URI.create(location).getRawQuery());
        assertEquals("invalid_request", error.get("error"), location);
        assertTrue(error.get("error_description").contains("only supported with the pre-authorized code grant"),
                location);
    }

    // --- Wallet ------------------------------------------------------------------------------------------------

    /** An authorization response and the token response for its code. */
    record Authorization(String issuerState, String iss, HttpResponse<String> tokenResponse) {
    }

    /** An authorization code, and whether the login form was shown to get it. */
    record Code(String issuerState, String iss, String code, String verifier, boolean loginShown) {
    }

    /**
     * PAR (PKCE, DPoP), the authorization endpoint, the login form, then the
     * token request with the code, in a new browser. A null wallet sends no
     * DPoP proofs.
     */
    private Authorization authorize(Wallet wallet, String scope, String issuerState) throws Exception {
        Code code = authorizationCode(new HashMap<>(), wallet, scope, issuerState);
        assertTrue(code.loginShown(), "a new browser logs in");
        return new Authorization(issuerState, code.iss(), redeem(wallet, code));
    }

    /**
     * PAR and the authorization endpoint in the browser whose cookies are
     * given, logging in if Keycloak asks. Asserts each step up to the code.
     */
    private Code authorizationCode(Map<String, String> cookies, Wallet wallet, String scope, String issuerState)
            throws Exception {
        String verifier = randomString() + randomString();
        HttpResponse<String> par = par(wallet, scope, issuerState, null, pkceChallenge(verifier));
        assertEquals(201, par.statusCode(), par.body());
        String requestUri = (String) json(par.body()).get("request_uri");

        HttpResponse<String> response = browse(cookies, "GET", oidc("auth") + "?" + form(Map.of(
                "client_id", WALLET, "request_uri", requestUri)), null);
        boolean loginShown = response.statusCode() == 200;
        if (loginShown) {
            Matcher action = Pattern.compile("action=\"([^\"]*login-actions/authenticate[^\"]*)\"")
                    .matcher(response.body());
            assertTrue(action.find(), "login form");
            response = browse(cookies, "POST", action.group(1).replace("&amp;", "&"),
                    Map.of("username", USERNAME, "password", PASSWORD, "credentialId", ""));
        }
        String location = response.headers().firstValue("Location").orElse("");
        assertTrue(location.startsWith(REDIRECT_URI + "?"), response.statusCode() + " " + location);
        Map<String, String> params = parseForm(URI.create(location).getRawQuery());
        String code = params.get("code");
        assertNotNull(code, location);
        return new Code(issuerState, params.get("iss"), code, verifier, loginShown);
    }

    private HttpResponse<String> redeem(Wallet wallet, Code code) throws Exception {
        Map<String, String> token = new LinkedHashMap<>();
        token.put("grant_type", "authorization_code");
        token.put("code", code.code());
        token.put("redirect_uri", REDIRECT_URI);
        token.put("code_verifier", code.verifier());
        token.put("client_id", WALLET);
        return post(oidc("token"), token, wallet == null ? null : wallet.dpopProof(oidc("token")));
    }

    private HttpResponse<String> par(Wallet wallet, String scope, String issuerState, String authorizationDetails,
                                     String challenge) throws Exception {
        Map<String, String> par = new LinkedHashMap<>();
        par.put("response_type", "code");
        par.put("client_id", WALLET);
        par.put("redirect_uri", REDIRECT_URI);
        par.put("scope", scope);
        par.put("code_challenge", challenge);
        par.put("code_challenge_method", "S256");
        par.put("state", randomString());
        if (issuerState != null) {
            par.put("issuer_state", issuerState);
        }
        if (authorizationDetails != null) {
            par.put("authorization_details", authorizationDetails);
        }
        String endpoint = oidc("ext/par/request");
        return post(endpoint, par, wallet == null ? null : wallet.dpopProof(endpoint));
    }

    private HttpResponse<String> refresh(Wallet wallet, String refreshToken, String scope) throws Exception {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", refreshToken);
        form.put("client_id", WALLET);
        if (scope != null) {
            form.put("scope", scope);
        }
        return post(oidc("token"), form, wallet.dpopProof(oidc("token")));
    }

    /**
     * One browser step: follows redirects within Keycloak, keeping its cookies
     * (Secure, so an http client would drop them), and returns the first
     * response that is not such a redirect.
     */
    private HttpResponse<String> browse(Map<String, String> cookies, String method, String url,
                                        Map<String, String> body) throws Exception {
        while (true) {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url));
            if (!cookies.isEmpty()) {
                request.header("Cookie", cookies.entrySet().stream()
                        .map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining("; ")));
            }
            if ("POST".equals(method)) {
                request.header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(form(body)));
            } else {
                request.GET();
            }
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            for (String setCookie : response.headers().allValues("Set-Cookie")) {
                String pair = setCookie.split(";", 2)[0];
                int eq = pair.indexOf('=');
                String name = pair.substring(0, eq).trim();
                String value = pair.substring(eq + 1).trim();
                if (value.isEmpty() || setCookie.toLowerCase().contains("max-age=0")) {
                    cookies.remove(name);
                } else {
                    cookies.put(name, value);
                }
            }
            String location = response.headers().firstValue("Location").orElse(null);
            if ((response.statusCode() == 302 || response.statusCode() == 303) && location != null
                    && location.startsWith(keycloakUrls.getBase())) {
                method = "GET";
                url = location;
                body = null;
                continue;
            }
            return response;
        }
    }

    private HttpResponse<String> post(String url, Map<String, String> form, String dpop) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(form)));
        if (dpop != null) {
            request.header("DPoP", dpop);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    // --- Helpers ----------------------------------------------------------------------------------------------

    private String oidc(String path) {
        return realm.getBaseUrl() + "/protocol/openid-connect/" + path;
    }

    private String syncUrl() {
        return keycloakUrls.getBase() + "/admin/realms/" + realm.getName() + "/oid4vci/scopes/sync";
    }

    private HttpResponse<String> syncScopes() throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(syncUrl()))
                .header("Authorization", "Bearer " + adminClient.tokenManager().getAccessTokenString())
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
    }

    private ClientScopeRepresentation clientScope(String name) {
        return realm.admin().clientScopes().findAll().stream()
                .filter(s -> name.equals(s.getName())).findFirst().orElse(null);
    }

    /** The client's optional scopes other than Keycloak's own. */
    private Set<String> optionalCredentialScopes(String clientId) {
        String id = realm.admin().clients().findByClientId(clientId).get(0).getId();
        return realm.admin().clients().get(id).getOptionalClientScopes().stream()
                .map(ClientScopeRepresentation::getName)
                .filter(name -> name.startsWith("cred_") || name.equals(UNMANAGED_SCOPE))
                .collect(Collectors.toSet());
    }

    private void setRealmAttribute(String name, String value) {
        RealmRepresentation rep = realm.admin().toRepresentation();
        Map<String, String> attributes = new HashMap<>(rep.getAttributes());
        if (value == null) {
            attributes.remove(name);
        } else {
            attributes.put(name, value);
        }
        rep.setAttributes(attributes);
        realm.admin().update(rep);
    }

    private void setClientAttribute(String clientId, String name, String value) {
        var client = realm.admin().clients().findByClientId(clientId).get(0);
        Map<String, String> attributes = new HashMap<>(client.getAttributes());
        attributes.put(name, value);
        client.setAttributes(attributes);
        realm.admin().clients().get(client.getId()).update(client);
    }

    /** Serves a slow or oversized body at a path of the test HTTP server, for one test. */
    private void serve(String path, HttpHandlerBody handler) {
        try {
            httpServer.removeContext(path);
        } catch (IllegalArgumentException ignored) {
            // not registered yet
        }
        httpServer.createContext(path, exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                handler.write(out);
            } catch (IOException ignored) {
                // Keycloak gave up and closed the connection
            }
        });
    }

    @FunctionalInterface
    interface HttpHandlerBody {
        void write(OutputStream out) throws IOException;
    }

    private void setEmail(String email) {
        UserRepresentation user = realm.admin().users().search(USERNAME, true).get(0);
        user.setEmail(email);
        realm.admin().users().get(user.getId()).update(user);
    }

    private static Set<String> scopes(Object scope) {
        return scope == null ? Set.of() : Set.of(((String) scope).trim().split("\\s+"));
    }

    private String randomString() {
        byte[] bytes = new byte[24];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String pkceChallenge(String verifier) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    private static String form(Map<String, String> form) {
        return form.entrySet().stream()
                .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }
}
