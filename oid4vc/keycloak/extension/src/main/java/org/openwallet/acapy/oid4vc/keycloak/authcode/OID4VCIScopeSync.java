package org.openwallet.acapy.oid4vc.keycloak.authcode;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.util.JsonSerialization;

import org.apache.http.HttpEntity;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.jboss.logging.Logger;

import org.openwallet.acapy.oid4vc.keycloak.common.OID4VCIConfig;

/**
 * Copies the credential scopes of the issuer's metadata into the realm.
 * <p>
 * The plugin is the source of truth for credential configurations. Keycloak
 * rejects a requested scope that is not a client scope of the client
 * ({@code invalid_scope}), so for each {@code scope} in the issuer's
 * {@code credential_configurations_supported} this creates an empty client
 * scope (no mappers, included in the token's scope) and attaches it as an
 * optional scope to every wallet client ({@value OID4VCIConfig#WALLET_CLIENT}).
 * Scopes it created are marked ({@value #MANAGED}) and removed when the
 * metadata no longer lists them; client scopes it did not create are never
 * changed or attached. Nothing is removed when the metadata cannot be read.
 * <p>
 * Runs periodically ({@link OID4VCIScopeSyncTask}) and on demand
 * ({@code POST /admin/realms/{realm}/oid4vci/scopes/sync}). One instance,
 * owned by {@link OID4VCIAdminResourceProviderFactory}, serves both; closing it
 * stops the thread that enforces the fetch time limit.
 */
final class OID4VCIScopeSync implements AutoCloseable {

    /** Client scope attribute marking scopes created by this sync. */
    static final String MANAGED = "oid4vci.managed";
    /** RFC 6749 §3.3 scope-token. */
    private static final Pattern SCOPE_TOKEN = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]+");
    private static final String WELL_KNOWN = "/.well-known/openid-credential-issuer";
    /**
     * Bounds of the metadata fetch's time limit, taken from
     * {@value OID4VCIConfig#REDEEM_TIMEOUT_MS}. The whole fetch
     * (connect, response, body) must finish within it.
     */
    static final int MIN_FETCH_TIMEOUT_MS = 1_000;
    static final int MAX_FETCH_TIMEOUT_MS = 10_000;
    /** Larger metadata is rejected. */
    static final int MAX_METADATA_BYTES = 1 << 20;

    private static final Logger LOGGER = Logger.getLogger(OID4VCIScopeSync.class);

    /** Aborts a metadata fetch that passes its time limit. */
    private final ScheduledExecutorService deadlines = Executors.newSingleThreadScheduledExecutor(task -> {
        Thread thread = new Thread(task, "oid4vci-scope-sync-deadline");
        thread.setDaemon(true);
        return thread;
    });

    @Override
    public void close() {
        deadlines.shutdownNow();
    }

    static final class SyncException extends Exception {
        SyncException(String message) {
            super(message);
        }
    }

    /** What a sync changed. */
    record Result(String metadataUrl, List<String> scopes, List<String> created, List<String> attached,
                  List<String> removed, List<String> unmanaged) {

        Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("metadata_url", metadataUrl);
            map.put("scopes", scopes);
            map.put("created", created);
            map.put("attached", attached);
            map.put("removed", removed);
            map.put("unmanaged", unmanaged);
            return map;
        }

        boolean changed() {
            return !created.isEmpty() || !attached.isEmpty() || !removed.isEmpty();
        }
    }

    /** Realms the periodic task syncs: a credential issuer and at least one wallet client. */
    static boolean enabled(RealmModel realm) {
        return OID4VCIConfig.of(realm).credentialIssuer != null && !walletClients(realm).isEmpty();
    }

    Result sync(KeycloakSession session, RealmModel realm) throws SyncException {
        OID4VCIConfig config = OID4VCIConfig.of(realm);
        if (config.credentialIssuer == null) {
            throw new SyncException("realm has no " + OID4VCIConfig.CREDENTIAL_ISSUER);
        }
        String url = config.issuerMetadataUrl != null ? config.issuerMetadataUrl : metadataUrl(config.credentialIssuer);
        Set<String> scopes = fetchScopes(session, url, config);

        List<ClientModel> wallets = walletClients(realm);
        Map<String, ClientScopeModel> byName = realm.getClientScopesStream()
                .collect(Collectors.toMap(ClientScopeModel::getName, Function.identity(), (a, b) -> a));
        List<String> created = new ArrayList<>();
        List<String> attached = new ArrayList<>();
        List<String> removed = new ArrayList<>();
        List<String> unmanaged = new ArrayList<>();

        for (String name : scopes) {
            ClientScopeModel scope = byName.get(name);
            if (scope == null) {
                scope = createScope(realm, name);
                created.add(name);
            } else if (!isManaged(scope)) {
                unmanaged.add(name);
                continue;
            }
            for (ClientModel client : wallets) {
                if (!client.getClientScopes(false).containsKey(name) && !client.getClientScopes(true).containsKey(name)) {
                    client.addClientScope(scope, false);
                    attached.add(client.getClientId() + ":" + name);
                }
            }
        }

        for (ClientScopeModel scope : byName.values()) {
            String name = scope.getName();
            if (isManaged(scope) && !scopes.contains(name)) {
                realm.getClientsStream()
                        .filter(c -> c.getClientScopes(false).containsKey(name) || c.getClientScopes(true).containsKey(name))
                        .forEach(c -> c.removeClientScope(scope));
                realm.removeClientScope(scope.getId());
                removed.add(name);
            }
        }

        Result result = new Result(url, List.copyOf(scopes), created, attached, removed, unmanaged);
        if (result.changed()) {
            LOGGER.infof("Realm '%s': OID4VCI scopes from %s: created %s, attached %s, removed %s",
                    realm.getName(), url, created, attached, removed);
        }
        if (!unmanaged.isEmpty()) {
            LOGGER.debugf("Realm '%s': left client scopes not created by the OID4VCI scope sync: %s",
                    realm.getName(), unmanaged);
        }
        return result;
    }

    /**
     * OID4VCI 1.0 §12.2.2: the well-known path goes between the host and the
     * credential issuer's path.
     */
    static String metadataUrl(String credentialIssuer) throws SyncException {
        try {
            URI issuer = new URI(credentialIssuer);
            if (issuer.getHost() == null) {
                throw new URISyntaxException(credentialIssuer, "no host");
            }
            String path = issuer.getRawPath() == null ? "" : issuer.getRawPath().replaceAll("/+$", "");
            return new URI(issuer.getScheme(), issuer.getRawAuthority(), null, null, null) + WELL_KNOWN + path;
        } catch (URISyntaxException e) {
            throw new SyncException("invalid credential issuer " + credentialIssuer + ": " + e.getReason());
        }
    }

    static int fetchTimeoutMs(OID4VCIConfig config) {
        return Math.max(MIN_FETCH_TIMEOUT_MS, Math.min(MAX_FETCH_TIMEOUT_MS, config.redeemTimeoutMs));
    }

    private Set<String> fetchScopes(KeycloakSession session, String url, OID4VCIConfig config)
            throws SyncException {
        int timeout = fetchTimeoutMs(config);
        HttpGet get = new HttpGet(url);
        get.setConfig(RequestConfig.custom()
                .setConnectTimeout(timeout)
                .setConnectionRequestTimeout(timeout)
                .setSocketTimeout(timeout)
                .setRedirectsEnabled(false)
                .build());
        get.setHeader("Accept", "application/json");
        // The socket timeout applies to each read; this bounds the whole fetch.
        ScheduledFuture<?> deadline = deadlines.schedule(get::abort, timeout, TimeUnit.MILLISECONDS);
        Map<?, ?> metadata;
        try (CloseableHttpResponse response = session.getProvider(HttpClientProvider.class).getHttpClient()
                .execute(get)) {
            int status = response.getStatusLine().getStatusCode();
            if (status != 200) {
                throw new SyncException("issuer metadata " + url + " returned HTTP " + status);
            }
            HttpEntity entity = response.getEntity();
            if (entity == null) {
                throw new SyncException("issuer metadata " + url + " has no body");
            }
            byte[] body;
            try (InputStream in = entity.getContent()) {
                body = in.readNBytes(MAX_METADATA_BYTES + 1);
            }
            if (body.length > MAX_METADATA_BYTES) {
                throw new SyncException("issuer metadata " + url + " is larger than " + MAX_METADATA_BYTES + " bytes");
            }
            metadata = JsonSerialization.readValue(body, Map.class);
        } catch (IOException | RuntimeException e) {
            throw new SyncException("issuer metadata " + url + " could not be read"
                    + (get.isAborted() ? " within " + timeout + " ms" : ": " + e.getMessage()));
        } finally {
            deadline.cancel(false);
        }
        if (metadata == null) {
            throw new SyncException("issuer metadata " + url + " is empty");
        }

        // The metadata must be the realm's issuer's, wherever it was fetched from.
        Object issuer = metadata.get("credential_issuer");
        if (!(issuer instanceof String s) || !stripSlash(s).equals(stripSlash(config.credentialIssuer))) {
            throw new SyncException("issuer metadata " + url + " is for credential issuer " + issuer
                    + ", not " + config.credentialIssuer);
        }
        if (!(metadata.get("credential_configurations_supported") instanceof Map<?, ?> configurations)) {
            throw new SyncException("issuer metadata " + url + " has no credential_configurations_supported");
        }
        Set<String> scopes = new TreeSet<>();
        configurations.forEach((id, configuration) -> {
            if (configuration instanceof Map<?, ?> map && map.get("scope") instanceof String scope) {
                if (SCOPE_TOKEN.matcher(scope).matches()) {
                    scopes.add(scope);
                } else {
                    LOGGER.warnf("Ignoring invalid scope '%s' of credential configuration %s", scope, id);
                }
            }
        });
        return scopes;
    }

    private static ClientScopeModel createScope(RealmModel realm, String name) {
        ClientScopeModel scope = realm.addClientScope(name);
        scope.setProtocol(OIDCLoginProtocol.LOGIN_PROTOCOL);
        scope.setDescription("OID4VCI credential scope, copied from the issuer metadata");
        scope.setIncludeInTokenScope(true);
        scope.setDisplayOnConsentScreen(false);
        scope.setAttribute(MANAGED, "true");
        return scope;
    }

    private static boolean isManaged(ClientScopeModel scope) {
        return Boolean.parseBoolean(scope.getAttribute(MANAGED));
    }

    /** Filtered here: Keycloak only searches client attributes listed as searchable. */
    private static List<ClientModel> walletClients(RealmModel realm) {
        return realm.getClientsStream().filter(OID4VCIConfig::isWalletClient).toList();
    }

    private static String stripSlash(String value) {
        return value.replaceAll("/+$", "");
    }
}
