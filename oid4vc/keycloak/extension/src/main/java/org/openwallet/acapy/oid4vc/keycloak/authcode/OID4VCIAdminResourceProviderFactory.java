package org.openwallet.acapy.oid4vc.keycloak.authcode;

import java.util.Map;

import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.services.resources.admin.ext.AdminRealmResourceProvider;
import org.keycloak.services.resources.admin.ext.AdminRealmResourceProviderFactory;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.scheduled.ClusterAwareScheduledTaskRunner;
import org.keycloak.timer.TimerProvider;

import org.jboss.logging.Logger;

/**
 * Admin REST resource {@code /admin/realms/{realm}/oid4vci}, and the periodic
 * scope sync.
 * <ul>
 *   <li>{@code POST scopes/sync} (manage-clients): copy the credential scopes
 *       from the issuer metadata now ({@link OID4VCIScopeSync}), e.g. after
 *       creating credential configurations. Answers what changed, or 502 when
 *       the metadata could not be used.</li>
 *   <li>Every {@code scope-sync-interval} seconds (default 300, 0 disables;
 *       {@code --spi-admin-realm-restapi-extension--oid4vci--scope-sync-interval}),
 *       {@link OID4VCIScopeSyncTask} syncs every realm with a credential issuer
 *       and a wallet client.</li>
 * </ul>
 */
public class OID4VCIAdminResourceProviderFactory implements AdminRealmResourceProviderFactory {

    public static final String PROVIDER_ID = "oid4vci";
    private static final long DEFAULT_SYNC_INTERVAL_SECONDS = 300;

    private static final Logger LOGGER = Logger.getLogger(OID4VCIAdminResourceProviderFactory.class);

    private long syncIntervalSeconds = DEFAULT_SYNC_INTERVAL_SECONDS;
    private OID4VCIScopeSync scopeSync;

    @Override
    public AdminRealmResourceProvider create(KeycloakSession session) {
        return new Provider(scopeSync);
    }

    @Override
    public void init(Config.Scope config) {
        syncIntervalSeconds = config.getLong("scopeSyncInterval", DEFAULT_SYNC_INTERVAL_SECONDS);
        scopeSync = new OID4VCIScopeSync();
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        if (syncIntervalSeconds <= 0) {
            LOGGER.info("OID4VCI scope sync: periodic sync disabled");
            return;
        }
        long interval = syncIntervalSeconds * 1000L;
        factory.register(event -> {
            if (event instanceof PostMigrationEvent) {
                KeycloakModelUtils.runJobInTransaction(factory, session -> session.getProvider(TimerProvider.class)
                        .schedule(new ClusterAwareScheduledTaskRunner(factory, new OID4VCIScopeSyncTask(scopeSync, interval), interval),
                                interval, OID4VCIScopeSyncTask.NAME));
                LOGGER.infof("OID4VCI scope sync: every %d s", syncIntervalSeconds);
            }
        });
    }

    @Override
    public void close() {
        if (scopeSync != null) {
            scopeSync.close();
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    private record Provider(OID4VCIScopeSync scopeSync) implements AdminRealmResourceProvider {

        @Override
        public Object getResource(KeycloakSession session, RealmModel realm, AdminPermissionEvaluator auth,
                                  AdminEventBuilder adminEvent) {
            return new Resource(session, realm, auth, scopeSync);
        }

        @Override
        public void close() {
        }
    }

    /** {@code /admin/realms/{realm}/oid4vci} */
    public static class Resource {

        private final KeycloakSession session;
        private final RealmModel realm;
        private final AdminPermissionEvaluator auth;
        private final OID4VCIScopeSync scopeSync;

        Resource(KeycloakSession session, RealmModel realm, AdminPermissionEvaluator auth,
                 OID4VCIScopeSync scopeSync) {
            this.session = session;
            this.realm = realm;
            this.auth = auth;
            this.scopeSync = scopeSync;
        }

        @POST
        @Path("scopes/sync")
        @Produces(MediaType.APPLICATION_JSON)
        public Response syncScopes() {
            auth.clients().requireManage();
            try {
                return Response.ok(scopeSync.sync(session, realm).toMap()).build();
            } catch (OID4VCIScopeSync.SyncException e) {
                // The details name what was fetched from where, so they go to the
                // log only: the response must not let an admin read internal hosts.
                LOGGER.warnf("Realm '%s': OID4VCI scope sync failed: %s", realm.getName(), e.getMessage());
                return Response.status(Response.Status.BAD_GATEWAY)
                        .type(MediaType.APPLICATION_JSON)
                        .entity(Map.of("error", "scope_sync_failed", "error_description",
                                "The issuer metadata could not be used; the Keycloak log has the reason."))
                        .build();
            }
        }
    }
}
