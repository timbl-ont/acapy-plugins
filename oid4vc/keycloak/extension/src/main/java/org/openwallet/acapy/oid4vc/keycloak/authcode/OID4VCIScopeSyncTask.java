package org.openwallet.acapy.oid4vc.keycloak.authcode;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.timer.ScheduledTask;

import org.jboss.logging.Logger;

/**
 * Periodic {@link OID4VCIScopeSync} of every realm with a credential issuer and
 * a wallet client, each realm in its own transaction. Scheduled cluster-aware
 * by {@link OID4VCIAdminResourceProviderFactory}, so one node runs it per
 * interval.
 * <p>
 * A realm whose sync fails is tried again on the next run; after further
 * failures it skips 1, 3, 7, then 11 runs (about an hour at the default
 * interval) until a sync succeeds.
 * Each fetch is bounded in time ({@link OID4VCIScopeSync#MAX_FETCH_TIMEOUT_MS}),
 * and this keeps realms whose metadata keeps failing from holding Keycloak's
 * timer thread on every run. The record is per node.
 */
final class OID4VCIScopeSyncTask implements ScheduledTask {

    static final String NAME = "oid4vci-scope-sync";
    /** The longest wait after repeated failures, in runs. */
    static final int MAX_BACKOFF_RUNS = 12;

    private static final Logger LOGGER = Logger.getLogger(OID4VCIScopeSyncTask.class);

    private record Backoff(int failures, long retryAt) {
    }

    private final OID4VCIScopeSync scopeSync;
    private final long intervalMs;
    private final Map<String, Backoff> backoff = new ConcurrentHashMap<>();

    OID4VCIScopeSyncTask(OID4VCIScopeSync scopeSync, long intervalMs) {
        this.scopeSync = scopeSync;
        this.intervalMs = intervalMs;
    }

    @Override
    public void run(KeycloakSession session) {
        KeycloakSessionFactory factory = session.getKeycloakSessionFactory();
        List<String> realmIds = session.realms().getRealmsStream()
                .filter(OID4VCIScopeSync::enabled)
                .map(RealmModel::getId)
                .toList();
        backoff.keySet().retainAll(realmIds);
        for (String realmId : realmIds) {
            Backoff waiting = backoff.get(realmId);
            if (waiting != null && Time.currentTimeMillis() < waiting.retryAt()) {
                LOGGER.debugf("Realm %s: OID4VCI scope sync waits after %d failures", realmId, waiting.failures());
                continue;
            }
            boolean synced;
            try {
                synced = KeycloakModelUtils.runJobInTransactionWithResult(factory, s -> syncRealm(s, realmId));
            } catch (RuntimeException e) {
                LOGGER.warnf(e, "OID4VCI scope sync of realm %s failed", realmId);
                synced = false;
            }
            if (synced) {
                backoff.remove(realmId);
            } else {
                int failures = waiting == null ? 1 : waiting.failures() + 1;
                long runs = Math.min(1L << Math.min(failures - 1, 4), MAX_BACKOFF_RUNS);
                // Half an interval early, so the run that is due is not missed.
                backoff.put(realmId, new Backoff(failures,
                        Time.currentTimeMillis() + runs * intervalMs - intervalMs / 2));
            }
        }
    }

    /** Syncs one realm in its own transaction; false if the metadata could not be used. */
    private boolean syncRealm(KeycloakSession session, String realmId) {
        RealmModel realm = session.realms().getRealm(realmId);
        if (realm == null) {
            return true; // removed since the run started
        }
        session.getContext().setRealm(realm);
        try {
            scopeSync.sync(session, realm);
            return true;
        } catch (OID4VCIScopeSync.SyncException e) {
            LOGGER.warnf("Realm '%s': OID4VCI scope sync skipped: %s", realm.getName(), e.getMessage());
            return false;
        }
    }

    @Override
    public String getTaskName() {
        return NAME;
    }
}
