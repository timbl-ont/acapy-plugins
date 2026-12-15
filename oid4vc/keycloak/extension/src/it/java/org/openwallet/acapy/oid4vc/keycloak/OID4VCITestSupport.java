package org.openwallet.acapy.oid4vc.keycloak;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.keycloak.common.util.Time;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.ECDSASignatureSignerContext;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.jose.jwk.JWKBuilder;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.util.JWKSUtils;
import org.keycloak.util.JsonSerialization;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** Helpers shared by the integration tests of both flows. */
public final class OID4VCITestSupport {

    private OID4VCITestSupport() {
    }

    public static void assertAudience(Map<?, ?> claims, String expected) {
        Object aud = claims.get("aud");
        assertTrue(expected.equals(aud) || (aud instanceof List<?> list && list.contains(expected)),
                "aud " + aud + " should include " + expected);
    }

    public static Map<?, ?> json(String body) throws IOException {
        return JsonSerialization.readValue(body, Map.class);
    }

    public static Map<?, ?> claims(String jwt) throws IOException {
        return JsonSerialization.readValue(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), Map.class);
    }

    public static Map<String, String> parseForm(String body) {
        Map<String, String> form = new LinkedHashMap<>();
        for (String pair : body.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                form.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return form;
    }

    /** A wallet's DPoP key. */
    public static final class Wallet {
        private final KeyWrapper key = new KeyWrapper();
        private final JWK jwk;

        public Wallet() throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair = generator.generateKeyPair();
            key.setKid(UUID.randomUUID().toString());
            key.setAlgorithm(Algorithm.ES256);
            key.setType(KeyType.EC);
            key.setUse(KeyUse.SIG);
            key.setPrivateKey(pair.getPrivate());
            key.setPublicKey(pair.getPublic());
            jwk = JWKBuilder.create().algorithm(Algorithm.ES256).ec(pair.getPublic());
        }

        public String thumbprint() {
            return JWKSUtils.computeThumbprint(jwk);
        }

        public String dpopProof(String htu) throws Exception {
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("jti", UUID.randomUUID().toString());
            claims.put("htm", "POST");
            claims.put("htu", htu);
            claims.put("iat", Time.currentTime());
            return new JWSBuilder().type("dpop+jwt").jwk(jwk).jsonContent(claims)
                    .sign(new ECDSASignatureSignerContext(key));
        }
    }
}
