# OID4VC demos

- [Reference AS](reference-as/README.md): uses the project's reference authorization server.
- [Keycloak](keycloak/README.md): runs the same issuer and demo UI with Keycloak as the authorization server.

Run one demo at a time. Follow its README and run `./zrok.sh` or `./ngrok.sh`
from that demo's directory. The shared launchers live in `scripts/`.

Set `DEMO_ENGINE` in that demo's `.env` to select the Compose executable; it
defaults to `docker`. For example, use `DEMO_ENGINE=podman` or
`DEMO_ENGINE=nerdctl` (Rancher Desktop with containerd). A per-command
`--engine <executable>` overrides the `.env` setting, for example
`./zrok.sh --engine nerdctl up --build`. Use the same engine to start and stop
the demo.

## Verifier identity (OID4VP)

The demo app registers an X.509 verifier identity for its tenant at startup, so
presentation requests are signed with a certificate (`x5c` header) and use
`client_id=x509_san_dns:<issuer host>`. The identity is per tenant, so it
applies to every presentation type, not only SD-JWT VC.

The demo's issuer certificates (mDL and SD-JWT VC x5c) and its verifier (reader)
certificate are all issued by one test-only IACA. Add the IACA certificate to the
wallet as both a trusted issuer and a trusted reader root; no leaf certificates
need to be added. Download it from the demo UI (**Download Test IACA**) or at
`<demo URL>/iaca.pem`, for example `https://<your-ngrok-host>/iaca.pem` or
`http://localhost:3002/iaca.pem`.

`x509_hash`, the Client Identifier Prefix that
[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
uses for signed requests, is not supported in the plugin code yet; only
`x509_san_dns` and `did:jwk` are.
