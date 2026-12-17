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
