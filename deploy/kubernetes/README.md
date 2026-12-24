# Kubernetes deployment boundaries

Render the base with `kubectl kustomize deploy/kubernetes`. The data Service
exposes only port 8080; admin routes move to a separate loopback listener on
9090 and are absent from the data listener. Management network access is opt-in:
`kubectl kustomize deploy/kubernetes-management` adds a ClusterIP admin Service
and allows only pods AND namespaces carrying the management labels in its policy.
Gateway authentication and endpoint permissions remain required on that listener.
Route it through an authenticated management proxy with TLS; no public management
Ingress is supplied. Kubernetes-authorized port forwarding can reach loopback and
is a separate operator privilege.

Apply the NetworkPolicy with the workload and use a CNI that enforces it. Adapt
the ingress-controller selectors and DNS selectors to your cluster. The base
allows egress only to DNS and explicitly labelled TLS upstream pods. Before use,
add the actual IdP/JWKS, upstream API, secret-store and database destinations and
ports. A standard NetworkPolicy cannot select external destinations by hostname;
use stable CIDRs or your CNI's FQDN policy support. Node-local DNS needs its own
destination rule. Policies are additive: a separate allow-all policy defeats this
boundary. Pod labels and namespace labels must be controlled by administrators.

These two are the shipped examples: one replica, standalone. The only
cluster-mode Kubernetes manifests in the repository are the reference overlay in
[`deploy/qualification-reference/`](../qualification-reference/), whose every
file starts with `REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION`. It exists for
the project's own [reference run](../../docs/deployment/qualification.md#reference-run)
of the qualification kit on a throwaway kind cluster: its gateway image is a
placeholder the run replaces with the release under test, its credentials are
generated at run time, and its PostgreSQL is one primary with a streaming
standby on a single-node cluster. Its subdirectories hold what one drill
applies on its own, such as the scratch namespaces a point-in-time restore and
an upgrade rehearsal run in and delete again. Do not deploy it.

The Connections example remains single-replica SQLite. Apply the same network
policy with it and provide private keys through the deployment secret manager.
Supply real identity settings before deployment; the checked-in identity URLs
are explicit placeholders.

Audit durability: with the default `AUDIT_DURABILITY=required` a standalone
gateway needs `AUDIT_SQLITE_PATH` on storage that outlives the pod, and refuses
to start without one. Both examples keep it on a PersistentVolumeClaim. Size the
claim for your retention: see [the configuration
reference](../../docs/configuration.md#audit_durability). A Deployment made from
an earlier version of the first example has no volume; add one before you change
its image.

## Verified image

Both examples pin the promoted image from revision
`bdcd1b897c51f00dcc8598d0aa9b0b1da8d3772a`, the code of 2.0.0-rc.2 up to
#1009, with OCI index digest
`sha256:6773c243237d470bd799682e57688d6f9e49948c23a8890c6e3ace99d5b18165`.
Its [CI and promotion](https://github.com/Greenhat-Security/GreenGateway/actions/runs/51470889021)
passed before this pin was advanced, and that run's promotion records the digest.
The published runtime platform is `linux/amd64`; node selectors keep these
workloads on compatible nodes. A release cannot pin its own image, so check for a
newer one, and verify [its provenance](../../docs/RELEASING.md#verifying-image-provenance-and-retrieving-the-sbom)
before you rely on it.

CI starts both examples in a throwaway kind cluster with the image of the change
under test (`scripts/check-kubernetes-examples.sh`): each becomes ready, and
becomes ready again on the same volume after its pod is replaced. It checks no
real identity provider. These checks do not validate production identity
configuration, database failover/PITR, capacity SLOs or mixed-version upgrades.
Track those environment-specific checks in
[#389](https://github.com/Greenhat-Security/GreenGateway/issues/389) before rollout,
and run them with [the production qualification kit](../../docs/deployment/qualification.md),
whose deploy check also reads these manifests rendered with `kubectl kustomize`.
