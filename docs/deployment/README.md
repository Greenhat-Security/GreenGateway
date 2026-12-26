# Deployment and operations

Find the page for what you are doing. If you are new, start with [Protect your API](../protect-an-api.md) and come back here later.

## Set it up

| You want to | Read |
| --- | --- |
| Run one gateway on one host | [Protect your API](../protect-an-api.md), then [Docker Compose notes](compose-operating-notes.md) |
| Run several replicas | [Run several replicas](cluster.md) |
| Use Kubernetes | [Example manifests](../../deploy/kubernetes/README.md) |
| Try it on Cloudflare | [Cloudflare](cloudflare.md) |
| Check that an image is ours | [Verify a gateway image](../verify-an-image.md) |
| Tune pools, retries and health checks for your APIs | [Production data plane](production-data-plane.md) |
| Proxy gRPC | [gRPC](grpc.md) |
| Run from files in Git | [Roll out a bundle](bundle-rollouts.md) |

## Set up the database of a cluster

| You want to | Read |
| --- | --- |
| Create its users and grants | [Database roles](roles-and-grants.md) |
| Encrypt the connection to it | [Database TLS](tls.md) |
| Choose pool sizes and timeouts | [Pool sizing](pool-sizing.md) |
| Look up how something works | [PostgreSQL in depth](postgres.md) |
| Move from one gateway to a cluster | [Cutover](cutover.md). When you can still go back: [rollback boundary](rollback-boundary.md) |

## Change the version

| You run | Read |
| --- | --- |
| One gateway | [Upgrade and roll back](../upgrade.md) |
| A cluster | [Upgrade a cluster](upgrade-cluster.md) |
| A cluster older than 2.0.0-rc.1 | [Older cluster upgrades](postgres-past-upgrades.md) too |

## When something is wrong

| What happened | Read |
| --- | --- |
| An alert fired, or `/readyz` says `503` | [Alerts and first response](operational-alerts.md) |
| Nobody can administer the gateway, or it doesn't start | [Recovery and lockout](recovery-and-lockout.md) |
| A replica or the database primary is down | [Failover](failover.md) |
| The host of a single gateway is lost | [Recover one gateway](standalone-disaster-recovery.md) |
| The database of a cluster is lost | [Recover a cluster](disaster-recovery.md) |

## Be ready for it

| You want to | Read |
| --- | --- |
| Watch the first weeks | [Run it in staging](../staging.md) |
| Back up one gateway | [Standalone backups](../standalone-backup.md) |
| Back up a cluster | [Back up and restore a cluster](backup-and-recovery.md) |
| Practise a security incident | [Incident rehearsal](incident-rehearsal.md) |
| Test your platform before go-live | [Qualification](qualification.md) |

## For contributors and reviewers

[Cluster test evidence](cluster-evidence.md) · [required test evidence in CI](test-evidence.md) · [dependency controls](dependency-controls.md) · [Rust dependency policy](cargo-dependency-policy.md) · [npm lifecycle scripts](npm-lifecycle-policy.md) · [GreenPM evidence](greenpm-research-evidence.md) · [GreenPM sessions](greenpm-session-transition.md)
