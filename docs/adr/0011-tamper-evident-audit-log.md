# ADR-0011: Tamper-Evident Audit Log For A Single Gateway

## Status

Accepted

## Context

The standalone audit log is a SQLite file. Whoever can write that file can change or remove events and nothing shows it. Evaluators in compliance and security roles named this as a reason not to rely on the log, and the documented answer, shipping events to another system, is not always in place on a small deployment.

## Decision

A single gateway can keep a keyed hash chain over its audit events. It is off unless `AUDIT_CHAIN_KEY_FILE` names a key file, and cluster mode refuses the setting.

1. The key is 32 to 4096 bytes in a regular file that only the gateway's account can read. It is read once at startup, never enters configuration output, and is zeroed when dropped.
2. Two tables live in the audit database: `audit_chain`, one row per event with its sequence number, a SHA-256 digest of the event's stored columns and a MAC, and `audit_chain_anchor`, one row that records where the chain starts after retention removed a prefix. Each MAC is HMAC-SHA256 over a domain label, the previous MAC, the sequence number and the digest. The first entry follows a MAC derived from the key alone.
3. The chain row is written in the same transaction as its event. The in-memory head moves only after that transaction commits.
4. Retention removes a whole prefix of the chain together with its events and writes the anchor, which carries its own MAC.
5. `GET /v1/admin/audit/integrity`, behind `admin:audit:read`, reads the database through a read-only connection and reports the number of events checked, the events that predate the chain, the anchor and the first failure with its kind. It answers `{"enabled": false}` without a key.

6. A check that fails emits `audit.integrity_failed` with the kind of mismatch, where it starts and who ran the check, so the detection reaches whoever collects audit events. The check reads the anchor and the chain in one read transaction, so retention running beside it cannot look like a gap.

The audit event format, the audit API and the PostgreSQL audit store do not change, and there is no cluster migration.

## Consequences

- A change to the log by someone without the key is detected at the next check: an altered event, a missing or inserted one, a reordered or truncated chain, a forged anchor.
- Someone who holds both the key and the file can rewrite both. The chain is evidence against a weaker attacker and against accidents, not a replacement for an external log. The documentation says so.
- Events written before the key was set are outside the chain and are counted as such. A new key invalidates the old chain, so changing the key means starting a new audit file.
- Removing the whole chain is not detected by the gateway alone either. With every row of both tables gone, all events count as written before the chain and the check reports nothing checked; an event inserted below the first chained one is counted the same way. The screen says so instead of reporting a clean log when nothing was checked, and an operator who records `head.sequence` and `events_before_chain` from each check sees either change.
- Truncating the newest entries of both tables together is not detected by the gateway alone. Recording the reported head (sequence and MAC) somewhere else from time to time closes that gap.
- Cluster mode waits for a later release: a shared chain needs an ordering every replica agrees on and a database migration.
