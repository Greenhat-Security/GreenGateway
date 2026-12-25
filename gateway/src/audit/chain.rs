//! A tamper-evident chain over the SQLite audit store (`AUDIT_CHAIN_KEY_FILE`).
//!
//! Every event the sink stores gets one row in `audit_chain`, written in the
//! transaction that stores the event:
//!
//! ```text
//! digest_n = SHA-256(the event's stored columns, each length-prefixed)
//! mac_n    = HMAC-SHA256(key, DOMAIN || mac_{n-1} || n || digest_n)
//! ```
//!
//! `mac_0` is `HMAC(key, GENESIS)`. An event that is edited no longer matches
//! its digest; one that is removed leaves a chain row without an event; one
//! that is inserted has no chain row the key holder wrote; a reordering or a
//! removed chain row breaks the sequence or the link to the row before.
//!
//! Retention removes the oldest events. It removes a whole prefix of the
//! chain with them and records where the chain now starts in
//! `audit_chain_anchor`, itself under the key, so what remains still verifies.
//!
//! What the chain cannot show by itself: the newest events being cut off the
//! end while the gateway is stopped, or the whole file being replaced by an
//! older copy. Both leave a valid, shorter chain. The integrity report gives
//! the chain's head (sequence and MAC) so that a record of it kept elsewhere
//! catches both. While the gateway runs it chains from the head it holds in
//! memory, so a cut made under it shows as a gap.
//!
//! Nobody who lacks the key can produce a valid row, and somebody who holds
//! both the key and the database can rewrite everything: keep them apart.
//!
//! Single gateways only. A cluster's audit store is PostgreSQL, which this
//! release does not chain.

use std::fmt;
use std::io::Read;
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"gg-audit-chain-v1/link";
const GENESIS: &[u8] = b"gg-audit-chain-v1/genesis";
const ANCHOR: &[u8] = b"gg-audit-chain-v1/anchor";

/// The shortest key the gateway accepts, in bytes.
pub(crate) const MIN_KEY_BYTES: usize = 32;
/// The longest key file the gateway reads, in bytes.
pub(crate) const MAX_KEY_BYTES: usize = 4096;

const CREATE_CHAIN_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    event_digest BLOB NOT NULL,
    mac BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_chain_anchor (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL,
    mac BLOB NOT NULL,
    anchor_mac BLOB NOT NULL
);
"#;

type Mac32 = [u8; 32];

/// The key of the chain. Its bytes are wiped when it is dropped.
pub(crate) struct ChainKey(Zeroizing<Vec<u8>>);

impl fmt::Debug for ChainKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChainKey(..)")
    }
}

impl ChainKey {
    /// Reads the key file. The message of a refusal names the setting and the
    /// problem, never the path's contents.
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let refuse = |problem: &str| format!("AUDIT_CHAIN_KEY_FILE {problem}");
        let file = std::fs::File::open(path)
            .map_err(|error| refuse(&format!("cannot be opened: {}", error.kind())))?;
        let metadata = file
            .metadata()
            .map_err(|error| refuse(&format!("cannot be inspected: {}", error.kind())))?;
        if !metadata.is_file() {
            return Err(refuse("must name a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(refuse(
                    "must not be readable or writable by its group or others (chmod 600)",
                ));
            }
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_BYTES + 1));
        file.take(MAX_KEY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| refuse(&format!("cannot be read: {}", error.kind())))?;
        if bytes.len() < MIN_KEY_BYTES || bytes.len() > MAX_KEY_BYTES {
            return Err(refuse(&format!(
                "must hold between {MIN_KEY_BYTES} and {MAX_KEY_BYTES} bytes"
            )));
        }
        Ok(Self(bytes))
    }

    #[cfg(test)]
    pub(crate) fn for_test(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }

    fn mac(&self, parts: &[&[u8]]) -> Mac32 {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0)
            .expect("HMAC accepts a key of any length");
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    fn genesis(&self) -> Mac32 {
        self.mac(&[GENESIS])
    }

    fn link(&self, previous: &Mac32, seq: u64, digest: &Mac32) -> Mac32 {
        self.mac(&[DOMAIN, previous, &seq.to_be_bytes(), digest])
    }

    fn anchor(&self, seq: u64, mac: &Mac32) -> Mac32 {
        self.mac(&[ANCHOR, &seq.to_be_bytes(), mac])
    }
}

/// The last link of the chain: what the next event is chained to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChainHead {
    pub(crate) seq: u64,
    pub(crate) mac: Mac32,
}

/// The columns of a stored event that the chain covers, in a fixed order.
pub(crate) struct ChainedColumns<'a> {
    pub(crate) event_id: &'a str,
    pub(crate) event_type: &'a str,
    pub(crate) timestamp: &'a str,
    pub(crate) schema_version: &'a str,
    pub(crate) request_id: &'a str,
    pub(crate) source_ip: &'a str,
    pub(crate) user_agent: Option<&'a str>,
    pub(crate) actor_json: Option<&'a str>,
    pub(crate) payload_json: &'a str,
}

impl ChainedColumns<'_> {
    pub(crate) fn digest(&self) -> Mac32 {
        let mut hasher = Sha256::new();
        let mut put = |value: Option<&str>| match value {
            Some(value) => {
                hasher.update([1]);
                hasher.update((value.len() as u64).to_be_bytes());
                hasher.update(value.as_bytes());
            }
            None => hasher.update([0]),
        };
        put(Some(self.event_id));
        put(Some(self.event_type));
        put(Some(self.timestamp));
        put(Some(self.schema_version));
        put(Some(self.request_id));
        put(Some(self.source_ip));
        put(self.user_agent);
        put(self.actor_json);
        put(Some(self.payload_json));
        hasher.finalize().into()
    }
}

pub(crate) fn create_tables(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE_CHAIN_SQL)
}

fn mac32(bytes: Vec<u8>) -> Option<Mac32> {
    bytes.try_into().ok()
}

/// The anchor row: the sequence it stands at, its MAC and the MAC over both.
type StoredAnchor = (u64, Vec<u8>, Vec<u8>);

fn stored_anchor(connection: &Connection) -> rusqlite::Result<Option<StoredAnchor>> {
    connection
        .query_row(
            "SELECT seq, mac, anchor_mac FROM audit_chain_anchor WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?.max(0) as u64,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()
}

/// Where the next event is chained: the newest chain row, else where
/// retention left the chain, else the start. It reads what is stored without
/// judging it; [`verify`] does that.
pub(crate) fn load_head(connection: &Connection, key: &ChainKey) -> rusqlite::Result<ChainHead> {
    let tail = connection
        .query_row(
            "SELECT seq, mac FROM audit_chain ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    if let Some((seq, mac)) = tail {
        return Ok(ChainHead {
            seq: seq.max(0) as u64,
            // A row with a malformed MAC is a broken link for `verify`; the
            // chain goes on from a value nobody can have chosen.
            mac: mac32(mac).unwrap_or_else(|| key.mac(&[b"gg-audit-chain-v1/unreadable"])),
        });
    }
    if let Some((seq, mac, _)) = stored_anchor(connection)? {
        return Ok(ChainHead {
            seq,
            mac: mac32(mac).unwrap_or_else(|| key.mac(&[b"gg-audit-chain-v1/unreadable"])),
        });
    }
    Ok(ChainHead {
        seq: 0,
        mac: key.genesis(),
    })
}

/// Chains one newly stored event and moves `head` to it.
pub(crate) fn append(
    transaction: &Transaction<'_>,
    key: &ChainKey,
    head: &mut ChainHead,
    event_id: &str,
    digest: &Mac32,
) -> rusqlite::Result<()> {
    let seq = head.seq + 1;
    let mac = key.link(&head.mac, seq, digest);
    transaction
        .prepare_cached(
            "INSERT INTO audit_chain (seq, event_id, event_digest, mac) VALUES (?1, ?2, ?3, ?4)",
        )?
        .execute(params![seq as i64, event_id, &digest[..], &mac[..]])?;
    *head = ChainHead { seq, mac };
    Ok(())
}

/// Removes the events older than `cutoff_epoch_us` and the chain rows of the
/// ones at its start, and records where the chain now begins.
///
/// Only a whole prefix of the chain goes: it stops at the first chained event
/// that is still inside the window, so an old event stored after a newer one
/// waits for that one. Events stored before the chain existed go by their
/// time alone, as they always did.
pub(crate) fn prune(
    connection: &mut Connection,
    key: &ChainKey,
    cutoff_epoch_us: i64,
) -> rusqlite::Result<usize> {
    let transaction = connection.transaction()?;
    let first_kept: Option<i64> = transaction
        .query_row(
            "SELECT c.seq FROM audit_chain c \
             JOIN audit_events e ON e.event_id = c.event_id \
             WHERE e.timestamp_epoch_us >= ?1 ORDER BY c.seq LIMIT 1",
            params![cutoff_epoch_us],
            |row| row.get(0),
        )
        .optional()?;
    let through: Option<i64> = match first_kept {
        Some(first_kept) => Some(first_kept - 1),
        None => transaction.query_row("SELECT MAX(seq) FROM audit_chain", [], |row| row.get(0))?,
    };
    let mut removed = 0;
    if let Some(through) = through.filter(|through| *through >= 1) {
        let last: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT mac FROM audit_chain WHERE seq = ?1",
                params![through],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(mac) = last.and_then(mac32) {
            removed += transaction.execute(
                "DELETE FROM audit_events WHERE event_id IN \
                 (SELECT event_id FROM audit_chain WHERE seq <= ?1)",
                params![through],
            )?;
            transaction.execute("DELETE FROM audit_chain WHERE seq <= ?1", params![through])?;
            let anchor = key.anchor(through as u64, &mac);
            transaction.execute(
                "INSERT INTO audit_chain_anchor (id, seq, mac, anchor_mac) VALUES (1, ?1, ?2, ?3) \
                 ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, mac = excluded.mac, \
                 anchor_mac = excluded.anchor_mac",
                params![through, &mac[..], &anchor[..]],
            )?;
        }
    }
    removed += transaction.execute(
        "DELETE FROM audit_events WHERE timestamp_epoch_us < ?1 \
         AND event_id NOT IN (SELECT event_id FROM audit_chain)",
        params![cutoff_epoch_us],
    )?;
    transaction.commit()?;
    Ok(removed)
}

/// Why the chain does not verify at one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FailureKind {
    /// The record of where retention left the chain was not written with this key.
    AnchorInvalid,
    /// A sequence number is missing: chain rows were removed.
    SequenceGap,
    /// The chain names an event the store no longer has.
    EventMissing,
    /// The stored event is not the one that was chained.
    EventAltered,
    /// The row was not written with this key after the row before it.
    LinkBroken,
    /// An event without a chain row was stored after the chain began.
    EventOutsideChain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct IntegrityFailure {
    pub(crate) kind: FailureKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) event_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct IntegrityHead {
    pub(crate) sequence: u64,
    /// Lowercase hex.
    pub(crate) mac: String,
}

/// The result of walking the whole chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct IntegrityReport {
    pub(crate) enabled: bool,
    pub(crate) verified: bool,
    /// Chained events whose content and link were checked.
    pub(crate) events_checked: u64,
    /// Stored events the chain does not cover: stored before it was turned on.
    pub(crate) events_before_chain: u64,
    /// The last sequence number retention removed; 0 when none.
    pub(crate) pruned_through: u64,
    /// The newest link. Keep a copy elsewhere to notice a store that was cut
    /// short or replaced by an older one.
    pub(crate) head: IntegrityHead,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) first_failure: Option<IntegrityFailure>,
}

/// Walks the chain from where it starts and reports the first place it does
/// not hold. Reads every chained event.
pub(crate) fn verify(connection: &Connection, key: &ChainKey) -> rusqlite::Result<IntegrityReport> {
    let mut first_failure = None;
    let (mut seq, mut mac) = match stored_anchor(connection)? {
        Some((seq, mac, anchor_mac)) => match mac32(mac) {
            Some(mac) if key.anchor(seq, &mac)[..] == anchor_mac[..] => (seq, mac),
            _ => {
                first_failure = Some(IntegrityFailure {
                    kind: FailureKind::AnchorInvalid,
                    sequence: Some(seq),
                    event_id: None,
                });
                (seq, key.genesis())
            }
        },
        None => (0, key.genesis()),
    };
    let pruned_through = seq;
    let mut events_checked = 0;

    let mut statement = connection.prepare(
        "SELECT c.seq, c.event_id, c.event_digest, c.mac, e.event_id IS NOT NULL, \
                e.event_type, e.timestamp, e.schema_version, e.request_id, e.source_ip, \
                e.user_agent, e.actor_json, e.payload_json \
         FROM audit_chain c LEFT JOIN audit_events e ON e.event_id = c.event_id \
         ORDER BY c.seq",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let row_seq = row.get::<_, i64>(0)?.max(0) as u64;
        let event_id: String = row.get(1)?;
        let stored_digest: Vec<u8> = row.get(2)?;
        let stored_mac: Vec<u8> = row.get(3)?;
        let fail = |kind| IntegrityFailure {
            kind,
            sequence: Some(row_seq),
            event_id: Some(event_id.clone()),
        };
        let failure = if row_seq != seq + 1 {
            Some(fail(FailureKind::SequenceGap))
        } else if !row.get::<_, bool>(4)? {
            Some(fail(FailureKind::EventMissing))
        } else {
            let event_type: String = row.get(5)?;
            let timestamp: String = row.get(6)?;
            let schema_version: String = row.get(7)?;
            let request_id: String = row.get(8)?;
            let source_ip: String = row.get(9)?;
            let user_agent: Option<String> = row.get(10)?;
            let actor_json: Option<String> = row.get(11)?;
            let payload_json: String = row.get(12)?;
            let digest = ChainedColumns {
                event_id: &event_id,
                event_type: &event_type,
                timestamp: &timestamp,
                schema_version: &schema_version,
                request_id: &request_id,
                source_ip: &source_ip,
                user_agent: user_agent.as_deref(),
                actor_json: actor_json.as_deref(),
                payload_json: &payload_json,
            }
            .digest();
            if digest[..] != stored_digest[..] {
                Some(fail(FailureKind::EventAltered))
            } else if key.link(&mac, row_seq, &digest)[..] != stored_mac[..] {
                Some(fail(FailureKind::LinkBroken))
            } else {
                None
            }
        };
        match failure {
            Some(failure) => {
                first_failure.get_or_insert(failure);
            }
            None => events_checked += 1,
        }
        // Go on from what is stored, so that one bad row is one failure and
        // the head reported is the stored one.
        seq = row_seq;
        if let Some(stored) = mac32(stored_mac) {
            mac = stored;
        }
    }

    let events_before_chain: i64 = connection.query_row(
        "SELECT COUNT(*) FROM audit_events e \
         WHERE NOT EXISTS (SELECT 1 FROM audit_chain c WHERE c.event_id = e.event_id)",
        [],
        |row| row.get(0),
    )?;
    if first_failure.is_none() {
        let outside: Option<String> = connection
            .query_row(
                "SELECT e.event_id FROM audit_events e \
                 WHERE NOT EXISTS (SELECT 1 FROM audit_chain c WHERE c.event_id = e.event_id) \
                   AND e.id > (SELECT MIN(e2.id) FROM audit_events e2 \
                               JOIN audit_chain c2 ON c2.event_id = e2.event_id) \
                 ORDER BY e.id LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(event_id) = outside {
            first_failure = Some(IntegrityFailure {
                kind: FailureKind::EventOutsideChain,
                sequence: None,
                event_id: Some(event_id),
            });
        }
    }

    Ok(IntegrityReport {
        enabled: true,
        verified: first_failure.is_none(),
        events_checked,
        events_before_chain: events_before_chain.max(0) as u64,
        pruned_through,
        head: IntegrityHead {
            sequence: seq,
            mac: hex::encode(mac),
        },
        first_failure,
    })
}
