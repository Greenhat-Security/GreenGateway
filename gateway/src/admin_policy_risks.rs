//! Risk acknowledgement for draft publication (issue #243, item 9).
//!
//! A candidate can be valid and still carry risks: a default of allow, a
//! shadow enforcement mode, a role that holds `*`. `POST .../policy/validate`
//! reports them with a [`RiskAcknowledgement`] that names exactly what was
//! judged, and `POST .../policy/drafts/{id}/publish` refuses a candidate with
//! risks unless its request sends that acknowledgement back. There is no
//! force flag: an acknowledgement is of one candidate, over one live policy,
//! against one resource snapshot, for one publisher, with one exact set of
//! risks, and it lapses after [`RISK_ACKNOWLEDGEMENT_TTL`].
//!
//! The gate judges inside [`admit_policy_resources`], under the policy write
//! lock and on the same read of the resources as every other cross-resource
//! check, so what is compared is what is committed.
//!
//! An acknowledgement is a statement, not a credential. It is neither signed
//! nor stored: the publisher is authenticated and authorized by the request
//! that carries it, every member is recomputed here, and a caller who forged
//! one would only have acknowledged the risks it names. The issue time keeps
//! an old review from being reused, not a determined publisher out.

use super::*;

/// How long an acknowledgement lasts after the validation that issued it.
pub(super) const RISK_ACKNOWLEDGEMENT_TTL: time::Duration = time::Duration::minutes(15);
/// How far ahead of this replica's clock the issuing replica's may be.
const RISK_ACKNOWLEDGEMENT_CLOCK_SKEW: time::Duration = time::Duration::minutes(1);
/// The publication carries risks and its request acknowledged none.
pub(super) const RISKS_UNACKNOWLEDGED_REASON: &str = "policy_risks_unacknowledged";
/// The request's acknowledgement is of something else, or has lapsed.
pub(super) const RISK_ACKNOWLEDGEMENT_STALE_REASON: &str = "policy_risk_acknowledgement_stale";

/// One risk: its stable code, and where in the candidate it is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcknowledgedRisk {
    code: String,
    pointer: String,
}

/// What a publisher acknowledges, as validation issues it and a publication
/// sends it back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RiskAcknowledgement {
    candidate_etag: String,
    base_etag: String,
    resource_snapshot_digest: Option<String>,
    /// Sorted and unique.
    risks: Vec<AcknowledgedRisk>,
    /// A digest of the publisher's issuer and subject.
    publisher: String,
    issued_at: String,
}

impl RiskAcknowledgement {
    /// The acknowledgement `principal` would make of publishing `candidate`
    /// over the policy `base_etag` names, or `None` when `review` found no
    /// risk.
    pub(super) fn of(
        review: &rbac::policy_resources::ResourceValidation,
        principal: &auth::Principal,
        base_etag: &str,
        candidate: &rbac::Policy,
        now: OffsetDateTime,
    ) -> ResponseResult<Option<Self>> {
        let mut risks: Vec<AcknowledgedRisk> = review
            .risks()
            .map(|risk| AcknowledgedRisk {
                code: risk.code.to_owned(),
                pointer: risk.pointer.clone(),
            })
            .collect();
        if risks.is_empty() {
            return Ok(None);
        }
        risks.sort();
        risks.dedup();
        let failed = |error: &dyn std::fmt::Display| {
            tracing::error!(error = %error, "a policy risk acknowledgement could not be built");
            Box::new(internal_server_error("policy risks could not be described"))
        };
        Ok(Some(Self {
            candidate_etag: policy_etag(candidate).map_err(|error| failed(&error))?,
            base_etag: base_etag.to_owned(),
            resource_snapshot_digest: review.snapshot().digest().map(str::to_owned),
            risks,
            publisher: publisher_digest(principal),
            issued_at: now.format(&Rfc3339).map_err(|error| failed(&error))?,
        }))
    }

    /// The members of `self` that are not what `current` says now, by name.
    fn stale_members(&self, current: &Self, now: OffsetDateTime) -> Vec<&'static str> {
        let lapsed = OffsetDateTime::parse(&self.issued_at, &Rfc3339).map_or(true, |issued| {
            let age = now - issued;
            age > RISK_ACKNOWLEDGEMENT_TTL || age < -RISK_ACKNOWLEDGEMENT_CLOCK_SKEW
        });
        [
            (
                "candidate_etag",
                self.candidate_etag != current.candidate_etag,
            ),
            ("base_etag", self.base_etag != current.base_etag),
            (
                "resource_snapshot_digest",
                self.resource_snapshot_digest != current.resource_snapshot_digest,
            ),
            ("risks", self.risks != current.risks),
            ("publisher", self.publisher != current.publisher),
            ("issued_at", lapsed),
        ]
        .into_iter()
        .filter_map(|(member, stale)| stale.then_some(member))
        .collect()
    }
}

/// The identity an acknowledgement belongs to: the canonical issuer (empty
/// when authentication established none) and the subject, as a digest, so a
/// response repeats neither.
fn publisher_digest(principal: &auth::Principal) -> String {
    let issuer = principal
        .issuer
        .as_deref()
        .and_then(auth::principal::canonical_issuer)
        .unwrap_or_default();
    let identity = Sha256::new()
        .chain_update(b"greengateway.policy-risk-publisher.v1\0")
        .chain_update(issuer)
        .chain_update(b"\0")
        .chain_update(&principal.user_id)
        .finalize();
    format!("sha256:{}", hex::encode(identity))
}

/// Held in a publication request's extensions when its risks must be
/// acknowledged, with the acknowledgement it sent, if any. A draft
/// publication always carries one, through whichever commit path it takes;
/// the other policy writes carry none, and record their risks only.
#[derive(Clone)]
pub(super) struct RiskGate(pub(super) Option<RiskAcknowledgement>);

/// Why the gate refused: the stable code, and the `409`.
pub(super) struct RiskRefusal {
    pub(super) code: &'static str,
    pub(super) response: Box<Response>,
}

impl RiskGate {
    /// Admits a publication whose risks, if it has any, are exactly the ones
    /// `current` describes. An acknowledgement sent for a candidate that
    /// carries no risk now is of something else, and is refused as one.
    pub(super) fn admit(
        &self,
        current: Option<&RiskAcknowledgement>,
        now: OffsetDateTime,
    ) -> Result<(), RiskRefusal> {
        let risks = current.map_or(&[][..], |current| current.risks.as_slice());
        let (code, error, stale) = match (&self.0, current) {
            (None, None) => return Ok(()),
            (Some(sent), Some(current)) => {
                let stale = sent.stale_members(current, now);
                if stale.is_empty() {
                    return Ok(());
                }
                (
                    RISK_ACKNOWLEDGEMENT_STALE_REASON,
                    "the risk acknowledgement does not match this publication; validate the draft and review its risks again",
                    stale,
                )
            }
            (Some(_), None) => (
                RISK_ACKNOWLEDGEMENT_STALE_REASON,
                "the risk acknowledgement names risks this publication does not carry; validate the draft again",
                vec!["risks"],
            ),
            (None, Some(_)) => (
                RISKS_UNACKNOWLEDGED_REASON,
                "this publication carries risks; validate the draft, review them, and send back the risk_acknowledgement the validation returned",
                Vec::new(),
            ),
        };
        let mut body = json!({ "error": error, "reason": code, "risks": risks });
        if let (false, Some(body)) = (stale.is_empty(), body.as_object_mut()) {
            body.insert("stale".to_owned(), json!(stale));
        }
        Err(RiskRefusal {
            code,
            response: Box::new((StatusCode::CONFLICT, Json(body)).into_response()),
        })
    }
}
