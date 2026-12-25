import { useMemo } from 'react';

import type { PolicyDocument } from '../lib/policy';
import {
  comparePolicies,
  comparisonSummary,
  type PolicyChange,
  type PolicyChangeKind,
} from '../lib/policyComparison';

const KINDS: Readonly<Record<PolicyChangeKind, { label: string; badge: string }>> = {
  added: { label: 'Added', badge: 'success' },
  removed: { label: 'Removed', badge: 'danger' },
  changed: { label: 'Changed', badge: 'warning' },
  moved: { label: 'Moved', badge: 'neutral' },
};

/** What replacing one policy with another changes, in words. */
export function PolicyComparison({
  before,
  after,
  basis = 'live',
}: {
  before: PolicyDocument;
  after: PolicyDocument;
  /** What `before` is: the live policy, or the version before a recorded one. */
  basis?: 'live' | 'previous';
}) {
  const basisName = basis === 'live' ? 'the live policy' : 'the version before';
  const sections = useMemo(() => comparePolicies(before, after), [before, after]);
  if (sections.length === 0) {
    return <p className="policy-comparison-summary">Nothing differs from {basisName}.</p>;
  }
  return (
    <div className="policy-comparison" role="group" aria-label="What changes">
      <p className="policy-comparison-summary">
        Compared with {basisName}: {comparisonSummary(sections)}.
      </p>
      {sections.map((section) => (
        <section key={section.member} aria-label={section.label}>
          <h4>{section.label}</h4>
          <ul>
            {section.changes.map((change, index) => (
              <Change basis={basis} change={change} key={`${index}:${change.name}`} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

function Change({ change, basis }: { change: PolicyChange; basis: 'live' | 'previous' }) {
  const kind = KINDS[change.kind];
  const both = change.before !== null && change.after !== null;
  return (
    <li>
      <p className="policy-comparison-name">
        <span className={`badge ${kind.badge}`}>{kind.label}</span> {change.name}
      </p>
      {both ? (
        <dl>
          <div>
            <dt>{basis === 'live' ? 'Now' : 'Before'}</dt>
            <dd>{change.before}</dd>
          </div>
          <div>
            <dt>After</dt>
            <dd>{change.after}</dd>
          </div>
        </dl>
      ) : change.before !== null || change.after !== null ? (
        <p>{change.after ?? change.before}</p>
      ) : null}
      {change.details.map((detail, index) => (
        <p className="policy-comparison-detail" key={index}>
          {detail}
        </p>
      ))}
    </li>
  );
}
