import { Link } from 'react-router-dom';

import type { PathCaseGap } from '../lib/pathCase';

/** Advice only: the rule is saved and enforced exactly as written. */
export function PathCaseWarning({ gap }: { gap: PathCaseGap }) {
  return (
    <div className="path-case-warning alert warning" role="note">
      <strong>Changing upper or lower case can get past this rule.</strong>
      <span>
        Paths match exactly, so <code>{gap.denied}</code> is denied but{' '}
        <code>{gap.passes}</code> is not, and <PassedBy through={gap.through} />. If your API server
        ignores upper and lower case, it serves both as the same page.
      </span>
      <span>
        To close the gap, turn on <strong>Ignore upper and lower case</strong> under the path
        pattern. {REMEDY[gap.through.kind]}
      </span>
    </div>
  );
}

function PassedBy({ through }: { through: PathCaseGap['through'] }) {
  switch (through.kind) {
    case 'rule':
      return <>rule <code>{through.id}</code> lets it through</>;
    case 'route':
      return (
        <>
          the route <code>{through.pathPrefix}</code> lets in any caller with{' '}
          <code>{through.permission}</code>
        </>
      );
    case 'default':
      return <>the policy lets through whatever no rule or route matches</>;
  }
}

/** Every such rule of the policy, for the page that lists them. */
export function PathCaseSummary({ gaps }: { gaps: Array<{ id: string; gap: PathCaseGap }> }) {
  return (
    <div className="path-case-warning alert warning" role="note">
      <strong>
        Changing upper or lower case can get past{' '}
        {gaps.length === 1 ? 'a deny rule' : `${gaps.length} deny rules`}.
      </strong>
      <span>
        Paths match exactly. This matters if your API server ignores upper and lower case. Open a
        rule to see how to close the gap.
      </span>
      <ul>
        {gaps.map(({ id, gap }) => (
          <li key={id}>
            <Link to={`/policy/rules/editor?rule_id=${encodeURIComponent(id)}`}>{id}</Link>: it does
            not deny <code>{gap.passes}</code>, and <PassedBy through={gap.through} />.
          </li>
        ))}
      </ul>
    </div>
  );
}

const REMEDY = {
  rule: 'You can also narrow that rule to the paths callers need, or make the API server treat paths as case-sensitive.',
  route: 'You can also split that route into the paths callers need, or make the API server treat paths as case-sensitive.',
  default: 'You can also deny by default and allow the paths callers need, or make the API server treat paths as case-sensitive.',
} as const;
