import { Link } from 'react-router-dom';

import { setFiledApproval, useFiledApproval } from '../lib/filedApproval';

/** Says, on every view, that a change waits for approval instead of being live. */
export function FiledApprovalNotice() {
  const filed = useFiledApproval();
  return (
    <div role="status">
      {filed ? (
        <div className="error-panel alert info filed-approval-notice">
          <h2>Sent for approval</h2>
          <p>
            Nothing has changed yet. This gateway needs a second person to approve each policy
            change before it can be published.
          </p>
          <div className="session-actions">
            <Link
              to={`/policy/approvals?request=${encodeURIComponent(filed.approval_id)}`}
              onClick={() => setFiledApproval(null)}
            >
              View request
            </Link>
            <button
              type="button"
              className="secondary-button"
              onClick={() => setFiledApproval(null)}
            >
              Dismiss
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
