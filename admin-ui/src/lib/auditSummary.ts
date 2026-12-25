import type { AuditEvent } from './audit';
import { policyChangeSentence } from './policyChangeDetail';

const REASONS: Readonly<Record<string, string>> = {
  missing_permission: 'no role of the caller holds the permission this route requires',
  default_deny: 'no route or rule allows it, and the policy denies by default',
  matched_rule: 'a deny rule matched',
  unsafe_path: 'the path is ambiguous (encoding, dot segments or doubled slashes)',
  role_denied: 'no role of the caller may call this tool',
  unknown_tool: 'the policy does not name this tool',
  missing_credential: 'no credential was sent',
  rate_limited: 'too many requests from this address; refused before sign-in was checked',
  policy_approval_required: 'a second person has to approve it first',
};

/** The reason codes this has words for, for a filter's suggestions. */
export const AUDIT_REASON_CODES: readonly string[] = Object.keys(REASONS);

/** A known reason code in words; any other code as it is. */
export function auditReasonText(reason: string): string {
  return REASONS[reason] ?? reason;
}

function text(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function who(event: AuditEvent): string {
  return event.actor?.user_id ?? 'An unidentified caller';
}

/**
 * One audit event in a sentence, for a reader who does not know the event
 * catalogue. Null for an event type this has no words for: the record itself
 * is always shown beside it.
 */
export function summarizeAuditEvent(event: AuditEvent): string | null {
  const p = event.payload;
  const method = text(p.method);
  const path = text(p.path);
  const target = [method, path].filter(Boolean).join(' ');
  const reason = text(p.reason) ?? text(p.policy_reason) ?? text(p.failure_reason);
  const because = reason ? `: ${auditReasonText(reason)}` : '';
  const tool = text(p.tool_name);
  switch (event.event_type) {
    case 'auth.success':
      return `${who(event)} was signed in${text(p.auth_mode) ? ` (${text(p.auth_mode)})` : ''}${path ? ` for ${path}` : ''}.`;
    case 'auth.failure':
      return `A credential was refused${path ? ` for ${path}` : ''}${because}.`;
    case 'authz.allowed':
      return `${who(event)} was allowed ${target || 'the request'}${text(p.permission) ? ` with permission ${text(p.permission)}` : ''}.`;
    case 'authz.denied':
      return `${who(event)} was refused ${target || 'the request'}${because}${
        text(p.permission) && reason === 'missing_permission' ? ` (${text(p.permission)})` : ''
      }.`;
    case 'http.request_observed': {
      const status = typeof p.status === 'number' ? p.status : null;
      const outcome =
        status === 429
          ? 'was rate limited before sign-in was checked'
          : status === 401
            ? `was not signed in${text(p.auth_reason) ? `: ${text(p.auth_reason)}` : ''}`
            : status === 403
              ? `was refused${because}`
              : status !== null
                ? `was answered ${status}`
                : 'was observed';
      const sent = text(p.client_request_id);
      return `${target || 'A request'} from ${event.actor?.user_id ?? 'an unidentified caller'} ${outcome}.${
        sent ? ` The caller sent the request ID ${sent}; the gateway used its own.` : ''
      }`;
    }
    case 'policy.changed':
      return `${who(event)} changed the live policy${
        Array.isArray(p.changed_sections) && p.changed_sections.length > 0
          ? ` (${p.changed_sections.join(', ')})`
          : ''
      }.${policyChangeSentence(p.changes)} Policy history shows what changed.`;
    case 'policy.file_reloaded':
      return `The policy file on disk changed and the gateway loaded it.${policyChangeSentence(p.changes)}`;
    case 'policy.file_reload_failed':
      return `The policy file on disk changed but was refused${because}. The earlier policy is still live.`;
    case 'policy.approval_requested':
      return `${who(event)} asked for a policy change to be approved.`;
    case 'policy.approval_approved':
      return `${who(event)} approved a policy change.`;
    case 'policy.approval_rejected':
      return `${who(event)} rejected a policy change.`;
    case 'policy.approval_withdrawn':
      return `${who(event)} withdrew a request for approval.`;
    case 'policy.publication_refused':
    case 'policy.draft_publish_refused':
      return `A policy change by ${who(event)} was not published${because}.`;
    case 'policy.draft_published':
      return `${who(event)} published a policy draft.`;
    case 'service_token.changed':
      return `${who(event)} changed service token ${text(p.token_name) ?? text(p.token_id) ?? ''}${
        text(p.action) ? ` (${text(p.action)?.replace(/_/g, ' ')})` : ''
      }.`;
    case 'tool.invoke_start':
      return `${who(event)} started a call to tool ${tool ?? '(unnamed)'}.`;
    case 'tool.invoke_success':
      return `The call to tool ${tool ?? '(unnamed)'} by ${who(event)} succeeded.`;
    case 'tool.invoke_rejected':
      return `${who(event)} was refused tool ${tool ?? '(unnamed)'}${because}.`;
    case 'tool.invoke_failure':
      return `The call to tool ${tool ?? '(unnamed)'} by ${who(event)} failed${because}.`;
    case 'upstream.health_state_changed':
      return `Upstream ${text(p.endpoint_id) ?? ''} in pool ${text(p.pool_id) ?? ''} is now ${text(p.state) ?? 'in another state'}.`;
    case 'gateway.startup':
      return 'The gateway started.';
    case 'gateway.ready':
      return 'The gateway became ready to serve.';
    case 'gateway.shutdown_started':
      return 'The gateway began shutting down.';
    case 'gateway.shutdown_completed':
      return 'The gateway finished shutting down.';
    default:
      return null;
  }
}

/** Event types the Logs filter offers; any other type can still be typed. */
export const COMMON_AUDIT_EVENT_TYPES: readonly string[] = [
  'http.request_observed',
  'auth.failure',
  'auth.success',
  'authz.denied',
  'authz.allowed',
  'policy.changed',
  'policy.file_reloaded',
  'policy.file_reload_failed',
  'policy.approval_requested',
  'policy.approval_approved',
  'policy.approval_rejected',
  'policy.publication_refused',
  'policy.draft_published',
  'service_token.changed',
  'admin_session.ended',
  'tool.invoke_start',
  'tool.invoke_success',
  'tool.invoke_rejected',
  'tool.invoke_failure',
  'tool_registry.changed',
  'connection.changed',
  'connection.tested',
  'config.activated',
  'signal.opened',
  'upstream.health_state_changed',
  'upstream.circuit_state_changed',
  'gateway.startup',
  'gateway.shutdown_started',
];
