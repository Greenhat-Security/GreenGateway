import { useSyncExternalStore } from 'react';

import { subscribeAdminSession } from './adminSession';

/** A policy change the gateway did not publish but filed for approval. */
export type AdminFiledPolicyApproval = Readonly<{
  approval_id: string;
  state: string;
}>;

let filed: AdminFiledPolicyApproval | null = null;
const listeners = new Set<() => void>();

/** Remember the last filed change, or forget it, for the notice every view shows. */
export function setFiledApproval(next: AdminFiledPolicyApproval | null) {
  if (filed === next) return;
  filed = next;
  for (const listener of listeners) listener();
}

// What one person filed is not shown to whoever signs in next.
subscribeAdminSession((event) => {
  if (event.kind === 'identity' || event.kind === 'unauthenticated') setFiledApproval(null);
});

export function useFiledApproval(): AdminFiledPolicyApproval | null {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    () => filed,
    () => null,
  );
}
