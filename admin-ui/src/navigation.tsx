import type { ReactNode } from 'react';

/**
 * Every admin view, once: the sidebar, the dashboard's directory and the page
 * titles all read this list.
 */
export type NavItem = {
  to: string;
  /** The sidebar's short name. */
  label: string;
  /** The page's title, and its name in the dashboard's directory. */
  title: string;
  description: string;
  icon: IconName;
  /** Matches only this exact path, because another view lives below it. */
  end?: boolean;
};

export type NavGroup = { label: string; items: readonly NavItem[] };

export const DASHBOARD: NavItem = {
  to: '/',
  label: 'Dashboard',
  title: 'Dashboard',
  description: 'Traffic at a glance and sign-in',
  icon: 'dashboard',
  end: true,
};

export const NAV_GROUPS: readonly NavGroup[] = [
  {
    label: 'Observe',
    items: [
      { to: '/traffic', label: 'Traffic', title: 'Traffic inventory', description: 'Discovered endpoints and rule coverage', icon: 'traffic' },
      { to: '/logs', label: 'Logs', title: 'Log explorer', description: 'Audit history and filters', icon: 'logs' },
      { to: '/live', label: 'Live', title: 'Live tail', description: 'Streaming audit events', icon: 'live' },
      { to: '/signals', label: 'Signals', title: 'Signals', description: 'Discovery findings and review actions', icon: 'signals' },
    ],
  },
  {
    label: 'Policy',
    items: [
      { to: '/rules', label: 'Rules', title: 'Rulebase', description: 'Ordered zero trust rules, modes, and evidence', icon: 'rules' },
      { to: '/policy/rules/editor', label: 'Rule editor', title: 'Rule editor', description: 'Create or edit one policy rule', icon: 'edit' },
      { to: '/policy/studio', label: 'Policy Studio', title: 'Policy Studio', description: 'Edit the whole policy in a validated draft', icon: 'studio' },
      { to: '/policy/shadow-review', label: 'Shadow review', title: 'Shadow review', description: 'Review would-deny events from shadow rules', icon: 'shadow' },
      { to: '/policy/approvals', label: 'Approvals', title: 'Policy approvals', description: 'Changes waiting for a second person', icon: 'approvals' },
      { to: '/policy/history', label: 'History', title: 'Policy history', description: 'Version timeline and rollback', icon: 'history' },
    ],
  },
  {
    label: 'Access',
    items: [
      { to: '/access-review', label: 'Roles', title: 'Roles and access review', description: 'Who can do what, with a file for reviewers', icon: 'identities' },
      { to: '/identities', label: 'Identities', title: 'Identity directory', description: 'Users, bots, issuers, and auth methods', icon: 'identities' },
      { to: '/tokens', label: 'Tokens', title: 'Tokens', description: 'Create, rotate, and revoke service tokens', icon: 'tokens' },
    ],
  },
  {
    label: 'Upstreams',
    items: [
      { to: '/connections', label: 'Connections', title: 'Connections', description: 'Configure, test, and refresh upstream connections', icon: 'connections' },
      { to: '/tools', label: 'Tool inventory', title: 'Tool inventory', description: 'Review registered tools and connection health', icon: 'tools', end: true },
      { to: '/tools/openapi', label: 'OpenAPI tools', title: 'OpenAPI tools', description: 'Review OpenAPI tools before registration', icon: 'openapi' },
      { to: '/mcp-clients', label: 'MCP clients', title: 'MCP clients', description: 'Client settings for connecting agents', icon: 'clients' },
    ],
  },
  {
    label: 'System',
    items: [
      { to: '/setup', label: 'Setup Center', title: 'Setup Center', description: 'Production readiness and configuration revisions', icon: 'setup' },
      { to: '/cluster', label: 'Cluster', title: 'Cluster', description: 'Readiness, replicas, and background task health', icon: 'cluster' },
      { to: '/status', label: 'Status', title: 'Status', description: 'Gateway runtime and config', icon: 'status' },
    ],
  },
];

/** Views opened from another view: their title and the group they belong to. */
const DETAIL_PAGES: ReadonlyArray<{ pattern: RegExp; title: string; group: string }> = [
  { pattern: /^\/traffic\/detail$/, title: 'Traffic detail', group: 'Observe' },
  { pattern: /^\/identities\/detail$/, title: 'Identity detail', group: 'Access' },
  { pattern: /^\/connections\/new$/, title: 'New connection', group: 'Upstreams' },
  { pattern: /^\/connections\/[^/]+\/edit$/, title: 'Edit connection', group: 'Upstreams' },
  { pattern: /^\/connections\/[^/]+$/, title: 'Connection details', group: 'Upstreams' },
  { pattern: /^\/tools\/[^/]+\/playground$/, title: 'Tool playground', group: 'Upstreams' },
  { pattern: /^\/tools\/[^/]+$/, title: 'Tool details', group: 'Upstreams' },
];

export function pageForPath(pathname: string): { title: string; group: string | null } {
  if (pathname === DASHBOARD.to) return { title: DASHBOARD.title, group: null };
  for (const group of NAV_GROUPS) {
    const item = group.items.find(({ to }) => to === pathname);
    if (item) return { title: item.title, group: group.label };
  }
  const detail = DETAIL_PAGES.find(({ pattern }) => pattern.test(pathname));
  return detail ? { title: detail.title, group: detail.group } : { title: 'Not found', group: null };
}

const ICONS = {
  dashboard: <><rect x="2.5" y="2.5" width="4.5" height="6" rx="1" /><rect x="9" y="2.5" width="4.5" height="3.5" rx="1" /><rect x="2.5" y="10.5" width="4.5" height="3" rx="1" /><rect x="9" y="8" width="4.5" height="5.5" rx="1" /></>,
  traffic: <path d="M2 5h10M9.5 2.5 12 5 9.5 7.5M14 11H4M6.5 8.5 4 11l2.5 2.5" />,
  logs: <path d="M3 3.500h10M3 6.500h10M3 9.500h7M3 12.500h5" />,
  live: <path d="M1.5 8h3l2-5 3 10 2-5h3" />,
  signals: <path d="M4 11.500V7a4 4 0 0 1 8 0v4.500M2.5 11.500h11M6.5 13.750h3" />,
  rules: <path d="M8 1.75 13 3.500v4c0 3.25-2 5.5-5 6.75-3-1.25-5-3.5-5-6.750v-4zM5.75 7.75 7.5 9.500l3-3" />,
  edit: <path d="m10.75 2.75 2.5 2.500L5.5 13l-3 .5.5-3zM9 4.5 11.5 7" />,
  studio: <path d="M3 4h4M10.5 4H13M3 8h1.500M8 8h5M3 12h6M12.5 12h.5M8.75 2.500v3M6.25 6.500v3M10.75 10.500v3" />,
  shadow: <><path d="M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8Z" /><circle cx="8" cy="8" r="1.75" /></>,
  history: <path d="M2.5 8a5.5 5.5 0 1 0 1.75-4L2.5 5.500M2.5 2.500v3h3M8 5v3l2 1.5" />,
  approvals: <><path d="M13.5 8.5V12a1.5 1.5 0 0 1-1.5 1.500H4A1.5 1.5 0 0 1 2.5 12V4A1.5 1.5 0 0 1 4 2.500h5" /><path d="m5.5 7.500 2.25 2.250L13.5 4" /></>,
  identities: <><circle cx="6" cy="5.5" r="2.5" /><path d="M1.75 13c.4-2.4 2-3.75 4.25-3.750S9.85 10.6 10.25 13M10.5 3.250a2.5 2.5 0 0 1 0 4.500M12 9.750c1.25.6 2 1.65 2.25 3.25" /></>,
  tokens: <><circle cx="5" cy="11" r="2.75" /><path d="m7 9 6-6M10.5 5.500l2 2M12 4l1.25 1.25" /></>,
  connections: <path d="M6 10 10 6M7 4.500l1.25-1.250a3.18 3.18 0 0 1 4.5 4.500L11.5 9M9 11.500l-1.25 1.250a3.18 3.18 0 0 1-4.5-4.500L4.5 7" />,
  tools: <path d="M9.75 6.25 3.5 12.500M13.25 4.500l-2 2-1.75-1.75 2-2a3.25 3.25 0 0 0-4 4.250L2.75 11.750a1.06 1.06 0 0 0 1.5 1.500L9 8.500a3.25 3.25 0 0 0 4.25-4Z" />,
  openapi: <path d="M5.5 3.500C4 3.5 4.25 5 4.25 6.250S3.5 8 2.5 8c1 0 1.75.5 1.75 1.750S4 12.5 5.5 12.500M10.5 3.500c1.5 0 1.25 1.5 1.25 2.750S12.5 8 13.5 8c-1 0-1.75.5-1.75 1.750s.25 2.75-1.25 2.75" />,
  clients: <><rect x="2" y="3" width="12" height="10" rx="1.5" /><path d="m4.75 6.25 2 1.75-2 1.750M8.5 10h2.75" /></>,
  setup: <path d="m2.5 4 1 1 2-2M8 4h5.500M2.5 8.500l1 1 2-2M8 8.500h5.500M2.5 13l1 1 2-2M8 13h5.5" />,
  cluster: <><rect x="2" y="2.5" width="12" height="4.5" rx="1" /><rect x="2" y="9" width="12" height="4.5" rx="1" /><path d="M4.5 4.750h.01M4.5 11.250h.01" /></>,
  status: <><circle cx="8" cy="8" r="6" /><path d="m5.5 8.25 1.75 1.75 3.25-3.75" /></>,
  menu: <path d="M2 4.500h12M2 8h12M2 11.500h12" />,
  close: <path d="m3.5 3.5 9 9M12.5 3.500l-9 9" />,
  sun: <><circle cx="8" cy="8" r="2.75" /><path d="M8 1.500v1M8 13.500v1M1.5 8h1M13.5 8h1M3.4 3.400l.7.7M11.9 11.900l.7.7M12.6 3.400l-.7.7M4.1 11.900l-.7.7" /></>,
  moon: <path d="M13.5 9.250A5.75 5.75 0 0 1 6.75 2.500a5.75 5.75 0 1 0 6.75 6.750Z" />,
  filter: <path d="M2 4h12M4.5 8h7M6.5 12h3" />,
  chevron: <path d="m6 4 4 4-4 4" />,
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof ICONS;

/** A decorative line icon in the text's colour. */
export function Icon({ name, size = 16 }: { name: IconName; size?: number }) {
  return (
    <svg
      className="icon"
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {ICONS[name]}
    </svg>
  );
}
