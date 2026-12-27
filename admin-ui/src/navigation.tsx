import type { ReactNode } from 'react';

/**
 * Every admin view, once: the sidebar and the page titles read this list.
 */
export type NavItem = {
  to: string;
  /** The page's one name: in the sidebar, in the browser's tab and as its title. */
  title: string;
  /** Matches only this exact path, because another view lives below it. */
  end?: boolean;
};

export type NavGroup = { label: string; items: readonly NavItem[] };

export const DASHBOARD: NavItem = {
  to: '/',
  title: 'Dashboard',
  end: true,
};

export const NAV_GROUPS: readonly NavGroup[] = [
  {
    label: 'Observe',
    items: [
      { to: '/traffic', title: 'Traffic' },
      { to: '/logs', title: 'Logs' },
      { to: '/live', title: 'Live' },
      { to: '/signals', title: 'Signals' },
    ],
  },
  {
    label: 'Policy',
    items: [
      { to: '/rules', title: 'Rules' },
      { to: '/policy/rules/editor', title: 'Rule editor' },
      { to: '/policy/studio', title: 'Policy Studio' },
      { to: '/policy/shadow-review', title: 'Shadow review' },
      { to: '/policy/approvals', title: 'Approvals' },
      { to: '/policy/history', title: 'History' },
    ],
  },
  {
    label: 'Access',
    items: [
      { to: '/access-review', title: 'Roles' },
      { to: '/identities', title: 'Identities' },
      { to: '/tokens', title: 'Tokens' },
    ],
  },
  {
    label: 'Upstreams',
    items: [
      { to: '/connections', title: 'Connections' },
      { to: '/tools', title: 'Tool inventory', end: true },
      { to: '/tools/openapi', title: 'OpenAPI tools' },
      { to: '/mcp-clients', title: 'MCP clients' },
    ],
  },
  {
    label: 'System',
    items: [
      { to: '/setup', title: 'Setup Center' },
      { to: '/cluster', title: 'Cluster' },
      { to: '/status', title: 'Status' },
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
  menu: <path d="M2 4.500h12M2 8h12M2 11.500h12" />,
  close: <path d="m3.5 3.5 9 9M12.5 3.500l-9 9" />,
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
