import { NavLink } from 'react-router-dom';

const RULE_WORKSPACE_LINKS = [
  { label: 'Rules', to: '/rules' },
  { label: 'Rule editor', to: '/policy/rules/editor' },
  { label: 'Policy Studio', to: '/policy/studio' },
  { label: 'Shadow review', to: '/policy/shadow-review' },
  { label: 'Approvals', to: '/policy/approvals' },
  { label: 'History', to: '/policy/history' },
];

export function RuleWorkspaceNav() {
  return (
    <nav className="rule-workspace-nav" aria-label="Rules workspace">
      {RULE_WORKSPACE_LINKS.map((link) => (
        <NavLink
          className={({ isActive }) =>
            isActive ? 'rule-workspace-tab is-active' : 'rule-workspace-tab'
          }
          end={link.to === '/rules'}
          key={link.to}
          to={link.to}
        >
          {link.label}
        </NavLink>
      ))}
    </nav>
  );
}
