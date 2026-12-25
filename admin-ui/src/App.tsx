import { useAdminCapabilities, useAdminIdentityVersion, useAdminUnauthenticated } from './lib/adminCapabilities';
import { adminIdentityChanged, adminNavigationChanged, subscribeAdminSession } from './lib/adminSession';
import { FormEvent, MouseEvent, useCallback, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import {
  BrowserRouter,
  Link,
  NavLink,
  Route,
  Routes,
  useLocation,
} from 'react-router-dom';

import {
  assertAdminRequestOrigin,
  clearMemoryToken,
  getCredentialSelection,
  getMemoryToken,
  isBearerSelected,
  selectBearerMode,
  setMemoryToken,
  getSignOutReason,
  type SignOutReason,
} from './lib/auth';
import { adminApiUrl, adminBasePath } from './lib/config';
import { useKeepFocus } from './lib/keepFocus';
import { addCsrfHeader, adminFetchJson, AdminApiError, fetchAdminCapabilities } from './lib/api';
import {
  AdminAuthDiscovery,
  AdminAuthDiscoverySource,
  AdminSessionOffer,
  createAdminAuthDiscovery,
} from './lib/adminAuthDiscovery';
import { beginTokenSession, isSessionIssued, revokeAdminSession, type TokenSessionOutcome } from './lib/tokenSession';
import {
  CapabilityDetail,
  CapabilityInventoryView,
} from './views/CapabilityInventoryView';
import { FirstTokenHelp } from './views/FirstTokenHelp';
import { DASHBOARD, Icon, NAV_GROUPS, pageForPath, type NavItem } from './navigation';
import { ClusterView } from './views/ClusterView';
import { ConnectionDetail } from './views/ConnectionDetail';
import { ConnectionEditor } from './views/ConnectionEditor';
import { ConnectionsView } from './views/ConnectionsView';
import { IdentitiesView } from './views/IdentitiesView';
import { LiveTail } from './views/LiveTail';
import { LogExplorer } from './views/LogExplorer';
import { McpClientsView } from './views/McpClientsView';
import { OpenApiToolsView } from './views/OpenApiToolsView';
import { FiledApprovalNotice } from './views/FiledApprovalNotice';
import { PolicyApprovalsView } from './views/PolicyApprovalsView';
import { AccessReviewView } from './views/AccessReviewView';
import { PolicyHistoryView } from './views/PolicyHistoryView';
import { PolicyStudioView } from './views/PolicyStudioView';
import { releaseHeldPolicyEdits, useHoldsPolicyEdits } from './views/policy-studio/heldEdits';
import { PrincipalDetail } from './views/PrincipalDetail';
import { RuleEditor } from './views/RuleEditor';
import { RuleTable } from './views/RuleTable';
import { ShadowReviewView } from './views/ShadowReviewView';
import { SetupCenterView } from './views/SetupCenterView';
import { SignalsView } from './views/SignalsView';
import { StatusPage } from './views/StatusPage';
import { TrafficEndpointDetail } from './views/TrafficEndpointDetail';
import { TrafficInventory } from './views/TrafficInventory';
import { TrafficOverview } from './views/TrafficOverview';
import { TokensView } from './views/TokensView';
import { ToolPlayground } from './views/ToolPlayground';

const THEME_STORAGE_KEY = 'greengateway_admin_theme';
// The sidebar's breakpoint in styles/shell.css.
const WIDE_LAYOUT = '(min-width: 960px)';

type ThemeName = 'light' | 'dark';

export function App() {
  return (
    <BrowserRouter basename={adminBasePath()}>
      <AdminShell />
    </BrowserRouter>
  );
}

/** What the console says when the gateway will not accept it. */
const SIGN_OUT: Record<SignOutReason, { heading: string; message: string; status: string }> = {
  'signed-out': {
    heading: 'Sign in to continue',
    message: 'You are not signed in. A pasted bearer token is forgotten when the page is reloaded.',
    status: 'Not signed in.',
  },
  expired: {
    heading: 'Admin session expired',
    message: 'Sign in again to continue. Previous session data has been cleared.',
    status: 'Session ended. Sign in again.',
  },
  rejected: {
    heading: 'Token not accepted',
    message: 'The gateway did not accept that token. It may be mistyped or expired.',
    status: 'The gateway did not accept that token. It may be mistyped or expired.',
  },
};

const IN_THIS_TAB = 'The token is active in this tab until reload.';

/** Why a pasted token could not be kept for after a reload. */
const NOT_KEPT: Record<Exclude<TokenSessionOutcome, 'kept'>, string> = {
  refused: `${IN_THIS_TAB} The gateway keeps no session for it.`,
  origin: `${IN_THIS_TAB} To stay signed in after one, open this console at the gateway’s configured public address.`,
  'no-cookie': `${IN_THIS_TAB} This browser did not keep the session cookie, which needs HTTPS.`,
  unavailable: `${IN_THIS_TAB} The gateway could not start a session; save the token again to retry.`,
  unconfirmed: `${IN_THIS_TAB} A session may still be active in this browser; to end it, reload this page and log out.`,
};

function AdminSessionExpired() {
  const alertRef = useRef<HTMLDivElement>(null);
  const [checking, setChecking] = useState(false);
  const [message, setMessage] = useState(() => SIGN_OUT[getSignOutReason()].message);
  const [reason] = useState(getSignOutReason);
  const holdsPolicyEdits = useHoldsPolicyEdits();
  useEffect(() => { alertRef.current?.focus(); }, []);

  async function checkSession() {
    setChecking(true);
    try {
      // The transport signals successful authentication, remounting the route.
      await fetchAdminCapabilities(AbortSignal.timeout(10_000));
    } catch (error) {
      setMessage(error instanceof AdminApiError && error.status === 401
        ? 'Sign in again to continue.'
        : error instanceof AdminApiError && error.status === 403
          ? 'Your session cannot read admin permissions.'
          : 'Admin permissions are temporarily unavailable. Try checking your session again.');
    } finally {
      setChecking(false);
    }
  }

  return <main className="panel">
    <div className="error-panel alert warning" role="alert" tabIndex={-1} ref={alertRef}>
      <h2>{SIGN_OUT[reason].heading}</h2>
      <p>{message}</p>
      {holdsPolicyEdits ? (
        <p>
          Only your unsaved Policy Studio edits are still held, in this page. Sign in again without
          leaving it (in another tab, then Check session, or with a bearer token) and open the Policy
          Studio: it restores them once the gateway confirms the session owns their draft. Reloading
          or leaving the page, or logging out, discards them.
        </p>
      ) : null}
    </div>
    <div className="session-actions">
      <Link className="primary-button" to="/">Sign in</Link>
      <button type="button" className="secondary-button" disabled={checking} onClick={() => { void checkSession(); }}>
        {checking ? 'Checking session' : 'Check session'}
      </button>
    </div>
  </main>;
}

export function AdminShell() {
  const location = useLocation();
  const identityVersion = useAdminIdentityVersion();
  const unauthenticated = useAdminUnauthenticated();
  useEffect(() => { adminNavigationChanged(); }, [location.pathname]);
  const [theme, setTheme] = useState<ThemeName>(() => readStoredTheme());
  const [authRefreshKey, setAuthRefreshKey] = useState(0);
  const [authCompletionStatus, setAuthCompletionStatus] = useState<string | null>(
    null,
  );
  // One discovery answer for this page load, shared by the completion and the panel.
  const [authDiscovery] = useState(() => createAdminAuthDiscovery());
  const page = pageForPath(location.pathname);
  const [navOpen, setNavOpen] = useState(false);
  const sidebarRef = useRef<HTMLElement>(null);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);
  useKeepFocus(contentRef);
  const announcedPath = useRef(location.pathname);

  // Closing by hand returns focus to the menu button; following a link leaves
  // it to the new page.
  const closeNav = useCallback((returnFocus: boolean) => {
    // The button sits in the inert part of the page until this has rendered.
    flushSync(() => setNavOpen(false));
    if (returnFocus) menuButtonRef.current?.focus();
  }, []);

  useEffect(() => { setNavOpen(false); }, [location]);

  useEffect(() => {
    document.title = `${page.title} · GreenGateway`;
  }, [page.title]);

  // A new view starts at its title, for the keyboard and for screen readers. A
  // view that placed focus itself keeps it.
  useEffect(() => {
    if (navOpen || announcedPath.current === location.pathname) return;
    announcedPath.current = location.pathname;
    if (!contentRef.current?.contains(document.activeElement)) titleRef.current?.focus();
  }, [location.pathname, navOpen]);

  // On a small screen the sidebar is a drawer over an inert page.
  useEffect(() => {
    if (!navOpen) return;
    const sidebar = sidebarRef.current;
    (sidebar?.querySelector<HTMLElement>('.nav-item.active') ??
      sidebar?.querySelector<HTMLElement>('.nav-item'))?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closeNav(true);
    };
    // The wide layout has no drawer to close, so it must not stay inert.
    const wide = window.matchMedia?.(WIDE_LAYOUT);
    const onWide = () => { if (wide?.matches) setNavOpen(false); };
    document.addEventListener('keydown', onKeyDown);
    wide?.addEventListener('change', onWide);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      wide?.removeEventListener('change', onWide);
    };
  }, [navOpen, closeNav]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useEffect(() => {
    void completeAuthFromFragment(authDiscovery).then((result) => {
      if (result) {
        setAuthCompletionStatus(result.status);
        setAuthRefreshKey((current) => current + 1);
      }
    });
  }, [authDiscovery]);

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    localStorageOrNull()?.setItem(THEME_STORAGE_KEY, next);
    setTheme(next);
  }

  // The hash belongs to sign-in completion, so the link must not change it.
  function skipToContent(event: MouseEvent) {
    event.preventDefault();
    contentRef.current?.focus();
  }

  return (
    <div className={navOpen ? 'admin-shell is-nav-open' : 'admin-shell'}>
      <a className="skip-link" href="#content" onClick={skipToContent}>
        Skip to content
      </a>
      <aside
        className="sidebar"
        id="admin-sidebar"
        aria-label="Admin navigation"
        ref={sidebarRef}
      >
        <div className="sidebar-head">
          <div className="logo">
            <svg width="22" height="22" viewBox="0 0 22 22" fill="none" aria-hidden="true">
              <path d="M11 1.5 19.5 5v6c0 5-3.5 8-8.5 9.5C6 19 2.5 16 2.5 11V5Z" fill="currentColor" />
              <path d="M6 11h9M11.5 7.5 15 11l-3.5 3.5" stroke="#0b2118" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span>GreenGateway</span>
          </div>
          <button
            type="button"
            className="icon-button nav-close"
            aria-label="Close menu"
            onClick={() => closeNav(true)}
          >
            <Icon name="close" size={18} />
          </button>
        </div>

        <nav className="nav-section" aria-label="Admin sections">
          <div className="nav-group">
            <SidebarLink item={DASHBOARD} />
          </div>
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <p className="nav-label">{group.label}</p>
              {group.items.map((item) => (
                <SidebarLink item={item} key={item.to} />
              ))}
            </div>
          ))}
        </nav>
      </aside>
      <button
        type="button"
        className="nav-scrim"
        tabIndex={-1}
        aria-label="Dismiss menu"
        onClick={() => closeNav(true)}
      />

      <div className="main" inert={navOpen}>
        <header className="topbar">
          <button
            type="button"
            className="icon-button nav-open"
            aria-label="Open menu"
            aria-expanded={navOpen}
            aria-controls="admin-sidebar"
            ref={menuButtonRef}
            onClick={() => setNavOpen(true)}
          >
            <Icon name="menu" size={20} />
          </button>
          <div className="topbar-trail">
            {page.group ? <p>{page.group}</p> : null}
            <h1 tabIndex={-1} ref={titleRef}>{page.title}</h1>
          </div>
          {unauthenticated && location.pathname !== '/' ? (
            <Link className="topbar-sign-in" to="/">
              Go to sign-in
            </Link>
          ) : null}
          <button
            type="button"
            className="icon-button"
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            onClick={toggleTheme}
          >
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} size={18} />
          </button>
        </header>

        <div className="main-content" id="content" tabIndex={-1} ref={contentRef}>
        <FiledApprovalNotice />
        {unauthenticated && location.pathname !== '/' ? <AdminSessionExpired /> : (
        <Routes key={location.pathname === '/' ? 'dashboard' : identityVersion}>
          <Route
            path="/"
            element={
              <Dashboard
                authRefreshKey={authRefreshKey}
                authCompletionStatus={authCompletionStatus}
                authDiscovery={authDiscovery}
              />
            }
          />
          <Route path="/logs" element={<LogExplorer />} />
          <Route path="/traffic" element={<TrafficInventory />} />
          <Route path="/traffic/detail" element={<TrafficEndpointDetail />} />
          <Route path="/rules" element={<RuleTable />} />
          <Route path="/tokens" element={<TokensView />} />
          <Route path="/connections" element={<ConnectionsView />} />
          <Route path="/connections/new" element={<ConnectionEditor />} />
          <Route path="/connections/:id/edit" element={<ConnectionEditor />} />
          <Route path="/connections/:id" element={<ConnectionDetail />} />
          <Route path="/tools/openapi" element={<OpenApiToolsView />} />
          <Route path="/tools" element={<CapabilityInventoryView />} />
          <Route path="/tools/:id/playground" element={<ToolPlayground />} />
          <Route path="/tools/:id" element={<CapabilityDetail />} />
          <Route path="/mcp-clients" element={<McpClientsView />} />
          <Route path="/identities" element={<IdentitiesView />} />
          <Route path="/identities/detail" element={<PrincipalDetail />} />
          <Route path="/policy/history" element={<PolicyHistoryView />} />
          <Route path="/access-review" element={<AccessReviewView />} />
          <Route path="/policy/approvals" element={<PolicyApprovalsView />} />
          <Route path="/policy/shadow-review" element={<ShadowReviewView />} />
          <Route path="/signals" element={<SignalsView />} />
          <Route path="/policy/rules/editor" element={<RuleEditor />} />
          <Route path="/policy/studio" element={<PolicyStudioView />} />
          <Route path="/live" element={<LiveTail />} />
          <Route path="/cluster" element={<ClusterView />} />
          <Route path="/setup" element={<SetupCenterView />} />
          <Route path="/status" element={<StatusPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
        )}
        </div>
      </div>
    </div>
  );
}

function SidebarLink({ item }: { item: NavItem }) {
  return (
    <NavLink
      to={item.to}
      end={item.end}
      className={({ isActive }) => (isActive ? 'nav-item active' : 'nav-item')}
    >
      <Icon name={item.icon} />
      {item.label}
    </NavLink>
  );
}

function Dashboard({
  authRefreshKey,
  authCompletionStatus,
  authDiscovery,
}: {
  authRefreshKey: number;
  authCompletionStatus: string | null;
  authDiscovery: AdminAuthDiscoverySource;
}) {
  // Signed out, signing in is the only thing to do here, so it comes first.
  // Keys keep both panels mounted when the order changes.
  const { status } = useAdminCapabilities();
  const [signedIn, setSignedIn] = useState(false);
  useEffect(() => {
    // A background check keeps the order it found.
    if (status !== 'loading') setSignedIn(status === 'ready');
  }, [status]);
  const traffic = <TrafficOverview key="traffic" />;
  const token = (
    <TokenPanel
      key="token"
      authRefreshKey={authRefreshKey}
      authCompletionStatus={authCompletionStatus}
      authDiscovery={authDiscovery}
      signedIn={signedIn}
    />
  );

  return (
    <main className="content-grid page-content">
      {signedIn ? [traffic, token] : [token, traffic]}

      <section aria-labelledby="views-heading">
        <div className="section-heading">
          <h2 id="views-heading">Admin views</h2>
        </div>
        <div className="view-directory">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <h3>{group.label}</h3>
              <div className="view-links">
                {group.items.map((item) => (
                  <Link to={item.to} key={item.to}>
                    <Icon name={item.icon} />
                    <span>{item.title}</span>
                    <small>{item.description}</small>
                  </Link>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}

function TokenPanel({
  authRefreshKey,
  authCompletionStatus,
  authDiscovery,
  signedIn,
}: {
  authRefreshKey: number;
  authCompletionStatus: string | null;
  authDiscovery: AdminAuthDiscoverySource;
  signedIn: boolean;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [hasToken, setHasToken] = useState(() => getMemoryToken() !== null);
  const [bearerSelected, setBearerSelected] = useState(() => isBearerSelected());
  const [visible, setVisible] = useState(false);
  const [status, setStatus] = useState<string | null>(null);
  const [discovery, setDiscovery] = useState<AdminAuthDiscovery | null>(null);
  const [discoveryAttempt, setDiscoveryAttempt] = useState(0);
  const [loggingOut, setLoggingOut] = useState(false);
  const [keepSignedIn, setKeepSignedIn] = useState(true);
  const [starting, setStarting] = useState(false);
  const busy = loggingOut || starting;
  const session = discovery?.kind === 'cookie' ? discovery.session : null;
  const ssoConfigured = discovery?.kind === 'bearer' && discovery.loginConfigured;
  // Without an answer, a session cookie may still authenticate this tab, so
  // the panel must not present it as signed out. An unconfirmed answer comes
  // from a gateway that serves no session here, or from a proxy that hides
  // the route; the panel offers neither SSO nor a session to log out of.
  const discoveryUnavailable = discovery?.kind === 'unavailable';
  // An offered cookie session is the default; bearer mode is entered only by
  // an explicit switch or by saving a token.
  const cookieMode = session !== null && !bearerSelected;
  const sso = session?.sso ?? null;
  // Without SSO a pasted token begins the session, so the form stays until
  // there is one.
  const showTokenForm = !cookieMode || (sso === null && !signedIn);

  useEffect(() => subscribeAdminSession((event) => {
    if (event.kind !== 'identity' && event.kind !== 'unauthenticated') return;
    if (inputRef.current) inputRef.current.value = '';
    setVisible(false);
    setHasToken(getMemoryToken() !== null);
    setBearerSelected(isBearerSelected());
    setStatus(event.kind === 'unauthenticated' ? SIGN_OUT[getSignOutReason()].status : null);
  }), []);

  useEffect(() => {
    let cancelled = false;

    async function loadAuthOptions() {
      const result = await (discoveryAttempt === 0 ? authDiscovery.current() : authDiscovery.retry());
      if (!cancelled) {
        setDiscovery(result);
      }
    }

    void loadAuthOptions();

    return () => {
      cancelled = true;
    };
  }, [authDiscovery, discoveryAttempt]);

  useEffect(() => {
    if (authRefreshKey === 0) {
      return;
    }

    setHasToken(getMemoryToken() !== null);
    setBearerSelected(isBearerSelected());
    setStatus(authCompletionStatus);
  }, [authRefreshKey, authCompletionStatus]);

  async function startSession(value: string, tokenUrl: string, logoutUrl: AdminSessionOffer['logoutUrl']) {
    const selection = getCredentialSelection();
    // Hiding the page drops credentials, and this one with them.
    let hidden = false;
    const hide = () => { hidden = true; };
    window.addEventListener('pagehide', hide);
    setStarting(true);
    setStatus('Signing in');
    try {
      const outcome = await beginTokenSession(value, tokenUrl, logoutUrl);
      if (hidden || selection !== getCredentialSelection()) return;
      if (outcome === 'kept') {
        clearMemoryToken();
        setHasToken(false);
        setStatus('Signed in. You stay signed in after a reload until you log out or the session expires.');
      } else {
        setMemoryToken(value);
        setHasToken(true);
        setStatus(NOT_KEPT[outcome]);
      }
    } finally {
      window.removeEventListener('pagehide', hide);
      setStarting(false);
    }
  }

  function saveToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = inputRef.current?.value.trim() ?? '';
    // Keep the input uncontrolled: a credential must never become a value
    // attribute or be repopulated from the active in-memory credential.
    if (inputRef.current) inputRef.current.value = '';
    if (value && keepSignedIn && session?.tokenUrl) {
      setVisible(false);
      void startSession(value, session.tokenUrl, session.logoutUrl);
      return;
    }
    // An empty save in explicit bearer mode must not resume the cookie session.
    if (value || session === null) {
      setMemoryToken(value);
    } else {
      selectBearerMode();
    }
    setVisible(false);
    setHasToken(value.length > 0);
    setStatus(value ? 'Token active in this tab until reload or session expiry.' : 'Token cleared.');
  }

  function clearToken() {
    if (session === null) {
      clearMemoryToken();
    } else {
      selectBearerMode();
    }
    if (inputRef.current) inputRef.current.value = '';
    setHasToken(false);
    setVisible(false);
    setStatus('Token cleared.');
  }

  function switchCredentialMode() {
    // Both directions discard the memory credential, and the identity change
    // drops cached grants and drafts before the next request.
    if (cookieMode) {
      selectBearerMode();
      setStatus('Bearer token mode. Admin requests no longer send the session cookie.');
    } else {
      clearMemoryToken();
      setStatus('SSO session mode. Admin requests use the session cookie.');
    }
  }

  async function logOut() {
    setLoggingOut(true);
    try {
      // The shared client adds the configured CSRF header and, on success,
      // clears memory credentials and changes the admin identity. Without a
      // discovery answer, this UI's own prefix is the only route it accepts.
      await adminFetchJson<unknown>(session?.logoutUrl ?? adminApiUrl('/auth/logout'), {
        method: 'POST',
        cache: 'no-store',
      });
      // Logging out ends the work of the session, held edits included.
      releaseHeldPolicyEdits();
      setStatus('Logged out. Sign in again to continue.');
    } catch {
      setStatus('Log out did not complete. The session may still be active; try again.');
    } finally {
      setLoggingOut(false);
    }
  }

  function retryDiscovery() {
    setStatus(null);
    setDiscoveryAttempt((attempt) => attempt + 1);
  }

  // Choosing credentials while logout is pending would change the identity,
  // and the shared client would then discard the logout's answer.
  const logOutButton = (
    <button
      type="button"
      className="secondary-button"
      disabled={busy}
      onClick={() => { void logOut(); }}
    >
      {loggingOut ? 'Logging out' : 'Log out'}
    </button>
  );

  return (
    <section className="panel token-panel" aria-labelledby="token-heading">
      <div className="section-heading">
        <h2 id="token-heading">
          {!cookieMode ? 'Bearer token' : sso ? 'SSO session' : signedIn ? 'Admin session' : 'Sign in with a token'}
        </h2>
      </div>
      {cookieMode && !sso ? (
        <p className="body-copy">
          {signedIn
            ? 'You are signed in with a session cookie that page scripts cannot read. It lasts across reloads until you log out or it expires.'
            : 'Paste a bearer token to sign in. The gateway can swap it for a session cookie, so the token is never stored in this browser.'}
        </p>
      ) : cookieMode ? (
        <p className="body-copy">
          Sign in with SSO to use an HttpOnly session cookie that page scripts
          cannot read. It lasts across reloads until logout or session expiry.
        </p>
      ) : (
        <p className="body-copy">
          Paste a bearer token for this tab. It stays in memory and is lost on
          reload, navigation away, or session expiry{session?.tokenUrl ? ', unless you stay signed in' : ''}.
          Admin requests send it as an Authorization header.
        </p>
      )}

      {session && !sso ? (
        cookieMode && signedIn ? <div className="sso-login-row">{logOutButton}</div> : null
      ) : sso ? (
        <div className="sso-login-row">
          {cookieMode ? (
            <a className="secondary-button" href={sso.loginUrl}>
              Log in with SSO
            </a>
          ) : null}
          {cookieMode ? logOutButton : null}
          <button
            type="button"
            className="secondary-button"
            disabled={busy}
            onClick={switchCredentialMode}
          >
            {cookieMode ? 'Use bearer token' : 'Use SSO session'}
          </button>
        </div>
      ) : discoveryUnavailable ? (
        <div className="sso-login-row">
          <button type="button" className="secondary-button" disabled={busy} onClick={retryDiscovery}>
            Retry sign-in options
          </button>
          {bearerSelected ? null : logOutButton}
        </div>
      ) : ssoConfigured ? (
        <div className="sso-login-row">
          <a className="secondary-button" href={adminApiUrl('/auth/login')} onClick={clearToken}>
            Log in with SSO
          </a>
        </div>
      ) : null}

      {showTokenForm ? (
        <form className="token-form" onSubmit={saveToken}>
          <label htmlFor="admin-token" className="field-label">
            Token
          </label>
          <div className="token-row">
            <input
              id="admin-token"
              name="admin-token"
              ref={inputRef}
              type={visible ? 'text' : 'password'}
              autoComplete="off"
              spellCheck={false}
              placeholder="Paste bearer token"
            />
            <button type="button" className="secondary-button" aria-pressed={visible}
              aria-controls="admin-token" onClick={() => setVisible(!visible)}>
              {visible ? 'Hide token' : 'Show token'}
            </button>
            <button type="submit" className="primary-button" disabled={busy}>
              Save
            </button>
            <button
              type="button"
              className="secondary-button"
              disabled={busy}
              onClick={clearToken}
            >
              Clear
            </button>
          </div>
          {session?.tokenUrl ? (
            <label className="token-keep">
              <input
                type="checkbox"
                checked={keepSignedIn}
                disabled={busy}
                onChange={(event) => setKeepSignedIn(event.target.checked)}
              />
              <span>Keep me signed in after a reload</span>
            </label>
          ) : null}
        </form>
      ) : null}

      <div className="token-state" role="status" aria-live="polite">
        <span className={hasToken ? 'state-dot saved' : 'state-dot'} />
        <span>
          {status ??
            (cookieMode && !sso
              ? signedIn ? 'Admin requests use the session cookie.' : 'You are not signed in.'
              : cookieMode
              ? 'Admin requests use the SSO session cookie when signed in.'
              : hasToken
                ? 'A token is active in this tab until reload.'
                : discoveryUnavailable && !bearerSelected
                  ? 'Sign-in options are unavailable. An SSO session may still be active; retry or log out.'
                  : 'No bearer token is active in this tab.')}
        </span>
      </div>
      {showTokenForm && !signedIn && !hasToken ? (
        <FirstTokenHelp sessions={discovery === null || discoveryUnavailable ? null : Boolean(session?.tokenUrl)} />
      ) : null}
    </section>
  );
}

type AuthCompletionResult = {
  status: string;
};

const UNCONFIRMED_COMPLETION_STATUS =
  'SSO sign-in was not completed: the gateway did not confirm whether it issues a session cookie, so no token was requested. ' +
  'Use a bearer token, or ask an operator to check that the admin auth/config route reaches the gateway.';
const UNAVAILABLE_COMPLETION_STATUS =
  'SSO sign-in was not completed: sign-in options are unavailable, so no token was requested. Start sign-in again.';

async function completeAuthFromFragment(
  authDiscovery: AdminAuthDiscoverySource,
): Promise<AuthCompletionResult | null> {
  if (typeof window === 'undefined') {
    return null;
  }

  const hash = window.location.hash;
  if (hash.startsWith('#/auth/complete?')) {
    const params = new URLSearchParams(hash.slice('#/auth/complete?'.length));
    // Remove the code before any asynchronous work, including React's
    // development effect replay. Legacy bearer-token fragments are rejected.
    clearLocationHash();
    const code = params.get('code')?.trim();
    const state = params.get('state')?.trim();
    if (
      !code || !state || params.has('token') ||
      params.getAll('code').length !== 1 ||
      params.getAll('state').length !== 1
    ) {
      return { status: 'SSO sign-in did not complete. Start sign-in again.' };
    }
    const selection = getCredentialSelection();
    // Hiding the page drops memory credentials without changing the
    // selection, so the bearer completion watches for it.
    let hidden = false;
    const hide = () => { hidden = true; };
    window.addEventListener('pagehide', hide);
    try {
      // Only an explicit answer lets the code be posted. Anything else would
      // risk a bearer token reaching this page from a gateway that offers a
      // session, so the completion stops before the code is exchanged.
      const discovery = await authDiscovery.current();
      if (discovery.kind === 'unconfirmed') {
        return { status: UNCONFIRMED_COMPLETION_STATUS };
      }
      if (discovery.kind === 'unavailable') {
        return { status: UNAVAILABLE_COMPLETION_STATUS };
      }
      const session = discovery.kind === 'cookie' ? discovery.session : null;
      const headers = new Headers({
        'Content-Type': 'application/json',
        Accept: 'application/json',
      });
      addCsrfHeader(headers, 'POST');
      // A session without SSO has no completion; the gateway would answer 404.
      if (session && !session.sso) throw new Error('SSO completion failed');
      const url = session?.sso?.completionUrl ?? adminApiUrl('/auth/callback');
      assertAdminRequestOrigin(url);
      const response = await fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        headers,
        body: JSON.stringify(session ? { code, state, mode: 'cookie' } : { code, state }),
      });
      if (!response.ok) {
        throw new Error('SSO completion failed');
      }
      if (session) {
        return await applyCookieCompletion(response, session, selection);
      }
      const body: unknown = await response.json();
      if (
        !body || typeof body !== 'object' || !('access_token' in body) ||
        typeof body.access_token !== 'string' || !body.access_token.trim()
      ) {
        throw new Error('SSO completion failed');
      }
      // A request rejected before the token arrives, such as the dashboard's
      // first permissions check, changes only the identity version. Choosing
      // other credentials or hiding the page while it was pending discards it.
      if (hidden || selection !== getCredentialSelection()) {
        return { status: 'SSO completion discarded because the session changed. Start sign-in again.' };
      }
      setMemoryToken(body.access_token);
      return { status: 'Signed in with SSO in this tab until reload or session expiry.' };
    } catch {
      return { status: 'SSO sign-in did not complete. Start sign-in again.' };
    } finally {
      window.removeEventListener('pagehide', hide);
    }
  }

  if (hash.startsWith('#/auth/error?')) {
    clearLocationHash();
    return {
      status: 'SSO sign-in did not complete.',
    };
  }

  return null;
}

function clearLocationHash() {
  window.history.replaceState(
    null,
    document.title,
    `${window.location.pathname}${window.location.search}`,
  );
}

/**
 * The response set the HttpOnly session cookie before this body is read. A
 * 401 for a request sent before that cookie existed changes only the identity
 * version, so it does not discard the completion. Choosing other credentials
 * while it was pending does, and an unexpected body is not trusted either:
 * both end the issued session rather than leave one the UI did not apply.
 */
async function applyCookieCompletion(
  response: Response,
  session: AdminSessionOffer,
  selection: number,
): Promise<AuthCompletionResult> {
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    // An unreadable success may still have set the cookie.
  }
  // This body carries no credential, and no token field is read from it.
  const completed = isSessionIssued(body);
  if (completed && selection === getCredentialSelection()) {
    adminIdentityChanged();
    return { status: 'Signed in with SSO. The session cookie lasts until logout or session expiry.' };
  }
  const revoked = await revokeAdminSession(session.logoutUrl);
  if (!isBearerSelected()) {
    // Cookie-mode requests could have used the issued session meanwhile.
    adminIdentityChanged();
  }
  if (!revoked) {
    return {
      status: 'The SSO session could not be ended and may still be active. Log out from SSO session mode to end it.',
    };
  }
  return completed
    ? { status: 'SSO completion discarded because the session changed. Start sign-in again.' }
    : { status: 'SSO sign-in did not complete. Start sign-in again.' };
}

function NotFoundPage() {
  return (
    <main className="single-page page-content">
      <section className="panel narrow-panel" aria-labelledby="missing-heading">
        <div className="section-heading">
          <h2 id="missing-heading">Admin route not found</h2>
        </div>
        <p className="body-copy">Choose an admin view from the menu, or start from the dashboard.</p>
        <Link className="secondary-button" to="/">Go to the dashboard</Link>
      </section>
    </main>
  );
}

function readStoredTheme(): ThemeName {
  const storedTheme = localStorageOrNull()?.getItem(THEME_STORAGE_KEY);
  if (storedTheme === 'dark' || storedTheme === 'light') return storedTheme;
  // Until the operator picks one, follow the device.
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function localStorageOrNull(): Storage | null {
  if (typeof window === 'undefined') {
    return null;
  }

  try {
    return window.localStorage;
  } catch {
    return null;
  }
}
