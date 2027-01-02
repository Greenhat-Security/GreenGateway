const TOKEN_GUIDE = 'https://github.com/Greenhat-Security/GreenGateway/blob/main/docs/first-token.md';

/** Where a token comes from, for someone who has none yet. */
export function FirstTokenHelp({ sessions }: {
  /** Whether this gateway can keep a pasted token signed in; null: unknown. */
  sessions: boolean | null;
}) {
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);
  return (
    <details className="token-help">
      <summary>Where do I get a token?</summary>
      <ul>
        {local ? (
          <>
            <li>
              <strong>Started with <code>npx ai-gg</code>?</strong> Run it again and paste the token
              it prints.
            </li>
            <li>
              <strong>Local development stack.</strong> In the repository folder, run{' '}
              <code>node scripts/dev-token.mjs</code> and paste what it prints.
            </li>
          </>
        ) : null}
        <li>
          <strong>Your identity provider.</strong> Ask for an access token (a JWT) from the issuer
          and for the audience this gateway is configured to trust. Its roles must match a role in
          the gateway’s policy that holds the <code>admin:</code> permissions you need.
        </li>
        <li>
          <strong>Service tokens</strong> are for software, and an administrator creates them on the
          Tokens page. They are not the way to a first sign-in.
        </li>
      </ul>
      <p>
        <a href={TOKEN_GUIDE} target="_blank" rel="noreferrer">Step-by-step guide</a>
        {sessions === false
          ? '. This gateway does not keep you signed in after a reload; the guide says how an operator turns that on.'
          : '.'}
      </p>
    </details>
  );
}
