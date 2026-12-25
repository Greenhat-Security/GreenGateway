import { tokenNameOf, type TokenNames } from '../lib/tokenNames';

/** A caller as a log row shows it: a service token by the name it was given. */
export function PrincipalLabel({
  principal,
  names,
}: {
  principal: string | null | undefined;
  names: TokenNames;
}) {
  if (!principal) return <>-</>;
  const name = tokenNameOf(principal, names);
  if (name === null) return <>{principal}</>;
  return (
    <span title={principal}>
      {name} <small className="principal-kind">service token</small>
    </span>
  );
}
