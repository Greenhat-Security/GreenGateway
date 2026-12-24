/** Says how much of the gateway's own traffic is left out, and shows it. */
export function GatewayTrafficToggle({ hidden, shown, noun, onChange }: {
  hidden: number;
  shown: boolean;
  noun: string;
  onChange: (shown: boolean) => void;
}) {
  if (!shown && hidden === 0) return null;
  return (
    <label className="gateway-traffic-toggle">
      <input type="checkbox" checked={shown} onChange={(event) => onChange(event.target.checked)} />
      <span>
        Show the gateway’s own {noun}
        {shown ? null : <span className="gateway-traffic-count"> ({hidden} hidden)</span>}
      </span>
    </label>
  );
}
