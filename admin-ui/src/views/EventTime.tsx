/** `2026-12-24 18:13:24 UTC`, or the value itself when it is not a time. */
export function utcTime(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  const iso = parsed.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/**
 * A moment the gateway recorded, in UTC. The gateway records nanoseconds,
 * which the title keeps, along with any value that does not parse.
 */
export function EventTime({
  value,
  precise = false,
}: {
  value: string;
  /** Milliseconds and no zone, for a column whose heading names UTC. */
  precise?: boolean;
}) {
  const parsed = new Date(value);
  const iso = Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  const text =
    iso === null
      ? value
      : precise
        ? `${iso.slice(0, 10)} ${iso.slice(11, 23)}`
        : utcTime(value);

  return (
    <time className="event-time" dateTime={value} title={value}>
      {text}
    </time>
  );
}
