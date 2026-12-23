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
        : `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;

  return (
    <time className="event-time" dateTime={value} title={value}>
      {text}
    </time>
  );
}
