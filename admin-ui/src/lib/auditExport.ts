/**
 * Saves audit events to a file. The browser reads them through the same query
 * the Logs page uses, so an export shows nothing the reader could not already
 * open, and keeps no copy: the text goes straight into the download.
 */
import { AuditEvent, AuditFilters, fetchAuditEvents } from './audit';

export type AuditExportFormat = 'jsonl' | 'csv';

/** The most one request returns (the gateway's own limit). */
const PAGE_SIZE = 500;
export const MAX_EXPORTED_EVENTS = 20_000;

export type AuditExport = {
  text: string;
  count: number;
  /** More events matched than one export holds; these are the newest. */
  truncated: boolean;
};

export async function exportAuditEvents(
  filters: AuditFilters,
  format: AuditExportFormat,
  options: { signal: AbortSignal; onProgress: (count: number) => void },
): Promise<AuditExport> {
  const lines: string[] = format === 'csv' ? [csvLine(CSV_COLUMNS.map(([name]) => name))] : [];
  const line = format === 'csv' ? csvEventLine : (event: AuditEvent) => JSON.stringify(event);
  let count = 0;
  let cursor: number | null = null;
  do {
    const page = await fetchAuditEvents(filters, cursor, { limit: PAGE_SIZE, signal: options.signal });
    options.signal.throwIfAborted();
    for (const event of page.events) lines.push(line(event));
    count += page.events.length;
    cursor = page.next_cursor;
    options.onProgress(count);
  } while (cursor !== null && count < MAX_EXPORTED_EVENTS);

  // RFC 4180 ends CSV lines with CRLF.
  const end = format === 'csv' ? '\r\n' : '\n';
  return { text: lines.map((text) => text + end).join(''), count, truncated: cursor !== null };
}

export type AuditCollection = {
  events: AuditEvent[];
  /** More events matched than one collection holds; these are the newest. */
  truncated: boolean;
};

/** Every event that matches the filters, newest first, up to the export's limit. */
export async function collectAuditEvents(
  filters: AuditFilters,
  options: { signal: AbortSignal; onProgress: (count: number) => void },
): Promise<AuditCollection> {
  const events: AuditEvent[] = [];
  let cursor: number | null = null;
  do {
    const page = await fetchAuditEvents(filters, cursor, { limit: PAGE_SIZE, signal: options.signal });
    options.signal.throwIfAborted();
    events.push(...page.events);
    cursor = page.next_cursor;
    options.onProgress(events.length);
  } while (cursor !== null && events.length < MAX_EXPORTED_EVENTS);
  return { events, truncated: cursor !== null };
}

const CSV_COLUMNS: ReadonlyArray<[string, (event: AuditEvent) => unknown]> = [
  ['timestamp', (event) => event.timestamp],
  ['event_type', (event) => event.event_type],
  ['request_id', (event) => event.request_id],
  ['source_ip', (event) => event.source_ip],
  ['principal', (event) => event.actor?.user_id],
  ['issuer', (event) => event.actor?.issuer],
  ['auth_mode', (event) => event.actor?.auth_mode],
  ['roles', (event) => event.actor?.roles?.join(' ')],
  ['method', (event) => event.payload.method],
  ['path', (event) => event.payload.path],
  ['status', (event) => event.payload.status],
  [
    'reason',
    // A request's own record names its reason under the stage that gave it.
    (event) =>
      event.payload.reason ??
      event.payload.policy_reason ??
      event.payload.failure_reason ??
      event.payload.auth_reason,
  ],
  ['user_agent', (event) => event.user_agent],
  ['event_id', (event) => event.event_id],
  ['payload', (event) => event.payload],
];

function csvEventLine(event: AuditEvent): string {
  return csvLine(CSV_COLUMNS.map(([, read]) => read(event)));
}

function csvLine(values: unknown[]): string {
  return values.map(csvField).join(',');
}

/**
 * Callers choose their paths, user agents and names, and a spreadsheet runs a
 * cell that starts like a formula. A leading apostrophe makes it plain text.
 */
function csvField(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  const safe = /^\s*[=+\-@]|^[\t\r\n]/.test(text) ? `'${text}` : text;
  return /[",\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

export function saveFile(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  // The download has its own reference once the click is handled.
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}
