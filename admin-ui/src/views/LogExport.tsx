import { useEffect, useRef, useState } from 'react';

import type { AuditFilters } from '../lib/audit';
import {
  AuditExportFormat,
  MAX_EXPORTED_EVENTS,
  exportAuditEvents,
  saveFile,
} from '../lib/auditExport';

type ExportState =
  | { kind: 'idle' }
  | { kind: 'reading'; count: number }
  | { kind: 'saved'; count: number; truncated: boolean }
  | { kind: 'failed'; message: string };

const MEDIA_TYPES = { jsonl: 'application/x-ndjson', csv: 'text/csv;charset=utf-8' };

/** Saves every event the applied filters match, not only the loaded pages. */
export function LogExport({ filters, disabled, hidesGateway }: {
  filters: AuditFilters;
  disabled: boolean;
  /** The page leaves out the gateway's own requests; the file does not. */
  hidesGateway: boolean;
}) {
  const [format, setFormat] = useState<AuditExportFormat>('jsonl');
  const [state, setState] = useState<ExportState>({ kind: 'idle' });
  const running = useRef<AbortController | null>(null);

  // Other filters, or leaving the page, end an export of the old ones.
  useEffect(() => {
    setState({ kind: 'idle' });
    return () => {
      running.current?.abort();
      running.current = null;
    };
  }, [filters]);

  async function run() {
    const controller = new AbortController();
    running.current = controller;
    const isCurrent = () => running.current === controller;
    setState({ kind: 'reading', count: 0 });
    try {
      const result = await exportAuditEvents(filters, format, {
        signal: controller.signal,
        onProgress: (count) => {
          if (isCurrent()) setState({ kind: 'reading', count });
        },
      });
      if (!isCurrent()) return;
      if (result.count > 0) {
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        saveFile(`greengateway-logs-${stamp}.${format}`, result.text, MEDIA_TYPES[format]);
      }
      setState({ kind: 'saved', count: result.count, truncated: result.truncated });
    } catch (error) {
      if (!isCurrent()) return;
      setState({ kind: 'failed', message: error instanceof Error ? error.message : 'The request failed.' });
    } finally {
      if (isCurrent()) running.current = null;
    }
  }

  function cancel() {
    running.current?.abort();
    running.current = null;
    setState({ kind: 'idle' });
  }

  const reading = state.kind === 'reading';
  return (
    <div className="log-export" role="group" aria-label="Export events">
      <label>
        <span>Export as</span>
        <select
          value={format}
          disabled={reading}
          onChange={(event) => setFormat(event.target.value as AuditExportFormat)}
        >
          <option value="jsonl">JSON Lines</option>
          <option value="csv">CSV</option>
        </select>
      </label>
      <button
        type="button"
        className="secondary-button"
        disabled={disabled && !reading}
        onClick={reading ? cancel : () => void run()}
      >
        {reading ? 'Cancel export' : 'Export'}
      </button>
      <span className="log-export-status" role="status">{statusText(state)}
        {hidesGateway && state.kind === 'saved' && state.count > 0
          ? ' The gateway’s own requests are included.'
          : null}
      </span>
    </div>
  );
}

function statusText(state: ExportState): string {
  switch (state.kind) {
    case 'idle':
      return '';
    case 'reading':
      return `Reading events: ${state.count.toLocaleString()} so far`;
    case 'failed':
      return `Export failed, and no file was saved. ${state.message}`;
    case 'saved':
      if (state.count === 0) return 'No events match these filters, so no file was saved.';
      return state.truncated
        ? `Saved the newest ${state.count.toLocaleString()} events. One export holds about ${MAX_EXPORTED_EVENTS.toLocaleString()}; narrow the time range for the rest.`
        : `Saved ${state.count.toLocaleString()} events.`;
  }
}
