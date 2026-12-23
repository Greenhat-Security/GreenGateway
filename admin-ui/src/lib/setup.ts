import { adminFetchJson, type AdminFetchOptions } from './api';
import { adminApiUrl } from './config';

/**
 * The Setup Center's client for the setup status and configuration routes
 * (issue #242, ADR-0008 "Setup Center"; schemas in
 * `docs/openapi/admin.v1alpha1.openapi.json`). Every answer is checked against
 * the exact shape this console knows and refused whole otherwise. Bundle files
 * are held in memory only, for the request that sends them.
 */
export type SourceMode = 'environment' | 'bundle' | 'ledger';

export type SetupCheck = { id: string; status: 'pass' | 'warning' | 'skipped'; reason: string };

/** Decided by the gateway from its source mode and this caller's permissions. */
export type SetupActions = {
  validate: boolean;
  export: boolean;
  plan: boolean;
  stage: boolean;
  rollback: boolean;
};

export type SetupStatus = { sourceMode: SourceMode; checks: SetupCheck[]; actions: SetupActions };

export type ServedBundle = { apiVersion: string; sourceDigest: string; semanticDigest: string };

export type RevisionRecord = {
  revision: string;
  sequence: number;
  recordHash: string;
  operation: string;
  rollbackOf?: string;
  actorKind: string;
  activation: string;
  recordedAtMs: number;
  appliedOnline: boolean;
  changedSections: string[];
  riskCodes: string[];
  bundle: { apiVersion: string; name: string; profile: string; sourceDigest: string };
};

export type ConfigState = {
  sourceMode: SourceMode;
  bundle: ServedBundle | null;
  drift: string | null;
  ledger: {
    revisions: number;
    desired: RevisionRecord;
    active: string | null;
    restartPending: boolean;
  } | null;
  settings: { setting: string; source: string }[];
};

export type RevisionPage = { revisions: RevisionRecord[]; nextBefore: number | null };

export type ShownValue = boolean | string | number | null;

export type ConfigChange = {
  field: string;
  section: string;
  kind: string;
  class: string;
  effect: string;
  severity: string;
  riskCodes: string[];
  value:
    | { display: 'shown'; before: ShownValue; after: ShownValue }
    | { display: 'withheld' }
    | { display: 'reference' };
  entries?: { added: number; removed: number; changed: number };
};

export type ConfigDiff = {
  changed: boolean;
  severity: string;
  riskCodes: string[];
  sections: string[];
  changes: ConfigChange[];
};

export type RevisionDetail = {
  revision: RevisionRecord;
  parent: string | null;
  comparison: string;
  diff: ConfigDiff | null;
};

export type ConfigDiagnostic = {
  severity: string;
  code: string;
  message: string;
  file: string | null;
  pointer: string;
  line: number | null;
  column: number | null;
};

export type ConfigValidation = {
  valid: boolean;
  bundle: ServedBundle | null;
  diagnostics: ConfigDiagnostic[];
};

export type ConfigPlan = {
  id: string;
  operation: 'apply' | 'rollback';
  rollbackOf?: string;
  base: string;
  baseEtag: string;
  sourceDigest: string;
  semanticDigest: string;
  diff: ConfigDiff;
  riskCodes: string[];
  acknowledgeableOnline: boolean;
  changedSections: string[];
  requiredPermissions: string[];
  activation: string | null;
  createdAtMs: number;
  expiresAtMs: number;
  acknowledgement: { riskCodes: string[]; expiresAtMs: number } | null;
};

export type ConfigChangeResult = {
  revision: RevisionRecord;
  replayed: boolean;
  desired: boolean;
  active: boolean;
  restartPending: boolean;
};

export type BundleFiles = Record<string, string>;

export type ConfigExport = {
  sourceMode: SourceMode;
  revision: string | null;
  files: BundleFiles;
  unresolved: { pointer: string; reason: string }[];
  bootstrapInputs: string[];
  omittedSettings: string[];
};

/** The refusal an answer this console does not read raises. */
export class SetupAnswerUnreadable extends Error {
  constructor() {
    super('The gateway returned an answer this console does not read.');
    this.name = 'SetupAnswerUnreadable';
  }
}

/** The refusal of a selection of files that cannot be a bundle's. */
export class BundleFilesRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BundleFilesRefused';
  }
}

export async function fetchSetupStatus(signal?: AbortSignal): Promise<SetupStatus> {
  return read(isSetupStatus, '/setup/status', { signal });
}

export async function fetchConfigState(signal?: AbortSignal): Promise<ConfigState> {
  return read(isConfigState, '/config', { signal });
}

export async function fetchRevisions(before: number | null, signal?: AbortSignal): Promise<RevisionPage> {
  const query = before === null ? 'limit=20' : `limit=20&before=${before}`;
  return read(isRevisionPage, `/config/revisions?${query}`, { signal });
}

export async function fetchRevision(id: string): Promise<RevisionDetail> {
  return read(isRevisionDetail, `/config/revisions/${encodeURIComponent(id)}`);
}

export async function validateBundle(files: BundleFiles): Promise<ConfigValidation> {
  return read(isValidation, '/config/validate', post({ files }));
}

export async function planBundle(files: BundleFiles): Promise<ConfigPlan> {
  return read(isPlan, '/config/plans', post({ files }));
}

export async function planRollback(revision: string): Promise<ConfigPlan> {
  return read(isPlan, '/config/plans', post({ rollbackTo: revision }));
}

export async function acknowledgePlan(plan: ConfigPlan): Promise<ConfigPlan> {
  return read(
    isPlan,
    `/config/plans/${encodeURIComponent(plan.id)}/acknowledgements`,
    post({ riskCodes: plan.riskCodes }),
  );
}

/**
 * Records the planned change; `files` is null for a rollback. Unless
 * `stageOnly`, the gateway serves it at once, which only a `live` plan can.
 */
export async function recordPlan(
  plan: ConfigPlan,
  files: BundleFiles | null,
  idempotencyKey: string,
  stageOnly: boolean,
): Promise<ConfigChangeResult> {
  const conditions = { headers: { 'If-Match': plan.baseEtag }, idempotencyKey };
  if (plan.operation === 'rollback') {
    if (plan.rollbackOf === undefined) throw new SetupAnswerUnreadable();
    return read(isChangeResult, `/config/rollback/${encodeURIComponent(plan.rollbackOf)}`, {
      ...post({ planId: plan.id, stageOnly }, conditions.headers),
      idempotencyKey,
    });
  }
  if (files === null) throw new BundleFilesRefused('Choose the planned bundle’s files again.');
  return read(isChangeResult, '/config/revisions', {
    ...post({ planId: plan.id, files, stageOnly }, conditions.headers),
    idempotencyKey,
  });
}

export async function exportConfiguration(template: boolean): Promise<ConfigExport> {
  return read(isExport, '/config/exports', post({ template }));
}

const MAX_BUNDLE_FILES = 256;

/**
 * The chosen files' exact text by name. A byte order mark is kept and invalid
 * UTF-8 refused, because the manifest pins each file's digest.
 */
export async function readBundleFiles(chosen: readonly File[]): Promise<BundleFiles> {
  if (chosen.length === 0) throw new BundleFilesRefused('Choose the bundle’s files.');
  if (chosen.length > MAX_BUNDLE_FILES) {
    throw new BundleFilesRefused(`A bundle holds at most ${MAX_BUNDLE_FILES} files.`);
  }
  const entries: [string, string][] = [];
  for (const file of chosen) {
    if (entries.some(([name]) => name === file.name)) {
      throw new BundleFilesRefused('Two of the chosen files have the same name.');
    }
    let text: string;
    try {
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());
    } catch {
      throw new BundleFilesRefused(`${file.name} could not be read as UTF-8 text.`);
    }
    entries.push([file.name, text]);
  }
  return Object.fromEntries(entries);
}

function post(body: unknown, headers: Record<string, string> = {}): AdminFetchOptions {
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  };
}

async function read<T>(is: Check<T>, route: string, options: AdminFetchOptions = {}): Promise<T> {
  const answer = await adminFetchJson<unknown>(adminApiUrl(route), options);
  if (!is(answer)) throw new SetupAnswerUnreadable();
  return answer;
}

type Check<T> = (value: unknown) => value is T;

const text: Check<string> = (value): value is string => typeof value === 'string';
const flag: Check<boolean> = (value): value is boolean => typeof value === 'boolean';
const count: Check<number> = (value): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

function oneOf<const T extends string>(...values: T[]): Check<T> {
  return (value): value is T => (values as readonly unknown[]).includes(value);
}

function orNull<T>(is: Check<T>): Check<T | null> {
  return (value): value is T | null => value === null || is(value);
}

function list<T>(is: Check<T>): Check<T[]> {
  return (value): value is T[] => Array.isArray(value) && value.every((entry) => is(entry));
}

/** Exactly these members, and any of `optional`. */
function record<T>(
  required: Record<string, Check<unknown>>,
  optional: Record<string, Check<unknown>> = {},
): Check<T> {
  return (value): value is T => {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
    const members = value as Record<string, unknown>;
    return (
      Object.keys(required).every((key) => Object.hasOwn(members, key) && required[key](members[key])) &&
      Object.keys(members).every(
        (key) =>
          Object.hasOwn(required, key) || (Object.hasOwn(optional, key) && optional[key](members[key])),
      )
    );
  };
}

const sourceMode = oneOf('environment', 'bundle', 'ledger');

const isSetupStatus = record<SetupStatus>({
  sourceMode,
  checks: list(record({ id: text, status: oneOf('pass', 'warning', 'skipped'), reason: text })),
  actions: record({ validate: flag, export: flag, plan: flag, stage: flag, rollback: flag }),
});

const isServedBundle = record<ServedBundle>({ apiVersion: text, sourceDigest: text, semanticDigest: text });

const isRevisionRecord = record<RevisionRecord>(
  {
    revision: text,
    sequence: count,
    recordHash: text,
    operation: text,
    actorKind: text,
    activation: text,
    recordedAtMs: count,
    appliedOnline: flag,
    changedSections: list(text),
    riskCodes: list(text),
    bundle: record({ apiVersion: text, name: text, profile: text, sourceDigest: text }),
  },
  { rollbackOf: text },
);

const isConfigState = record<ConfigState>({
  sourceMode,
  bundle: orNull(isServedBundle),
  drift: orNull(text),
  ledger: orNull(
    record({ revisions: count, desired: isRevisionRecord, active: orNull(text), restartPending: flag }),
  ),
  settings: list(record({ setting: text, source: text })),
});

const isRevisionPage = record<RevisionPage>({
  revisions: list(isRevisionRecord),
  nextBefore: orNull(count),
});

const shownValue: Check<ShownValue> = (value): value is ShownValue =>
  value === null || ['boolean', 'string', 'number'].includes(typeof value);

const shownChange = record({ display: oneOf('shown'), before: shownValue, after: shownValue });
const hiddenChange = record({ display: oneOf('withheld', 'reference') });
const changeValue: Check<ConfigChange['value']> = (value): value is ConfigChange['value'] =>
  shownChange(value) || hiddenChange(value);

const isDiff = record<ConfigDiff>({
  changed: flag,
  severity: text,
  riskCodes: list(text),
  sections: list(text),
  changes: list(
    record(
      {
        field: text,
        section: text,
        kind: text,
        class: text,
        effect: text,
        severity: text,
        riskCodes: list(text),
        value: changeValue,
      },
      { entries: record({ added: count, removed: count, changed: count }) },
    ),
  ),
});

const isRevisionDetail = record<RevisionDetail>({
  revision: isRevisionRecord,
  parent: orNull(text),
  comparison: text,
  diff: orNull(isDiff),
});

const isValidation = record<ConfigValidation>({
  valid: flag,
  bundle: orNull(isServedBundle),
  diagnostics: list(
    record({
      severity: text,
      code: text,
      message: text,
      file: orNull(text),
      pointer: text,
      line: orNull(count),
      column: orNull(count),
    }),
  ),
});

const isPlan = record<ConfigPlan>(
  {
    id: text,
    operation: oneOf('apply', 'rollback'),
    base: text,
    baseEtag: text,
    sourceDigest: text,
    semanticDigest: text,
    diff: isDiff,
    riskCodes: list(text),
    acknowledgeableOnline: flag,
    changedSections: list(text),
    requiredPermissions: list(text),
    activation: orNull(text),
    createdAtMs: count,
    expiresAtMs: count,
    acknowledgement: orNull(record({ riskCodes: list(text), expiresAtMs: count })),
  },
  { rollbackOf: text },
);

const isChangeResult = record<ConfigChangeResult>({
  revision: isRevisionRecord,
  replayed: flag,
  desired: flag,
  active: flag,
  restartPending: flag,
});

const isFiles: Check<BundleFiles> = (value): value is BundleFiles =>
  typeof value === 'object' && value !== null && !Array.isArray(value) && Object.values(value).every(text);

const isExport = record<ConfigExport>({
  sourceMode,
  revision: orNull(text),
  files: isFiles,
  unresolved: list(record({ pointer: text, reason: text })),
  bootstrapInputs: list(text),
  omittedSettings: list(text),
});
