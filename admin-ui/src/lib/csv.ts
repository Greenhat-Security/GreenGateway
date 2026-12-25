/** One CSV cell, quoted when it must be and safe to open in a spreadsheet. */
export function csvCell(value: string): string {
  // A leading =, +, - or @ would run as a formula in a spreadsheet.
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

/** Rows as a CSV document with CRLF line ends, the header row first. */
export function toCsv(rows: ReadonlyArray<ReadonlyArray<string>>): string {
  return `${rows.map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;
}

/**
 * The rows with a last column saying when the file was made, so a copy kept
 * as evidence dates itself. The first row is the header.
 */
export function withExportTime(
  rows: ReadonlyArray<ReadonlyArray<string>>,
  at: Date = new Date(),
): string[][] {
  const stamp = at.toISOString();
  return rows.map((row, index) => [...row, index === 0 ? 'exported_at' : stamp]);
}
