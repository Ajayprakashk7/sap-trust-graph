/** CSV parsing: quoted fields, escaped quotes, CRLF, , ; or tab delimiters. Zero deps. */
export function detectDelimiter(headerLine: string): string {
  const counts: Array<[string, number]> = [",", ";", "\t", "|"].map(
    (d) => [d, headerLine.split(d).length - 1] as [string, number]);
  counts.sort((a, b) => b[1] - a[1]);
  return counts[0][1] > 0 ? counts[0][0] : ",";
}

export function parseCsv(text: string): Array<Record<string, string>> {
  const src = text.replace(/^\uFEFF/, "");
  const firstNl = src.indexOf("\n");
  const delim = detectDelimiter(firstNl === -1 ? src : src.slice(0, firstNl));
  const rows: string[][] = [];
  let row: string[] = [], field = "", inQuotes = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; } else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === delim) { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some((v) => v.trim() !== "")) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.some((v) => v.trim() !== "")) rows.push(row);
  if (rows.length === 0) return [];
  const headers = rows[0].map((h) => h.trim());
  return rows.slice(1)
    .filter((r) => !r[0]?.trim().startsWith("#"))
    .map((r) => {
      const obj: Record<string, string> = {};
      headers.forEach((h, i) => { obj[h] = (r[i] ?? "").trim(); });
      return obj;
    });
}

export const normHeader = (h: string): string => h.toLowerCase().replace(/[^a-z0-9]/g, "");

/** Pick a value by alias list, case/punctuation-insensitive. Returns "" if absent. */
export function pick(row: Record<string, unknown>, aliases: string[]): string {
  const wanted = new Set(aliases.map(normHeader));
  for (const [k, v] of Object.entries(row)) {
    if (wanted.has(normHeader(k))) return v === null || v === undefined ? "" : String(v).trim();
  }
  return "";
}
export function hasColumn(rows: Array<Record<string, unknown>>, aliases: string[]): boolean {
  if (rows.length === 0) return true; // header-only file: columns unverifiable, not missing
  const wanted = new Set(aliases.map(normHeader));
  return Object.keys(rows[0]).some((k) => wanted.has(normHeader(k)));
}
export function parseBool(v: string): boolean {
  return ["y", "yes", "true", "1", "x", "active", "valid", "on"].includes(v.trim().toLowerCase());
}
export function isDialogType(v: string): boolean {
  return ["a", "dialog", "01", "1"].includes(v.trim().toLowerCase());
}
/** Normalise SAP/date strings to YYYY-MM-DD, or "" for never/unknown. */
export function parseSapDate(v: string): string {
  const s = v.trim();
  if (!s || /^0+$/.test(s) || s === "0000-00-00") return "";
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (m) return `${m[1]}-${m[2]}-${m[3]}`;
  m = s.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (m) return `${m[1]}-${m[2]}-${m[3]}`;
  m = s.match(/^(\d{2})\.(\d{2})\.(\d{4})$/);
  if (m) return `${m[3]}-${m[2]}-${m[1]}`;
  m = s.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
  if (m) return `${m[3]}-${m[2]}-${m[1]}`;
  return "";
}
export function daysBetween(a: string, b: string): number {
  return Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / 86400000);
}
