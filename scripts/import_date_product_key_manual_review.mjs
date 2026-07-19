import fs from "node:fs/promises";
import path from "node:path";
import { FileBlob, SpreadsheetFile } from "@oai/artifact-tool";

const root = process.cwd();
const workbookPath = path.join(root, "validation/date_product_key_validation_review.xlsx");
const resultsCsv = path.join(root, "results/date_product_key_validation_results.csv");
const mirrorCsv = path.join(root, "results/date_product_key_validation.csv");
const summaryCsv = path.join(root, "results/date_product_key_validation_manual_summary.csv");
const issueCsv = path.join(root, "results/date_product_key_validation_reject_uncertain.csv");

const validLabels = new Set([
  "ACCEPT_DATE",
  "REJECT_DATE",
  "UNCERTAIN_DATE",
  "ACCEPT_PRODUCT_KEY",
  "REJECT_PRODUCT_KEY",
  "UNCERTAIN_PRODUCT_KEY",
  "NOT_APPLICABLE",
]);
const validConfidence = new Set(["", "HIGH", "MEDIUM", "LOW"]);

function normalizeCell(value) {
  if (value === null || value === undefined) return "";
  return String(value).trim();
}

function csvEscape(value) {
  const text = normalizeCell(value);
  if (/[",\n\r]/.test(text)) {
    return `"${text.replaceAll('"', '""')}"`;
  }
  return text;
}

function toCsv(headers, rows) {
  return [
    headers.map(csvEscape).join(","),
    ...rows.map((row) => headers.map((header) => csvEscape(row[header])).join(",")),
  ].join("\n") + "\n";
}

function counter(rows, field) {
  const counts = new Map();
  for (const row of rows) {
    const key = normalizeCell(row[field]) || "<blank>";
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return counts;
}

const workbook = await SpreadsheetFile.importXlsx(await FileBlob.load(workbookPath));
const auditSheet = workbook.worksheets.getItem("Audit");
const values = auditSheet.getUsedRange().values;
const headers = values[0].map(normalizeCell);
const index = Object.fromEntries(headers.map((header, idx) => [header, idx]));

const required = [
  "audit_id",
  "audit_type",
  "vendor",
  "record_id",
  "timeline_key",
  "date_value",
  "date_source_type",
  "source_excerpt_or_locator",
  "confidence_score",
  "manual_validation_label",
  "review_confidence",
  "manual_notes",
];
for (const header of required) {
  if (!(header in index)) {
    throw new Error(`Missing required workbook column: ${header}`);
  }
}

const rows = values
  .slice(1)
  .filter((row) => normalizeCell(row[index.audit_id]))
  .map((row) => Object.fromEntries(required.map((header) => [header, normalizeCell(row[index[header]])])));

const errors = [];
for (const row of rows) {
  if (!validLabels.has(row.manual_validation_label)) {
    errors.push(`${row.audit_id}: invalid manual_validation_label ${row.manual_validation_label || "<blank>"}`);
  }
  if (!validConfidence.has(row.review_confidence)) {
    errors.push(`${row.audit_id}: invalid review_confidence ${row.review_confidence}`);
  }
  if (row.audit_type === "release_date" && /PRODUCT_KEY/.test(row.manual_validation_label)) {
    errors.push(`${row.audit_id}: product-key label used for release_date row`);
  }
  if (row.audit_type === "product_key_comparability" && /DATE/.test(row.manual_validation_label)) {
    errors.push(`${row.audit_id}: date label used for product_key_comparability row`);
  }
}
if (errors.length) {
  throw new Error(`Manual review import failed:\n${errors.join("\n")}`);
}

const outputHeaders = required;
await fs.writeFile(resultsCsv, toCsv(outputHeaders, rows), "utf8");
await fs.writeFile(mirrorCsv, toCsv(outputHeaders, rows), "utf8");

const summaryRows = [];
summaryRows.push({ metric: "total_rows", value: rows.length });
for (const [auditType, count] of counter(rows, "audit_type")) {
  summaryRows.push({ metric: `audit_type:${auditType}`, value: count });
}
for (const [label, count] of counter(rows, "manual_validation_label")) {
  summaryRows.push({ metric: `manual_validation_label:${label}`, value: count });
}
for (const [confidence, count] of counter(rows, "review_confidence")) {
  summaryRows.push({ metric: `review_confidence:${confidence}`, value: count });
}
for (const auditType of ["release_date", "product_key_comparability"]) {
  const subset = rows.filter((row) => row.audit_type === auditType);
  const accepted = subset.filter((row) => row.manual_validation_label.startsWith("ACCEPT")).length;
  const rejected = subset.filter((row) => row.manual_validation_label.startsWith("REJECT")).length;
  const uncertain = subset.filter((row) => row.manual_validation_label.startsWith("UNCERTAIN")).length;
  summaryRows.push({ metric: `${auditType}:accepted`, value: accepted });
  summaryRows.push({ metric: `${auditType}:rejected`, value: rejected });
  summaryRows.push({ metric: `${auditType}:uncertain`, value: uncertain });
  summaryRows.push({ metric: `${auditType}:accept_rate_decided`, value: subset.length ? (accepted / (accepted + rejected)).toFixed(4) : "" });
}
await fs.writeFile(summaryCsv, toCsv(["metric", "value"], summaryRows), "utf8");

const issueRows = rows.filter((row) =>
  row.manual_validation_label.startsWith("REJECT") || row.manual_validation_label.startsWith("UNCERTAIN")
);
await fs.writeFile(issueCsv, toCsv(outputHeaders, issueRows), "utf8");

console.log(JSON.stringify({
  rows: rows.length,
  resultsCsv,
  mirrorCsv,
  summaryCsv,
  issueCsv,
  labelCounts: Object.fromEntries(counter(rows, "manual_validation_label")),
  confidenceCounts: Object.fromEntries(counter(rows, "review_confidence")),
}, null, 2));
