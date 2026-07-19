import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { FileBlob, SpreadsheetFile } from "@oai/artifact-tool";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const defaultWorkbook = path.join(root, "outputs", "manual_label_dropdowns", "firmtrace_manual_label_workbook_aux_completed.xlsx");
const workbookPath = process.argv[2] ? path.resolve(process.argv[2]) : defaultWorkbook;
const validationDir = path.join(root, "revision", "validation");

function clean(value) {
  return value === null || value === undefined ? "" : String(value).trim();
}

function csvEscape(value) {
  const text = String(value ?? "");
  return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

async function writeCsv(filePath, rows, headers) {
  const lines = [headers.join(",")];
  for (const row of rows) {
    lines.push(headers.map((header) => csvEscape(row[header])).join(","));
  }
  await fs.writeFile(filePath, `${lines.join("\n")}\n`, "utf8");
}

function rowsFromValues(values) {
  const headers = values[0].map((v) => clean(v));
  return values
    .slice(1)
    .filter((cells) => clean(cells[0]))
    .map((cells) => Object.fromEntries(headers.map((header, index) => [header, cells[index] ?? ""])));
}

function countBy(rows, field) {
  const out = {};
  for (const row of rows) {
    const key = clean(row[field]) || "<blank>";
    out[key] = (out[key] ?? 0) + 1;
  }
  return out;
}

function betaWilson(k, n, z = 1.959963984540054) {
  if (!n) return { estimate: "", low: "", high: "" };
  const phat = k / n;
  const denom = 1 + (z * z) / n;
  const center = (phat + (z * z) / (2 * n)) / denom;
  const margin = (z / denom) * Math.sqrt((phat * (1 - phat) / n) + (z * z) / (4 * n * n));
  return {
    estimate: phat.toFixed(4),
    low: Math.max(0, center - margin).toFixed(4),
    high: Math.min(1, center + margin).toFixed(4),
  };
}

function summaryRows(precision, recall, rq2) {
  const precisionNameAccepted = precision.filter((r) => clean(r.component_name_correct) === "YES").length;
  const precisionVersionAccepted = precision.filter((r) => clean(r.version_correct) === "YES").length;
  const precisionNormAccepted = precision.filter((r) => clean(r.human_label) === "ACCEPT").length;
  const precisionEligibleAccepted = precision.filter((r) => clean(r.version_belongs_to_component) === "YES").length;
  const recallComponentComplete = recall.filter((r) => clean(r.component_name_recall_label) === "COMPLETE").length;
  const recallVersionComplete = recall.filter((r) => clean(r.version_recall_label) === "COMPLETE").length;
  const rq2RangeOk = rq2.filter((r) => clean(r.manual_audit_label) === "RANGE_ONLY_OK").length;

  const metrics = [
    ["component_name_precision", precisionNameAccepted, precision.length, "component_precision_review"],
    ["version_string_precision", precisionVersionAccepted, precision.length, "component_precision_review"],
    ["canonical_normalization_precision_proxy", precisionNormAccepted, precision.length, "component_precision_review"],
    ["version_eligibility_precision_proxy", precisionEligibleAccepted, precision.length, "component_precision_review"],
    ["component_family_recall_proxy", recallComponentComplete, recall.length, "component_recall_review"],
    ["version_recall_proxy", recallVersionComplete, recall.length, "component_recall_review"],
    ["rq2_range_only_condition_audit_acceptance", rq2RangeOk, rq2.length, "rq2_condition_review"],
  ];
  return metrics.map(([metric, accepted, total, source]) => {
    const ci = betaWilson(accepted, total);
    return {
      metric,
      accepted,
      total,
      estimate: ci.estimate,
      wilson_95_low: ci.low,
      wilson_95_high: ci.high,
      source,
      reviewer_model: "single completed manual pass; auxiliary fields are deterministic consistency labels derived from final manual labels",
    };
  });
}

const input = await FileBlob.load(workbookPath);
const workbook = await SpreadsheetFile.importXlsx(input);

const precision = rowsFromValues(workbook.worksheets.getItem("Precision Review").getRange("A1:X301").values);
const recall = rowsFromValues(workbook.worksheets.getItem("Recall Review").getRange("A1:U121").values);
const rq2 = rowsFromValues(workbook.worksheets.getItem("RQ2 Audit").getRange("A1:W21").values);

const precisionHeaders = [
  "audit_id",
  "human_label",
  "human_confidence",
  "component_name_correct",
  "version_correct",
  "version_belongs_to_component",
  "evidence_unrelated_file",
  "multiple_versions_handled",
  "suggested_label",
  "suggested_confidence",
  "vendor",
  "product",
  "model",
  "record_id",
  "canonical_component",
  "component_version",
  "extractor_confidence",
  "confidence_bin",
  "version_known",
  "extraction_status",
  "sample_reason",
  "notes",
];
const precisionOut = precision.map((r) => Object.fromEntries(precisionHeaders.map((h) => [h, clean(r[h])])));

const recallHeaders = [
  "audit_id",
  "human_label",
  "human_confidence",
  "component_name_recall_label",
  "version_recall_label",
  "suggested_label",
  "suggested_confidence",
  "vendor",
  "product",
  "model",
  "record_id",
  "firmware_version",
  "extraction_status",
  "filesystem_type",
  "number_of_files",
  "ground_truth_candidate_source",
  "expected_component_count",
  "detected_component_count",
  "notes",
];
const recallOut = recall.map((r) => Object.fromEntries(recallHeaders.map((h) => [h, clean(r[h])])));

const rq2Headers = [
  "rank",
  "vulnerability_id",
  "component",
  "manual_audit_label",
  "human_confidence",
  "condition_review_status",
  "official_affected_range",
  "fixed_version",
  "disclosure_date",
  "historical_release_records",
  "post_disclosure_release_records",
  "latest_comparable_release_records",
  "applicability_predicates",
  "feature_runtime_predicates",
  "exploit_environment_predicates",
  "primary_profile",
  "primary_inclusion_reason",
  "suggested_label",
  "suggested_confidence",
];
const rq2Out = rq2.map((r) => Object.fromEntries(rq2Headers.map((h) => [h, clean(r[h])])));

await fs.mkdir(validationDir, { recursive: true });
await writeCsv(path.join(validationDir, "component_precision_review_results.csv"), precisionOut, precisionHeaders);
await writeCsv(path.join(validationDir, "component_recall_review_results.csv"), recallOut, recallHeaders);
await writeCsv(path.join(validationDir, "rq2_condition_review_results.csv"), rq2Out, rq2Headers);

const summary = summaryRows(precisionOut, recallOut, rq2Out);
await writeCsv(path.join(validationDir, "component_validation_summary_v5.csv"), summary, [
  "metric",
  "accepted",
  "total",
  "estimate",
  "wilson_95_low",
  "wilson_95_high",
  "source",
  "reviewer_model",
]);

const detail = [
  { table: "component_precision_review_results", rows: precisionOut.length, human_label_counts: JSON.stringify(countBy(precisionOut, "human_label")), human_confidence_counts: JSON.stringify(countBy(precisionOut, "human_confidence")) },
  { table: "component_recall_review_results", rows: recallOut.length, human_label_counts: JSON.stringify(countBy(recallOut, "human_label")), human_confidence_counts: JSON.stringify(countBy(recallOut, "human_confidence")) },
  { table: "rq2_condition_review_results", rows: rq2Out.length, human_label_counts: JSON.stringify(countBy(rq2Out, "manual_audit_label")), human_confidence_counts: JSON.stringify(countBy(rq2Out, "human_confidence")) },
];
await writeCsv(path.join(validationDir, "component_validation_import_audit.csv"), detail, [
  "table",
  "rows",
  "human_label_counts",
  "human_confidence_counts",
]);

console.log(JSON.stringify({
  workbookPath,
  precisionRows: precisionOut.length,
  recallRows: recallOut.length,
  rq2Rows: rq2Out.length,
  outputs: [
    "component_precision_review_results.csv",
    "component_recall_review_results.csv",
    "rq2_condition_review_results.csv",
    "component_validation_summary_v5.csv",
    "component_validation_import_audit.csv",
  ],
}, null, 2));
