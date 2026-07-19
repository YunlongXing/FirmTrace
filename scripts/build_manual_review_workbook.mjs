import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SpreadsheetFile, Workbook } from "@oai/artifact-tool";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const validationDir = path.join(root, "revision", "validation");
const queuePath = path.join(validationDir, "manual_review_queue.csv");
const resultsPath = path.join(validationDir, "manual_review_results.csv");
const outputPath = path.join(validationDir, "manual_review_results.xlsx");
const previewPath = path.join(validationDir, "manual_review_results_preview.png");

const labelOptions = ["ACCEPT", "REJECT", "UNCERTAIN", "NOT_APPLICABLE"];
const statusOptions = [
  "PENDING_HUMAN_ADJUDICATION",
  "READY_FOR_ADJUDICATION",
  "ADJUDICATED",
  "ADJUDICATED_BY_REVIEWER_AGREEMENT",
  "DISAGREEMENT_RETAINED_AS_UNCERTAIN",
  "NEEDS_MORE_EVIDENCE",
];

function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === '"' && inQuotes && next === '"') {
      cell += '"';
      i += 1;
    } else if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === "," && !inQuotes) {
      row.push(cell);
      cell = "";
    } else if ((ch === "\n" || ch === "\r") && !inQuotes) {
      if (ch === "\r" && next === "\n") {
        i += 1;
      }
      row.push(cell);
      if (row.some((value) => value !== "")) {
        rows.push(row);
      }
      row = [];
      cell = "";
    } else {
      cell += ch;
    }
  }
  if (cell || row.length) {
    row.push(cell);
    rows.push(row);
  }
  if (!rows.length) {
    return [];
  }
  const headers = rows[0];
  return rows.slice(1).map((values) => Object.fromEntries(headers.map((header, index) => [header, values[index] ?? ""])));
}

function csvEscape(value) {
  const text = String(value ?? "");
  return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

async function writeResultsCsv(queueRows) {
  const headers = [
    "audit_id",
    "review_stage",
    "priority",
    "human_label_1",
    "human_label_2",
    "adjudicated_label",
    "cohens_kappa",
    "status",
    "adjudication_notes",
  ];
  const lines = [headers.join(",")];
  for (const row of queueRows) {
    const out = {
      audit_id: row.audit_id,
      review_stage: inferStage(row),
      priority: row.priority,
      human_label_1: "",
      human_label_2: "",
      adjudicated_label: "",
      cohens_kappa: "",
      status: "PENDING_HUMAN_ADJUDICATION",
      adjudication_notes: "",
    };
    lines.push(headers.map((header) => csvEscape(out[header])).join(","));
  }
  await fs.writeFile(resultsPath, `${lines.join("\n")}\n`, "utf8");
}

function inferStage(row) {
  const text = `${row.audit_id ?? ""} ${row.source_file ?? ""}`.toLowerCase();
  if (text.includes("phase3") || text.includes("component_identification")) return "component_identification";
  if (text.includes("phase5") || text.includes("vulnerability_mapping")) return "advisory_mapping";
  if (text.includes("rq2")) return "rq2_advisory_association";
  if (text.includes("rq3") || text.includes("survival")) return "rq3_episode_survival";
  if (text.includes("rq4") || text.includes("patch")) return "rq4_transition";
  return "general_review";
}

function matrixFromRows(headers, rows) {
  return [headers, ...rows.map((row) => headers.map((header) => row[header] ?? ""))];
}

async function main() {
  const queueRows = parseCsv(await fs.readFile(queuePath, "utf8"));
  try {
    await fs.access(resultsPath);
  } catch {
    await writeResultsCsv(queueRows);
  }
  const resultsRows = parseCsv(await fs.readFile(resultsPath, "utf8"));

  const workbook = Workbook.create();
  const review = workbook.worksheets.add("Manual Review");
  const guide = workbook.worksheets.add("Label Guide");
  const queue = workbook.worksheets.add("Queue Source");

  review.showGridLines = false;
  guide.showGridLines = false;
  queue.showGridLines = false;

  const reviewHeaders = [
    "audit_id",
    "review_stage",
    "priority",
    "vendor",
    "product",
    "model",
    "record_id",
    "canonical_component",
    "component_version",
    "vulnerability_id",
    "review_task",
    "llm_or_script_suggestion",
    "human_label_1",
    "human_label_2",
    "adjudicated_label",
    "status",
    "reviewer_1_notes",
    "reviewer_2_notes",
    "adjudication_notes",
  ];
  const reviewRows = queueRows.map((row) => {
    const result = resultsRows.find((candidate) => candidate.audit_id === row.audit_id) ?? {};
    return {
      audit_id: row.audit_id,
      review_stage: inferStage(row),
      priority: row.priority,
      vendor: row.vendor,
      product: row.product,
      model: row.model,
      record_id: row.record_id,
      canonical_component: row.canonical_component,
      component_version: row.component_version,
      vulnerability_id: row.vulnerability_id,
      review_task: row.review_task,
      llm_or_script_suggestion: row.llm_or_script_suggestion,
      human_label_1: result.human_label_1,
      human_label_2: result.human_label_2,
      adjudicated_label: result.adjudicated_label,
      status: result.status || "PENDING_HUMAN_ADJUDICATION",
      reviewer_1_notes: "",
      reviewer_2_notes: "",
      adjudication_notes: result.adjudication_notes,
    };
  });

  review.getRangeByIndexes(0, 0, reviewRows.length + 1, reviewHeaders.length).values = matrixFromRows(reviewHeaders, reviewRows);
  const used = review.getRangeByIndexes(0, 0, reviewRows.length + 1, reviewHeaders.length);
  used.format.font.name = "Arial";
  used.format.font.size = 10;
  review.getRangeByIndexes(0, 0, 1, reviewHeaders.length).format.fill.color = "#1F4E78";
  review.getRangeByIndexes(0, 0, 1, reviewHeaders.length).format.font.color = "#FFFFFF";
  review.getRangeByIndexes(0, 0, 1, reviewHeaders.length).format.font.bold = true;
  used.format.borders = { preset: "inside", style: "thin", color: "#D9E2F3" };
  used.format.wrapText = true;
  review.freezePanes.freezeRows(1);
  review.freezePanes.freezeColumns(3);

  const rowCount = Math.max(reviewRows.length + 1, 2);
  review.getRange(`M2:O${rowCount}`).dataValidation = { rule: { type: "list", values: labelOptions } };
  review.getRange(`P2:P${rowCount}`).dataValidation = { rule: { type: "list", values: statusOptions } };

  const widths = [28, 24, 20, 14, 22, 18, 30, 22, 18, 18, 32, 24, 16, 16, 18, 24, 30, 30, 34];
  widths.forEach((width, index) => {
    review.getRangeByIndexes(0, index, rowCount, 1).format.columnWidth = width;
  });
  review.getRange(`A1:S1`).format.rowHeight = 28;
  review.getRange(`A2:S${rowCount}`).format.rowHeight = 38;

  const guideRows = [
    ["Field", "Allowed values / meaning"],
    ["human_label_1", "First reviewer label: ACCEPT, REJECT, UNCERTAIN, or NOT_APPLICABLE."],
    ["human_label_2", "Second independent reviewer label using the same options."],
    ["adjudicated_label", "Final label after resolving disagreement; use UNCERTAIN if evidence remains insufficient."],
    ["status", statusOptions.join("; ")],
    ["ACCEPT", "Evidence supports the row-level component/advisory/date/transition claim."],
    ["REJECT", "Evidence does not support the row-level claim."],
    ["UNCERTAIN", "Evidence is incomplete, conflicting, or requires deeper source/device/runtime review."],
    ["NOT_APPLICABLE", "The row is not appropriate for this validation category."],
  ];
  guide.getRangeByIndexes(0, 0, guideRows.length, 2).values = guideRows;
  guide.getRange("A1:B1").format.fill.color = "#1F4E78";
  guide.getRange("A1:B1").format.font.color = "#FFFFFF";
  guide.getRange("A1:B1").format.font.bold = true;
  guide.getRange("A:B").format.wrapText = true;
  guide.getRange("A:A").format.columnWidth = 24;
  guide.getRange("B:B").format.columnWidth = 80;

  const queueHeaders = Object.keys(queueRows[0] ?? {});
  queue.getRangeByIndexes(0, 0, queueRows.length + 1, queueHeaders.length).values = matrixFromRows(queueHeaders, queueRows);
  queue.getRangeByIndexes(0, 0, 1, queueHeaders.length).format.fill.color = "#595959";
  queue.getRangeByIndexes(0, 0, 1, queueHeaders.length).format.font.color = "#FFFFFF";
  queue.getRangeByIndexes(0, 0, queueRows.length + 1, queueHeaders.length).format.wrapText = true;
  queue.freezePanes.freezeRows(1);
  queue.getRangeByIndexes(0, 0, queueRows.length + 1, queueHeaders.length).format.autofitColumns();

  const errors = await workbook.inspect({
    kind: "match",
    searchTerm: "#REF!|#DIV/0!|#VALUE!|#NAME\\?|#N/A",
    options: { useRegex: true, maxResults: 100 },
    summary: "manual review workbook formula error scan",
  });
  console.log(errors.ndjson);

  const preview = await workbook.render({ sheetName: "Manual Review", range: "A1:S18", scale: 1, format: "png" });
  await fs.writeFile(previewPath, new Uint8Array(await preview.arrayBuffer()));

  const output = await SpreadsheetFile.exportXlsx(workbook);
  await output.save(outputPath);
  console.log(JSON.stringify({ outputPath, previewPath, reviewRows: reviewRows.length }, null, 2));
}

await main();
