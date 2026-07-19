import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { FileBlob, SpreadsheetFile } from "@oai/artifact-tool";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const validationDir = path.join(root, "revision", "validation");
const workbookPath = path.join(validationDir, "manual_review_results.xlsx");
const resultsPath = path.join(validationDir, "manual_review_results.csv");
const summaryCsvPath = path.join(validationDir, "manual_review_summary.csv");
const summaryJsonPath = path.join(validationDir, "manual_review_summary.json");

const allowedLabels = new Set(["ACCEPT", "REJECT", "UNCERTAIN", "NOT_APPLICABLE"]);

function csvEscape(value) {
  const text = String(value ?? "");
  return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function writeCsv(pathname, rows, headers) {
  const lines = [headers.join(",")];
  for (const row of rows) {
    lines.push(headers.map((header) => csvEscape(row[header])).join(","));
  }
  return fs.writeFile(pathname, `${lines.join("\n")}\n`, "utf8");
}

function normalizeLabel(value) {
  const label = String(value ?? "").trim().toUpperCase();
  return allowedLabels.has(label) ? label : "";
}

function normalizeStatus(value, adjudicated) {
  const status = String(value ?? "").trim().toUpperCase();
  if (status) {
    return status;
  }
  return adjudicated ? "ADJUDICATED" : "PENDING_HUMAN_ADJUDICATION";
}

function resolveAdjudicated(label1, label2, existing) {
  if (existing) {
    return existing;
  }
  if (label1 && label2 && label1 === label2) {
    return label1;
  }
  if (label1 || label2) {
    return "UNCERTAIN";
  }
  return "";
}

function resolveStatus(value, adjudicated, label1, label2) {
  const status = normalizeStatus(value, adjudicated);
  if (adjudicated && label1 && label2 && label1 === label2) {
    return "ADJUDICATED_BY_REVIEWER_AGREEMENT";
  }
  if (adjudicated === "UNCERTAIN" && label1 && label2 && label1 !== label2) {
    return "DISAGREEMENT_RETAINED_AS_UNCERTAIN";
  }
  return status;
}

function cohenKappa(rows) {
  const labeled = rows.filter((row) => row.human_label_1 && row.human_label_2);
  if (!labeled.length) {
    return "";
  }
  const labels = Array.from(allowedLabels);
  const agree = labeled.filter((row) => row.human_label_1 === row.human_label_2).length / labeled.length;
  const marg1 = Object.fromEntries(labels.map((label) => [label, 0]));
  const marg2 = Object.fromEntries(labels.map((label) => [label, 0]));
  for (const row of labeled) {
    marg1[row.human_label_1] += 1;
    marg2[row.human_label_2] += 1;
  }
  let expected = 0;
  for (const label of labels) {
    expected += (marg1[label] / labeled.length) * (marg2[label] / labeled.length);
  }
  if (expected === 1) {
    return "1.000";
  }
  return ((agree - expected) / (1 - expected)).toFixed(3);
}

function summarize(rows) {
  const byStage = new Map();
  for (const row of rows) {
    const stage = row.review_stage || "general_review";
    if (!byStage.has(stage)) {
      byStage.set(stage, []);
    }
    byStage.get(stage).push(row);
  }
  const summary = [];
  for (const [stage, stageRows] of Array.from(byStage.entries()).sort()) {
    const counts = { ACCEPT: 0, REJECT: 0, UNCERTAIN: 0, NOT_APPLICABLE: 0 };
    let completed = 0;
    for (const row of stageRows) {
      const label = row.adjudicated_label;
      if (label) {
        counts[label] += 1;
        completed += 1;
      }
    }
    summary.push({
      review_stage: stage,
      rows: stageRows.length,
      completed,
      accepted: counts.ACCEPT,
      rejected: counts.REJECT,
      uncertain: counts.UNCERTAIN,
      not_applicable: counts.NOT_APPLICABLE,
      reviewer_agreement_rows: stageRows.filter((row) => row.human_label_1 && row.human_label_2).length,
      reviewer_exact_agreement: stageRows.filter((row) => row.human_label_1 && row.human_label_2 && row.human_label_1 === row.human_label_2).length,
      cohens_kappa: cohenKappa(stageRows),
    });
  }
  const all = {
    review_stage: "ALL",
    rows: rows.length,
    completed: rows.filter((row) => row.adjudicated_label).length,
    accepted: rows.filter((row) => row.adjudicated_label === "ACCEPT").length,
    rejected: rows.filter((row) => row.adjudicated_label === "REJECT").length,
    uncertain: rows.filter((row) => row.adjudicated_label === "UNCERTAIN").length,
    not_applicable: rows.filter((row) => row.adjudicated_label === "NOT_APPLICABLE").length,
    reviewer_agreement_rows: rows.filter((row) => row.human_label_1 && row.human_label_2).length,
    reviewer_exact_agreement: rows.filter((row) => row.human_label_1 && row.human_label_2 && row.human_label_1 === row.human_label_2).length,
    cohens_kappa: cohenKappa(rows),
  };
  return [all, ...summary];
}

async function main() {
  const input = await FileBlob.load(workbookPath);
  const workbook = await SpreadsheetFile.importXlsx(input);
  const sheet = workbook.worksheets.getItem("Manual Review");
  const values = sheet.getUsedRange().values;
  const headers = values[0].map((value) => String(value ?? "").trim());
  const rows = values.slice(1)
    .filter((cells) => String(cells[0] ?? "").trim())
    .map((cells) => Object.fromEntries(headers.map((header, index) => [header, cells[index] ?? ""])));

  const resultHeaders = [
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
  const normalized = rows.map((row) => {
    const human1 = normalizeLabel(row.human_label_1);
    const human2 = normalizeLabel(row.human_label_2);
    const adjudicated = resolveAdjudicated(human1, human2, normalizeLabel(row.adjudicated_label));
    return {
      audit_id: row.audit_id,
      review_stage: row.review_stage,
      priority: row.priority,
      human_label_1: human1,
      human_label_2: human2,
      adjudicated_label: adjudicated,
      cohens_kappa: "",
      status: resolveStatus(row.status, adjudicated, human1, human2),
      adjudication_notes: row.adjudication_notes || row.reviewer_1_notes || row.reviewer_2_notes || "",
    };
  });
  const overallKappa = cohenKappa(normalized);
  for (const row of normalized) {
    row.cohens_kappa = overallKappa;
  }
  await writeCsv(resultsPath, normalized, resultHeaders);

  const summary = summarize(normalized);
  const summaryHeaders = [
    "review_stage",
    "rows",
    "completed",
    "accepted",
    "rejected",
    "uncertain",
    "not_applicable",
    "reviewer_agreement_rows",
    "reviewer_exact_agreement",
    "cohens_kappa",
  ];
  await writeCsv(summaryCsvPath, summary, summaryHeaders);
  await fs.writeFile(summaryJsonPath, JSON.stringify({ workbookPath, resultsPath, summary }, null, 2) + "\n", "utf8");
  console.log(JSON.stringify({ importedRows: normalized.length, overallKappa, summary }, null, 2));
}

await main();
