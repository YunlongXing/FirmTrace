import fs from "node:fs/promises";
import path from "node:path";
import { SpreadsheetFile, Workbook } from "@oai/artifact-tool";

const root = process.cwd();
const inputCsv = path.join(root, "results/date_product_key_validation_results.csv");
const outputXlsx = path.join(root, "validation/date_product_key_validation_review.xlsx");

const labelOptions = [
  "ACCEPT_DATE",
  "REJECT_DATE",
  "UNCERTAIN_DATE",
  "ACCEPT_PRODUCT_KEY",
  "REJECT_PRODUCT_KEY",
  "UNCERTAIN_PRODUCT_KEY",
  "NOT_APPLICABLE",
];

const confidenceOptions = ["HIGH", "MEDIUM", "LOW"];

const labelDescriptions = [
  ["manual_validation_label", "ACCEPT_DATE", "date_value is supported by the source evidence and source type."],
  ["manual_validation_label", "REJECT_DATE", "date_value is inconsistent, incorrect, or taken from unrelated/weak evidence."],
  ["manual_validation_label", "UNCERTAIN_DATE", "date evidence is insufficient, ambiguous, or cannot be checked from the row."],
  ["manual_validation_label", "ACCEPT_PRODUCT_KEY", "timeline_key groups the same product/model/revision/branch appropriately."],
  ["manual_validation_label", "REJECT_PRODUCT_KEY", "timeline_key merges incompatible products or splits an obvious same-product timeline."],
  ["manual_validation_label", "UNCERTAIN_PRODUCT_KEY", "product-key comparability cannot be decided from the row evidence."],
  ["manual_validation_label", "NOT_APPLICABLE", "row type does not match the selected label family."],
  ["review_confidence", "HIGH", "reviewer is confident based on direct source evidence or clear product-key evidence."],
  ["review_confidence", "MEDIUM", "reviewer has enough evidence to decide, but some context is indirect."],
  ["review_confidence", "LOW", "reviewer chose a label despite weak, incomplete, or ambiguous evidence."],
];

function escapeFormulaString(value) {
  return String(value).replaceAll('"', '""');
}

await fs.mkdir(path.dirname(outputXlsx), { recursive: true });

const csvText = await fs.readFile(inputCsv, "utf8");
const workbook = await Workbook.fromCSV(csvText, { sheetName: "Audit" });
const audit = workbook.worksheets.getItem("Audit");
const used = audit.getUsedRange();
const values = used.values;
const rowCount = values.length;

if (!rowCount || values[0][0] !== "audit_id") {
  throw new Error("Unexpected audit CSV format: missing audit_id header");
}

const manualNotes = audit
  .getRangeByIndexes(1, 10, Math.max(rowCount - 1, 1), 1)
  .values.map((row) => [row[0] === "" ? null : row[0]]);
audit.getRangeByIndexes(0, 10, rowCount, 1).clear({ applyTo: "contents" });
audit.getRange("K1").values = [["review_confidence"]];
if (rowCount > 1) {
  audit.getRangeByIndexes(1, 11, rowCount - 1, 1).values = manualNotes;
}
audit.getRange("L1").values = [["manual_notes"]];

audit.freezePanes.freezeRows(1);
audit.freezePanes.freezeColumns(3);
audit.showGridLines = false;

const header = audit.getRange("A1:L1");
header.format.fill.color = "#1F4E79";
header.format.font.color = "#FFFFFF";
header.format.font.bold = true;
header.format.font.size = 10;
header.format.horizontalAlignment = "center";
header.format.verticalAlignment = "center";

const tableRange = audit.getRange(`A1:L${rowCount}`);
tableRange.format.borders = { preset: "outside", style: "thin", color: "#BFBFBF" };
audit.getRange(`A2:L${rowCount}`).format.borders = { preset: "inside", style: "thin", color: "#E6E6E6" };
audit.getRange(`A2:H${rowCount}`).format.font.size = 9;
audit.getRange(`I2:I${rowCount}`).format.font.size = 9;
audit.getRange(`J2:L${rowCount}`).format.font.size = 9;
audit.getRange(`A2:A${rowCount}`).format.horizontalAlignment = "center";
audit.getRange(`B2:D${rowCount}`).format.horizontalAlignment = "left";
audit.getRange(`I2:I${rowCount}`).format.horizontalAlignment = "right";
audit.getRange(`J2:K${rowCount}`).format.horizontalAlignment = "center";
audit.getRange(`H2:H${rowCount}`).format.wrapText = true;
audit.getRange(`L2:L${rowCount}`).format.wrapText = true;

audit.getRange("A:A").format.columnWidth = 14;
audit.getRange("B:B").format.columnWidth = 24;
audit.getRange("C:C").format.columnWidth = 14;
audit.getRange("D:D").format.columnWidth = 18;
audit.getRange("E:E").format.columnWidth = 42;
audit.getRange("F:F").format.columnWidth = 14;
audit.getRange("G:G").format.columnWidth = 28;
audit.getRange("H:H").format.columnWidth = 54;
audit.getRange("I:I").format.columnWidth = 14;
audit.getRange("J:J").format.columnWidth = 24;
audit.getRange("K:K").format.columnWidth = 18;
audit.getRange("L:L").format.columnWidth = 42;
audit.getRange(`A1:L${rowCount}`).format.autofitRows();
audit.getRange("A1:L1").format.rowHeight = 28;

if (rowCount > 1) {
  const labelRange = audit.getRange(`J2:J${rowCount}`);
  labelRange.dataValidation = {
    ignoreBlanks: true,
    inCellDropDown: true,
    rule: { type: "list", values: labelOptions },
    prompt: {
      show: true,
      title: "Manual validation label",
      message: "Choose the label that matches audit_type. Use *_DATE for release_date rows and *_PRODUCT_KEY for product-key rows.",
    },
    errorAlert: {
      show: true,
      title: "Invalid manual label",
      message: "Select a label from the dropdown list.",
    },
  };

  const confidenceRange = audit.getRange(`K2:K${rowCount}`);
  confidenceRange.dataValidation = {
    ignoreBlanks: true,
    inCellDropDown: true,
    rule: { type: "list", values: confidenceOptions },
    prompt: {
      show: true,
      title: "Review confidence",
      message: "Confidence in your manual label, not the pipeline confidence_score.",
    },
    errorAlert: {
      show: true,
      title: "Invalid confidence",
      message: "Select HIGH, MEDIUM, or LOW from the dropdown list.",
    },
  };
}

const instructions = workbook.worksheets.add("Instructions");
instructions.showGridLines = false;
instructions.getRange("A1:D1").merge();
instructions.getRange("A1").values = [["Date/Product-Key Audit Review"]];
instructions.getRange("A1").format.fill.color = "#1F4E79";
instructions.getRange("A1").format.font.color = "#FFFFFF";
instructions.getRange("A1").format.font.bold = true;
instructions.getRange("A1").format.font.size = 14;
instructions.getRange("A1").format.horizontalAlignment = "center";

const instructionRows = [
  ["Source CSV", inputCsv, "", ""],
  ["Output workbook", outputXlsx, "", ""],
  ["How to label", "Use manual_validation_label on the Audit sheet. For release_date rows, use *_DATE labels. For product_key_comparability rows, use *_PRODUCT_KEY labels.", "", ""],
  ["Confidence", "Use review_confidence to record confidence in your manual label. This is separate from the pipeline confidence_score.", "", ""],
  ["Notes", "Use manual_notes for short evidence notes, corrections, or the reason an item is uncertain/rejected.", "", ""],
];
instructions.getRange(`A3:D${2 + instructionRows.length}`).values = instructionRows;
instructions.getRange("A3:A7").format.font.bold = true;
instructions.getRange("A3:D7").format.wrapText = true;
instructions.getRange("A3:D7").format.borders = { preset: "inside", style: "thin", color: "#E6E6E6" };
instructions.getRange("A3:D7").format.borders = { preset: "outside", style: "thin", color: "#BFBFBF" };

instructions.getRange("A10:C10").values = [["Field", "Option", "Reference meaning"]];
instructions.getRange(`A11:C${10 + labelDescriptions.length}`).values = labelDescriptions;
instructions.getRange(`A10:C${10 + labelDescriptions.length}`).format.borders = { preset: "all", style: "thin", color: "#D9D9D9" };
instructions.getRange("A10:C10").format.fill.color = "#D9EAF7";
instructions.getRange("A10:C10").format.font.bold = true;
instructions.getRange("A10:C10").format.horizontalAlignment = "center";
instructions.getRange(`A11:C${10 + labelDescriptions.length}`).format.wrapText = true;
instructions.getRange("A:A").format.columnWidth = 24;
instructions.getRange("B:B").format.columnWidth = 26;
instructions.getRange("C:C").format.columnWidth = 76;
instructions.getRange("A1:D1").format.rowHeight = 30;
instructions.getRange(`A3:D${10 + labelDescriptions.length}`).format.autofitRows();

const summary = workbook.worksheets.add("Review Summary");
summary.showGridLines = false;
summary.getRange("A1:D1").merge();
summary.getRange("A1").values = [["Date/Product-Key Audit Summary"]];
summary.getRange("A1").format.fill.color = "#1F4E79";
summary.getRange("A1").format.font.color = "#FFFFFF";
summary.getRange("A1").format.font.bold = true;
summary.getRange("A1").format.font.size = 14;
summary.getRange("A1").format.horizontalAlignment = "center";

summary.getRange("A3:B8").values = [
  ["Total rows", ""],
  ["release_date rows", ""],
  ["product_key_comparability rows", ""],
  ["Blank labels", ""],
  ["Blank review confidence", ""],
  ["Rows with manual notes", ""],
];
summary.getRange("B3:B8").formulas = [
  [`=COUNTA(Audit!$A$2:$A$${rowCount})`],
  [`=COUNTIF(Audit!$B$2:$B$${rowCount},"release_date")`],
  [`=COUNTIF(Audit!$B$2:$B$${rowCount},"product_key_comparability")`],
  [`=COUNTBLANK(Audit!$J$2:$J$${rowCount})`],
  [`=COUNTBLANK(Audit!$K$2:$K$${rowCount})`],
  [`=COUNTIF(Audit!$L$2:$L$${rowCount},"?*")`],
];

summary.getRange("A11:B11").values = [["manual_validation_label", "Count"]];
summary.getRange(`A12:A${11 + labelOptions.length}`).values = labelOptions.map((label) => [label]);
summary.getRange(`B12:B${11 + labelOptions.length}`).formulas = labelOptions.map((label) => [
  `=COUNTIF(Audit!$J$2:$J$${rowCount},"${escapeFormulaString(label)}")`,
]);

summary.getRange("D11:E11").values = [["review_confidence", "Count"]];
summary.getRange(`D12:D${11 + confidenceOptions.length}`).values = confidenceOptions.map((label) => [label]);
summary.getRange(`E12:E${11 + confidenceOptions.length}`).formulas = confidenceOptions.map((label) => [
  `=COUNTIF(Audit!$K$2:$K$${rowCount},"${escapeFormulaString(label)}")`,
]);

summary.getRange("A3:B8").format.borders = { preset: "all", style: "thin", color: "#D9D9D9" };
summary.getRange(`A11:B${11 + labelOptions.length}`).format.borders = { preset: "all", style: "thin", color: "#D9D9D9" };
summary.getRange(`D11:E${11 + confidenceOptions.length}`).format.borders = { preset: "all", style: "thin", color: "#D9D9D9" };
summary.getRange("A3:A8").format.font.bold = true;
summary.getRange("A11:B11").format.font.bold = true;
summary.getRange("D11:E11").format.font.bold = true;
summary.getRange("A11:B11").format.fill.color = "#D9EAF7";
summary.getRange("D11:E11").format.fill.color = "#D9EAF7";
summary.getRange("B3:B8").setNumberFormat("#,##0");
summary.getRange(`B12:B${11 + labelOptions.length}`).setNumberFormat("#,##0");
summary.getRange(`E12:E${11 + confidenceOptions.length}`).setNumberFormat("#,##0");
summary.getRange("A:A").format.columnWidth = 28;
summary.getRange("B:B").format.columnWidth = 14;
summary.getRange("D:D").format.columnWidth = 22;
summary.getRange("E:E").format.columnWidth = 14;

const preview = await workbook.render({ sheetName: "Audit", range: "A1:L20", autoCrop: "all", scale: 1, format: "png" });
const previewBytes = new Uint8Array(await preview.arrayBuffer());
await fs.writeFile(path.join(root, "validation/date_product_key_validation_review_preview.png"), previewBytes);

const inspect = await workbook.inspect({
  kind: "workbook,sheet,table",
  maxChars: 5000,
  tableMaxRows: 5,
  tableMaxCols: 8,
  tableMaxCellChars: 80,
});
await fs.writeFile(path.join(root, "validation/date_product_key_validation_review.inspect.ndjson"), inspect.ndjson);

const output = await SpreadsheetFile.exportXlsx(workbook);
await output.save(outputXlsx);

console.log(JSON.stringify({ outputXlsx, rows: rowCount - 1, labels: labelOptions, confidences: confidenceOptions }, null, 2));
