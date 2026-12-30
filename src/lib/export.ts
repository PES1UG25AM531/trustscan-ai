import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";
import { WebsiteAnalysisReport } from "./scanners/types";
import { csvEscape, formatDateTime } from "./utils";

export function exportResultsCsv(
  scanReference: string,
  reports: WebsiteAnalysisReport[]
): void {
  const headers = [
    "Serial #",
    "Website URL",
    "Website Name",
    "Domain",
    "Trust Score",
    "Risk Level",
    "Confidence (%)",
    "Main Reason",
    "Active Sources Checked",
    "Total Sources",
    "Analyzed At",
  ];

  const rows = reports.map((r, idx) => {
    const activeSources = r.sources.filter((s) => s.sourceStatus !== "Data Unavailable");
    return [
      idx + 1,
      r.url,
      r.siteName,
      r.domain,
      r.trustScore,
      r.riskLevel,
      r.confidence,
      r.mainReason,
      activeSources.map((s) => `${s.sourceName}: ${s.sourceStatus}`).join(" | "),
      r.sources.length,
      r.createdAt,
    ]
      .map(csvEscape)
      .join(",");
  });

  const csvContent = [headers.map(csvEscape).join(","), ...rows].join("\n");
  const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
  const link = document.createElement("a");
  const url = URL.createObjectURL(blob);
  link.href = url;
  link.download = `phishguard-x-${scanReference.toLowerCase()}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportBulkPdf(
  scanReference: string,
  reports: WebsiteAnalysisReport[]
): void {
  const doc = new jsPDF({ orientation: "landscape", unit: "pt", format: "a4" });
  const nowStr = formatDateTime(new Date());

  doc.setFillColor(7, 12, 27);
  doc.rect(0, 0, doc.internal.pageSize.getWidth(), 72, "F");

  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(18);
  doc.text("PHISHGUARD X — Bulk Website Security Report", 36, 34);

  doc.setTextColor(148, 163, 184);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.text(
    `Scan Reference: ${scanReference}   |   Websites Analyzed: ${reports.length}   |   Generated: ${nowStr}`,
    36,
    54
  );

  const highTrust = reports.filter((r) => r.trustScore >= 80).length;
  const modTrust = reports.filter((r) => r.trustScore >= 60 && r.trustScore < 80).length;
  const caution = reports.filter((r) => r.trustScore >= 40 && r.trustScore < 60).length;
  const highRisk = reports.filter((r) => r.trustScore < 40).length;

  doc.setTextColor(15, 23, 42);
  doc.setFontSize(10);
  doc.text(
    `Summary:  High Trust: ${highTrust}   |   Moderate Trust: ${modTrust}   |   Caution: ${caution}   |   High / Very High Risk: ${highRisk}`,
    36,
    96
  );

  autoTable(doc, {
    startY: 112,
    head: [["#", "Website", "URL", "Score", "Risk Level", "Conf.", "Main Reason", "Sources Active"]],
    body: reports.map((r, i) => [
      String(i + 1),
      r.siteName,
      r.url.length > 48 ? `${r.url.slice(0, 45)}...` : r.url,
      `${r.trustScore}/100`,
      r.riskLevel,
      `${r.confidence}%`,
      r.mainReason,
      `${r.sources.filter((s) => s.sourceStatus !== "Data Unavailable").length}/${r.sources.length}`,
    ]),
    styles: {
      fontSize: 8.5,
      cellPadding: 5,
      textColor: [30, 41, 59],
    },
    headStyles: {
      fillColor: [30, 64, 175],
      textColor: [255, 255, 255],
      fontStyle: "bold",
    },
    alternateRowStyles: {
      fillColor: [248, 250, 252],
    },
  });

  doc.save(`phishguard-x-${scanReference.toLowerCase()}.pdf`);
}

export function exportSingleReportPdf(report: WebsiteAnalysisReport): void {
  const doc = new jsPDF({ orientation: "portrait", unit: "pt", format: "a4" });
  const pageWidth = doc.internal.pageSize.getWidth();

  doc.setFillColor(7, 12, 27);
  doc.rect(0, 0, pageWidth, 88, "F");
  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(17);
  doc.text("PHISHGUARD X — Website Trust Report", 36, 36);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(148, 163, 184);
  doc.text(`Target: ${report.url}`, 36, 56);
  doc.text(`Analyzed: ${formatDateTime(report.createdAt)}`, 36, 72);

  doc.setTextColor(15, 23, 42);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.text(
    `Trust Score: ${report.trustScore}/100  (${report.riskLevel})  ·  Confidence: ${report.confidence}%`,
    36,
    118
  );

  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  const summaryLines = doc.splitTextToSize(
    report.aiExplanation || report.analysisSummary,
    pageWidth - 72
  );
  doc.text(summaryLines, 36, 140);

  let nextY = 148 + summaryLines.length * 13;

  doc.setFont("helvetica", "bold");
  doc.setFontSize(11);
  doc.text("Score Breakdown", 36, nextY + 12);

  autoTable(doc, {
    startY: nextY + 20,
    head: [["Category", "Weight", "Score", "Status", "Notes"]],
    body: report.scoreBreakdown.map((b) => [
      b.category,
      `${b.weight}%`,
      b.score === null ? "N/A" : `${b.score}/100`,
      b.status,
      b.note,
    ]),
    styles: { fontSize: 8.5, cellPadding: 4.5 },
    headStyles: { fillColor: [30, 58, 138] },
  });

  const afterBreakdownY = (doc as jsPDF & { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? nextY + 160;

  doc.setFont("helvetica", "bold");
  doc.setFontSize(11);
  doc.text("Source Verification Results", 36, afterBreakdownY + 22);

  autoTable(doc, {
    startY: afterBreakdownY + 30,
    head: [["Source", "Category", "Status", "Result"]],
    body: report.sources.map((s) => [
      s.sourceName,
      s.sourceCategory,
      s.sourceStatus,
      s.sourceResult,
    ]),
    styles: { fontSize: 8, cellPadding: 4 },
    headStyles: { fillColor: [15, 23, 42] },
  });

  doc.save(`phishguard-x-report-${report.domain.replace(/[^a-z0-9.-]/gi, "_")}.pdf`);
}
