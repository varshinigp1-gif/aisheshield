import PDFDocument from "pdfkit";
import { buildLegalPathway } from "./legal.js";
import type { EvidenceRecord, VerifyResult } from "./vault.js";

const SEV_COLORS: Record<string, string> = {
  none: "#3E7A5E",
  low: "#8A6414",
  medium: "#A4501A",
  high: "#A2222E",
};

const SEV_RANK: Record<string, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
};

const BRAND = "#3F1634";
const MUTED = "#555555";
const LINE_COLOR = "#E6DED7";

function formatReportDate(d: Date): string {
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const day = String(d.getDate()).padStart(2, "0");
  const mon = months[d.getMonth()];
  const year = d.getFullYear();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${day} ${mon} ${year}, ${hh}:${mm}`;
}

export function buildReport(
  items: EvidenceRecord[],
  integrity: VerifyResult,
  anchor: string | null = null
): Promise<Buffer> {
  const sorted = (items || []).slice().sort((a, b) => a.id - b.id);
  const allCats = sorted.flatMap((it) => it.categories || []);
  const pathway = buildLegalPathway(allCats);

  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: "A4",
      margins: { top: 45, bottom: 52, left: 51, right: 51 },
      bufferPages: true,
      info: {
        Title: "SheShield Complaint Report",
        Author: "SheShield",
      },
    });

    const chunks: Buffer[] = [];
    doc.on("data", (chunk: Buffer) => chunks.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    const contentWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;

    // Header
    doc.font("Helvetica-Bold").fontSize(20).fillColor(BRAND).text("SheShield", { align: "left" });
    doc
      .font("Helvetica")
      .fontSize(9)
      .fillColor("#888888")
      .text(`Cyber-harassment complaint-ready evidence report. Generated ${formatReportDate(new Date())}`);
    doc.moveDown(0.8);

    // 1. Summary
    let highest = "none";
    for (const it of sorted) {
      const s = String(it.severity || "none").toLowerCase();
      if ((SEV_RANK[s] ?? 0) > (SEV_RANK[highest] ?? 0)) {
        highest = s;
      }
    }

    let integText: string;
    let integColor: string;
    if (integrity && integrity.ok) {
      integText = `PASSED: ${integrity.items_checked} item(s) checked, no changes detected since saving.`;
      integColor = "#3E7A5E";
    } else {
      integText = `FAILED: record #${integrity?.tampered_at_id ?? "?"} was modified after saving.`;
      integColor = "#A2222E";
    }

    doc.font("Helvetica-Bold").fontSize(12.5).fillColor(BRAND).text("1. Summary");
    doc.moveDown(0.35);

    const summaryRows: Array<{ label: string; value: string; color?: string; mono?: boolean }> = [
      { label: "Evidence items", value: String(sorted.length) },
      { label: "Highest severity", value: highest.toUpperCase(), color: SEV_COLORS[highest] || "#000000" },
      { label: "Vault integrity", value: integText, color: integColor },
      { label: "Encryption at rest", value: "AES-256-GCM encrypted vault with SHA-256 hash chain" },
    ];
    if (sorted.length > 0) {
      summaryRows.push({ label: "Latest chain hash", value: sorted[sorted.length - 1].hash, mono: true });
    }
    if (anchor) {
      summaryRows.push({ label: "Blockchain anchor", value: `Sepolia testnet tx: ${anchor}`, mono: true });
    }

    const labelW = 120;
    const valW = contentWidth - labelW;
    for (const row of summaryRows) {
      const y = doc.y;
      doc.font("Helvetica").fontSize(8.5).fillColor(MUTED).text(row.label, doc.page.margins.left, y, { width: labelW });
      doc
        .font(row.mono ? "Courier" : "Helvetica")
        .fontSize(row.mono ? 7.5 : 9.5)
        .fillColor(row.color || "#111111")
        .text(row.value, doc.page.margins.left + labelW, y, { width: valW });
      const nextY = Math.max(doc.y, y + 14) + 4;
      doc
        .moveTo(doc.page.margins.left, nextY)
        .lineTo(doc.page.margins.left + contentWidth, nextY)
        .lineWidth(0.4)
        .strokeColor(LINE_COLOR)
        .stroke();
      doc.y = nextY + 5;
    }

    doc.moveDown(0.6);

    // 2. Applicable Indian Legal Provisions & Filing Channels (Pre-filled)
    doc.font("Helvetica-Bold").fontSize(12.5).fillColor(BRAND).text("2. Applicable Indian Legal Provisions & Filing Pathway", doc.page.margins.left);
    doc.moveDown(0.35);
    doc.font("Helvetica").fontSize(9.5).fillColor("#111111").text(pathway.complaint_summary);
    doc.moveDown(0.35);

    if (pathway.provisions.length > 0) {
      for (const prov of pathway.provisions) {
        if (doc.y > doc.page.height - 90) doc.addPage();
        doc.font("Helvetica-Bold").fontSize(9.5).fillColor("#111111").text(`${prov.code} — ${prov.title}`);
        doc.font("Helvetica").fontSize(8.5).fillColor(MUTED).text(prov.explanation);
        doc.moveDown(0.25);
      }
    }

    if (pathway.channels.length > 0) {
      doc.moveDown(0.2);
      doc.font("Helvetica-Bold").fontSize(9.5).fillColor(BRAND).text("Recommended filing channels:");
      for (const ch of pathway.channels) {
        doc.font("Helvetica").fontSize(9).fillColor("#111111").text(`• ${ch.name} (${ch.contact}): ${ch.purpose}`);
      }
    }

    doc.moveDown(0.8);

    // 3. Timeline
    if (doc.y > doc.page.height - 130) doc.addPage();
    doc.font("Helvetica-Bold").fontSize(12.5).fillColor(BRAND).text("3. Timeline", doc.page.margins.left);
    doc.moveDown(0.35);
    if (sorted.length === 0) {
      doc.font("Helvetica").fontSize(9.5).fillColor("#111111").text("No evidence has been saved yet.");
    } else {
      const cols = [36, 194, 88, 66, 108];
      const headers = ["#", "Saved at (UTC)", "Severity", "Score", "Language"];
      const startX = doc.page.margins.left;

      const drawRow = (cells: string[], isHeader: boolean, sevColor?: string) => {
        if (doc.y > doc.page.height - 90) {
          doc.addPage();
        }
        const rowY = doc.y;
        const rowH = 18;
        if (isHeader) {
          doc.rect(startX, rowY, cols.reduce((a, b) => a + b, 0), rowH).fill("#F2EDE8");
        }
        let cx = startX;
        cells.forEach((cell, idx) => {
          doc
            .font(isHeader ? "Helvetica-Bold" : "Helvetica")
            .fontSize(isHeader ? 8 : 8.5)
            .fillColor(!isHeader && idx === 2 && sevColor ? sevColor : isHeader ? MUTED : "#111111")
            .text(cell, cx + 4, rowY + 4, { width: cols[idx] - 8, ellipsis: true, lineBreak: false });
          doc.rect(cx, rowY, cols[idx], rowH).lineWidth(0.4).strokeColor(LINE_COLOR).stroke();
          cx += cols[idx];
        });
        doc.y = rowY + rowH;
      };

      drawRow(headers, true);
      for (const it of sorted) {
        const s = String(it.severity || "none").toLowerCase();
        drawRow(
          [String(it.id), it.created_at, s.toUpperCase(), String(it.score), it.language || "English"],
          false,
          SEV_COLORS[s] || "#000000"
        );
      }
    }

    doc.moveDown(1);

    // 4. Evidence
    if (doc.y > doc.page.height - 130) doc.addPage();
    doc.font("Helvetica-Bold").fontSize(12.5).fillColor(BRAND).text("4. Evidence", doc.page.margins.left);
    doc.moveDown(0.35);
    if (sorted.length === 0) {
      doc.font("Helvetica").fontSize(9.5).fillColor("#111111").text("No evidence records.");
    } else {
      for (const it of sorted) {
        if (doc.y > doc.page.height - 130) {
          doc.addPage();
        }
        const sev = String(it.severity || "none").toLowerCase();
        const cats = (it.categories || []).length ? `  |  ${it.categories.join(", ")}` : "";
        const head = `Evidence #${it.id}  |  ${sev.toUpperCase()}  |  score ${it.score}${cats}  |  saved ${it.created_at}`;
        doc.font("Helvetica-Bold").fontSize(10).fillColor("#111111").text(head);
        doc.moveDown(0.2);
        doc.font("Helvetica").fontSize(9.5).fillColor("#111111").text(it.content || "");
        doc.moveDown(0.25);
        doc.font("Courier").fontSize(7.5).fillColor(MUTED).text(`Hash: ${it.hash}`);
        doc.font("Courier").fontSize(7.5).fillColor(MUTED).text(`Previous hash: ${it.prev_hash}`);
        doc.moveDown(0.6);
      }
    }

    // 5. Next steps
    if (doc.y > doc.page.height - 160) doc.addPage();
    doc.font("Helvetica-Bold").fontSize(12.5).fillColor(BRAND).text("5. Next steps", doc.page.margins.left);
    doc.moveDown(0.35);
    const steps = [
      "Do not delete the original messages. Keep the original screenshots and note dates and times.",
      "Report online at the National Cyber Crime Reporting Portal: cybercrime.gov.in",
      "National Cyber Crime Helpline: 1930. Women Helpline: 181. Emergency (police): 112.",
      "Give this report to the police. They can request the owner details of the phone numbers, UPI IDs, and accounts listed above from the telecom operator or platform.",
      "Tell a trusted person. You do not have to handle this alone.",
    ];
    for (const s of steps) {
      doc.font("Helvetica").fontSize(9.5).fillColor("#111111").text(`- ${s}`);
      doc.moveDown(0.2);
    }

    doc.moveDown(0.5);

    // 6. Important notes
    if (doc.y > doc.page.height - 140) doc.addPage();
    doc.font("Helvetica-Bold").fontSize(12.5).fillColor(BRAND).text("6. Important notes", doc.page.margins.left);
    doc.moveDown(0.35);
    const notes = [
      "Severity, scores, and mapped legal sections are automated guidance to assist complaint drafting, not legal advice or judicial verdicts.",
      "The integrity check proves records have not been altered since saving. It does not prove who sent a message.",
      "Phone numbers, UPI IDs, and handles extracted from screenshots or voice transcripts may contain recognition errors. Verify them against originals.",
      "This report names no accused individuals. SheShield does not identify who owns a phone number or account.",
    ];
    for (const n of notes) {
      doc.font("Helvetica").fontSize(8.5).fillColor(MUTED).text(`- ${n}`);
      doc.moveDown(0.2);
    }

    // Footers across all buffered pages
    const range = doc.bufferedPageRange();
    for (let i = 0; i < range.count; i++) {
      doc.switchToPage(range.start + i);
      const footerY = doc.page.height - 32;
      doc
        .font("Helvetica")
        .fontSize(8)
        .fillColor("#888888")
        .text(
          "SheShield complaint-support report. Automated analysis, not a legal verdict.",
          doc.page.margins.left,
          footerY,
          { lineBreak: false }
        );
      doc.text(`Page ${i + 1}`, doc.page.margins.left, footerY, {
        width: contentWidth,
        align: "right",
        lineBreak: false,
      });
    }

    doc.end();
  });
}
