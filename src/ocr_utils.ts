import crypto from "node:crypto";
import { findPhoneNumbersInText } from "libphonenumber-js";
import { createWorker } from "tesseract.js";

export interface PhoneInfo {
  number: string;
  display: string;
  valid: boolean;
  region: string;
  carrier: string;
}

export interface Identifiers {
  phones: PhoneInfo[];
  emails: string[];
  upi_ids: string[];
  urls: string[];
  handles: string[];
}

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z.]{2,}/g;
const UPI_RE = /\b[A-Za-z0-9._-]{2,}@[A-Za-z]{2,}\b(?!\.)/g;
const URL_RE = /(?:https?:\/\/|www\.)[^\s<>"']+/gi;
const HANDLE_RE = /(?<![\w@.])@[A-Za-z0-9_.]{3,30}/g;

export function imageHash(data: Buffer): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export async function readText(data: Buffer): Promise<string> {
  let worker = await createWorker("eng+hin+kan").catch(async () => {
    return await createWorker("eng");
  });
  try {
    const result = await worker.recognize(data);
    return (result.data.text || "").trim();
  } finally {
    await worker.terminate();
  }
}

function unique(items: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const x of items) {
    const key = x.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(x);
    }
  }
  return out;
}

export function findPhones(text: string): PhoneInfo[] {
  const out: PhoneInfo[] = [];
  const seen = new Set<string>();
  const matches = findPhoneNumbersInText(text, "IN");
  for (const m of matches) {
    const n = m.number;
    const e164 = n.format("E.164");
    if (seen.has(e164)) continue;
    seen.add(e164);
    out.push({
      number: e164,
      display: n.formatInternational(),
      valid: n.isValid(),
      region: n.country || "",
      carrier: "",
    });
  }
  return out;
}

export function extractIdentifiers(text: string): Identifiers {
  const emails = unique(text.match(EMAIL_RE) ?? []);
  const upiIds = unique(text.match(UPI_RE) ?? []);
  const urls = unique(text.match(URL_RE) ?? []);
  const handles = unique(text.match(HANDLE_RE) ?? []);

  return {
    phones: findPhones(text),
    emails,
    upi_ids: upiIds,
    urls,
    handles,
  };
}
