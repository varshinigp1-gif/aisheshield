export interface LegalProvision {
  code: string;
  title: string;
  explanation: string;
  categories: string[];
}

export interface ReportingChannel {
  name: string;
  contact: string;
  purpose: string;
  url?: string;
  tel?: string;
}

export interface LegalPathway {
  provisions: LegalProvision[];
  channels: ReportingChannel[];
  complaint_summary: string;
}

const PROVISIONS_BY_CATEGORY: Record<string, LegalProvision[]> = {
  blackmail: [
    {
      code: "IT Act §66E",
      title: "Violation of privacy",
      explanation:
        "Capturing, publishing, or threatening to transmit private intimate images without consent (up to 3 years imprisonment and fine).",
      categories: ["blackmail"],
    },
    {
      code: "IT Act §67 & §67A",
      title: "Obscene or sexually explicit electronic material",
      explanation:
        "Publishing or transmitting obscene or sexually explicit content in electronic form.",
      categories: ["blackmail", "sexual_harassment"],
    },
    {
      code: "BNS §308 (IPC §383/384)",
      title: "Extortion",
      explanation:
        "Putting a person in fear of injury or exposure to coerce money, favours, or property.",
      categories: ["blackmail", "coercion"],
    },
    {
      code: "BNS §351 (IPC §503/506)",
      title: "Criminal intimidation",
      explanation:
        "Threatening injury to person, reputation, or property to force compliance.",
      categories: ["blackmail", "threat", "coercion"],
    },
  ],
  threat: [
    {
      code: "BNS §351(2)/(3) (IPC §506)",
      title: "Criminal intimidation (threat to life or grievous hurt)",
      explanation:
        "Threatening physical violence, death, or severe harm to you or your family.",
      categories: ["threat"],
    },
    {
      code: "BNS §352 (IPC §504)",
      title: "Intentional insult to provoke breach of peace",
      explanation:
        "Abusive or threatening provocation intended to intimidate or disturb safety.",
      categories: ["threat", "abuse"],
    },
    {
      code: "IT Act §66E",
      title: "Privacy violation / doxxing",
      explanation:
        "Unauthorized disclosure or threatening exposure of private address, workplace, or identity details.",
      categories: ["threat"],
    },
  ],
  stalking: [
    {
      code: "BNS §78 (IPC §354D)",
      title: "Stalking (including cyberstalking)",
      explanation:
        "Following, contacting repeatedly despite clear disinterest, or monitoring electronic communications.",
      categories: ["stalking"],
    },
    {
      code: "BNS §79 (IPC §509)",
      title: "Insulting the modesty of a woman",
      explanation:
        "Unwanted intrusive words, messages, or gestures intruding upon privacy.",
      categories: ["stalking", "sexual_harassment", "abuse"],
    },
  ],
  sexual_harassment: [
    {
      code: "BNS §75 (IPC §354A)",
      title: "Sexual harassment",
      explanation:
        "Unwelcome sexual demands, requests for sexual favours, or sexually coloured remarks.",
      categories: ["sexual_harassment"],
    },
    {
      code: "IT Act §67 & §67A",
      title: "Obscene or sexually explicit electronic material",
      explanation:
        "Sending or demanding sexually explicit content over electronic messaging.",
      categories: ["sexual_harassment", "blackmail"],
    },
    {
      code: "BNS §79 (IPC §509)",
      title: "Insulting the modesty of a woman",
      explanation:
        "Electronic words or gestures intended to degrade or harass a woman.",
      categories: ["sexual_harassment"],
    },
  ],
  coercion: [
    {
      code: "BNS §351 (IPC §503/506)",
      title: "Criminal intimidation & coercive pressure",
      explanation:
        "Manipulative threats to reputation, relationships, or safety to compel action against your will.",
      categories: ["coercion"],
    },
    {
      code: "BNS §308 (IPC §383/384)",
      title: "Coercive extortion",
      explanation:
        "Demanding compliance, money, or continued contact under threat of reputational or emotional harm.",
      categories: ["coercion", "blackmail"],
    },
    {
      code: "BNS §78 / PWDVA §3",
      title: "Coercive control & persistent harassment",
      explanation:
        "Patterns of isolation, emotional blackmail, or repeated unwanted monitoring.",
      categories: ["coercion", "stalking"],
    },
  ],
  abuse: [
    {
      code: "BNS §79 (IPC §509)",
      title: "Word or act insulting modesty",
      explanation:
        "Demeaning, derogatory, or abusive language directed at a woman.",
      categories: ["abuse"],
    },
    {
      code: "BNS §356 (IPC §499/500)",
      title: "Defamation",
      explanation:
        "Statements intended to harm dignity or reputation.",
      categories: ["abuse"],
    },
  ],
};

const ALL_CHANNELS: Record<string, ReportingChannel> = {
  cybercrime: {
    name: "National Cyber Crime Reporting Portal",
    contact: "cybercrime.gov.in",
    purpose: "File formal online complaint (Women/Child section) & attach your SheShield PDF report.",
    url: "https://cybercrime.gov.in",
  },
  helpline1930: {
    name: "National Cyber Crime Helpline",
    contact: "1930",
    purpose: "Immediate cyber-extortion, blackmail, and UPI fraud escalation (24x7).",
    tel: "tel:1930",
  },
  police112: {
    name: "Emergency Police",
    contact: "112",
    purpose: "Immediate dispatch if you face physical danger or in-person threats.",
    tel: "tel:112",
  },
  women181: {
    name: "Women Helpline",
    contact: "181",
    purpose: "24x7 crisis support, legal guidance, and local protection assistance.",
    tel: "tel:181",
  },
  sanchar: {
    name: "Sanchar Saathi (Chakshu)",
    contact: "sancharsaathi.gov.in",
    purpose: "Report harassing or fraudulent phone numbers and WhatsApp/SMS misuse.",
    url: "https://sancharsaathi.gov.in",
  },
};

export function buildLegalPathway(categories: string[]): LegalPathway {
  const uniqueCats = Array.from(new Set(categories.filter(Boolean)));
  const provMap = new Map<string, LegalProvision>();

  for (const cat of uniqueCats) {
    const list = PROVISIONS_BY_CATEGORY[cat] || [];
    for (const p of list) {
      const existing = provMap.get(p.code);
      if (existing) {
        existing.categories = Array.from(new Set([...existing.categories, ...p.categories]));
      } else {
        provMap.set(p.code, { ...p, categories: [...p.categories] });
      }
    }
  }

  const provisions = Array.from(provMap.values());
  const channelKeys: string[] = [];

  if (uniqueCats.includes("threat")) channelKeys.push("police112");
  if (uniqueCats.includes("blackmail") || uniqueCats.includes("coercion")) {
    channelKeys.push("helpline1930", "cybercrime");
  }
  if (uniqueCats.includes("stalking") || uniqueCats.includes("sexual_harassment")) {
    channelKeys.push("cybercrime", "women181");
  }
  if (uniqueCats.length > 0) {
    channelKeys.push("cybercrime", "helpline1930", "women181", "sanchar");
  }

  const dedupChannels = Array.from(new Set(channelKeys)).map((k) => ALL_CHANNELS[k]);

  let complaintSummary = "No specific statutory patterns detected automatically. If you feel unsafe, save your evidence and contact 181 or 1930.";
  if (provisions.length > 0) {
    const codes = provisions.map((p) => p.code).join(", ");
    const catLabels = uniqueCats.map((c) => c.replace(/_/g, " ")).join(", ");
    complaintSummary =
      `Prima facie indicators of ${catLabels}. Potentially applicable Indian provisions: ${codes}. ` +
      `Recommended immediate filing via cybercrime.gov.in or helpline 1930` +
      (uniqueCats.includes("threat") ? " (call 112 immediately if in physical danger)." : ".");
  }

  return {
    provisions,
    channels: dedupChannels,
    complaint_summary: complaintSummary,
  };
}
