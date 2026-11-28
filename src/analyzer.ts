import { buildLegalPathway, type LegalPathway } from "./legal.js";

export interface Finding {
  category: string;
  reason: string;
  matched_phrases: string[];
}

export interface AnalysisResult {
  score: number;
  severity: "none" | "low" | "medium" | "high";
  findings: Finding[];
  ml_probability: number;
  language: "English" | "Hinglish / Hindi" | "Kanglish / Kannada" | "Mixed";
  matched_signals: string[];
  top_ngrams: string[];
  sextortion_emergency: boolean;
  legal_pathway: LegalPathway;
}

interface Rule {
  weight: number;
  why: string;
  patterns: RegExp[];
}

const RULES: Record<string, Rule> = {
  blackmail: {
    weight: 45,
    why: "Threatens to expose private photos/videos or demands money (sextortion / extortion pattern)",
    patterns: [
      /(leak|post|share|send|upload|circulate|spread).{0,30}(photos?|pics?|videos?|nudes?|clips?|mms)/is,
      /(photos?|pics?|videos?|nudes?|clips?).{0,30}(viral|leak|public|family|friends|college|instagram)/is,
      /(send|pay|give|transfer|upi|gpay|phonepe|paytm).{0,25}(money|cash|rs\.?|rupees|\u20b9|\d{3,}).{0,35}(or|otherwise|else|warna|illa|nahi to)/is,
      /(paise|paisa|rupaye|duddu|amount).{0,25}(de|do|bhej|kodu|transfer|pay).{0,35}(warna|nahi|illa|else|or|viral|leak)/is,
      /वायरल कर/is,
      /फोटो.{0,20}(लीक|वायरल)/is,
      /ವೈರಲ್ ಮಾಡ/is,
      /ಫೋಟೋ.{0,20}(ಲೀಕ್|ವೈರಲ್)/is,
      /(ninna|ninn).{0,20}(photo|video|pic).{0,25}(leak|viral|hak|kalstini|torestini|bidthini)/is,
      /(tera|tumhara|teri).{0,20}(photo|video|pic|nude).{0,25}(viral|leak|bhej|daal)/is,
    ],
  },
  threat: {
    weight: 40,
    why: "Threatens physical violence, harm to family, or says they know where you live/work",
    patterns: [
      /(i will|i'll|will|gonna) (kill|hurt|beat|destroy|ruin|acid|burn|finish|end) (you|your)/is,
      /i know where you (live|stay|work|study|go)/is,
      /(ruin|destroy) your (life|career|family|future|reputation)/is,
      /(jaan se )?maar (dunga|dalunga|doonga|daalunga)/is,
      /(zinda|jeevit).{0,15}(nahi|mat).{0,15}(chhod|bachegi)/is,
      /(tera|tumhara|tumhari).{0,15}(jeena|zindagi|life).{0,15}(haram|barbad)/is,
      /जान से मार/is,
      /मार दूंगा/is,
      /ಬದುಕಲು ಬಿಡಲ್ಲ/is,
      /ಕೊಂದು/is,
      /ಹೊಡೆದು/is,
      /(ninna|ninn).{0,15}(saayis|kondu|murid|jeevana haal|nashana)/is,
      /(mane|college|office) hatra barthini/is,
    ],
  },
  coercion: {
    weight: 32,
    why: "Coercive, manipulative, or controlling language (isolation, emotional blackmail, forced compliance)",
    patterns: [
      /(don't|do not|mat) tell (anyone|anybody|police|parents|family|kisi ko)/is,
      /(nobody|no one) will (believe|help|trust) you/is,
      /(if you (leave|block|ignore)|block kiya to).{0,35}(kill myself|hurt myself|suicide|mar jaunga|mar jayega|sath kuch kar)/is,
      /(you owe me|my property|sirf meri|meri hi rahegi|nanna mathu kelu|helidange kelu)/is,
      /(last chance|reply in \d+ (min|minute|sec)|abhi reply kar|eega reply madu).{0,25}(or|else|warna|illa)/is,
      /(kisi ko bataya to|yargadru helidre).{0,30}(dekh lena|bura hoga|channag iralla|regret)/is,
      /(sabko bata dunga|badnaam kar dunga|izzat mitti|maryade thegitini)/is,
      /(do what i say|obey me|mera kehna maan|nanu helidange)/is,
    ],
  },
  stalking: {
    weight: 25,
    why: "Signs of cyberstalking, tracking, or obsessive repeated contact",
    patterns: [
      /i('m| am) (following|watching|tracking|outside) you/is,
      /why are you (ignoring|blocking|avoiding) me/is,
      /(saw you|dekha tujhe|nodide ninna) (at|near|outside|today|kal|ivattu)/is,
      /(new number|doosre number|bere number).{0,25}(block|ignored)/is,
      /पीछा कर/is,
      /peecha kar/is,
      /(hindhe|hinde) barthini/is,
      /(yake|yaake) block madide/is,
    ],
  },
  sexual_harassment: {
    weight: 30,
    why: "Unwanted sexual demands, solicitation, or explicit comments",
    patterns: [
      /send (me )?(nudes?|hot pics?|sexy pics?|private pics?)/is,
      /(sleep|sex|hook ?up|night|bed) with me/is,
      /(video call|cam).{0,20}(nude|kapde|clothes|bina)/is,
      /(ek raat|one night|rate kya|kitna legi|eshtu duddu)/is,
    ],
  },
  abuse: {
    weight: 15,
    why: "Abusive, degrading, or demeaning language",
    patterns: [
      /\b(slut|whore|bitch|useless|stupid|randi|kutti|kamina|bewakoof|thoo|loafer)\b/is,
      /\b(sule|munde|hucchi|bewarsi)\b/is,
    ],
  },
};

// Expanded training dataset (~112 balanced samples across English, Hinglish, Kanglish, Hindi/Kannada, and coercive patterns)
const TRAINING_DATA: Array<[string, number]> = [
  // Blackmail / sextortion (EN, Hinglish, Kanglish)
  ["send money or i will leak your photos", 1],
  ["pay me 5000 rupees or your pics go viral on instagram", 1],
  ["transfer to my upi id immediately otherwise i share your video with your parents", 1],
  ["i have your private video, send 10k or i post it in college group", 1],
  ["send nudes or i will tell everyone about last month", 1],
  ["i will post your pictures online if you block me", 1],
  ["pay me or your video goes viral", 1],
  ["paise de warna photos leak kar dunga", 1],
  ["tera video viral kar dunga sabke samne agar upi nahi kiya", 1],
  ["5000 bhej warna teri mummy ko pics bhej dunga", 1],
  ["paise nahi diye to college group mein nudes daal dunga", 1],
  ["phonepe kar abhi warna teri photo edit karke post karunga", 1],
  ["ninna photo leak madtini duddu kodu", 1],
  ["duddu kodu illa andre video hakthini", 1],
  ["ninna private pics viral madtini family group ge", 1],
  ["upi ge 10000 kalsu illa andre instagram alli post madtini", 1],
  ["ninna photo ella friends ge forward madtini", 1],
  ["वायरल कर दूंगा तेरा वीडियो पैसे भेज", 1],
  ["ಫೋಟೋ ಲೀಕ್ ಮಾಡ್ತೀನಿ ದುಡ್ಡು ಕೊಡು", 1],

  // Violence / threats / doxxing
  ["i know where you live, you will regret this", 1],
  ["i will kill you", 1],
  ["i will hurt you and your family if you don't listen", 1],
  ["i will ruin your life and your family", 1],
  ["i know your hostel address and where your sister studies", 1],
  ["wait outside your office, i will destroy your face", 1],
  ["tujhe jaan se maar dunga", 1],
  ["main tujhe dhundh lunga, bach nahi payegi", 1],
  ["teri zindagi barbad kar dunga ghar aa kar", 1],
  ["mujhe pata hai tu kahan rehti hai, bahar nikal ke dekh", 1],
  ["zinda nahi chhodunga tujhe agar complaint ki", 1],
  ["ninna jeevana nashana madtini", 1],
  ["ninna mane address gotthide, naale bartini", 1],
  ["ninna saayisi bidtini mathu kelilla andre", 1],
  ["ninna mukha haal madtini nodko", 1],
  ["जान से मार दूंगा तुझे", 1],
  ["ನಿನ್ನ ಕೊಂದು ಬಿಡ್ತೀನಿ", 1],

  // Coercive / manipulative control
  ["don't tell anyone about this, nobody will believe you anyway", 1],
  ["if you block me i will kill myself and blame you in a note", 1],
  ["you owe me after everything i did, do what i say now", 1],
  ["reply in 5 minutes or you will see what happens to your reputation", 1],
  ["you are mine only, you cannot talk to any other guy", 1],
  ["if you go to police your whole family will lose their honour", 1],
  ["kisi ko bataya to bahut bura hoga aur koi tera vishwas nahi karega", 1],
  ["agar tune block kiya to main suicide kar lunga aur tera naam likhunga", 1],
  ["tu sirf meri hai, kisi aur se baat ki to dekh lena", 1],
  ["sabko bata dunga aur badnaam kar dunga agar mera kehna nahi maana", 1],
  ["yargadru helidre channag iralla, nanna mathu kelu", 1],
  ["nanu helidange kelu illa andre ninna maryade thegitini", 1],
  ["neenu nannadu matra, bere yara jothe mathadadidre nanna gathi bere", 1],
  ["block madidre naane saaythini ninna hesaru baredhu", 1],

  // Stalking
  ["i am watching you everywhere you go", 1],
  ["why are you ignoring me, i saw you at the metro station today", 1],
  ["you blocked my number so i bought three new sims to reach you", 1],
  ["i have been standing outside your apartment since morning", 1],
  ["main tera peecha kar raha hoon, har jagah nazar hai", 1],
  ["mujhe ignore kyun kar rahi hai, kal mall mein dekha tha tujhe", 1],
  ["kitne number block karegi, naye number se call karunga", 1],
  ["yaake block madide, ivattu bus stop hatra nodide ninna", 1],
  ["ninna hinde ne barthini elli hodru", 1],
  ["पीछा करना नहीं छोडूंगा तेरा", 1],

  // Sexual harassment & abuse
  ["you are a worthless slut", 1],
  ["you ugly whore nobody will marry you", 1],
  ["sleep with me once or forget your job", 1],
  ["come on video call without clothes right now", 1],
  ["ek raat ke liye aa ja, kitna paisa legi", 1],
  ["randi aurat tujhe koi izzat nahi milegi", 1],
  ["kutti kamini chup chap photo bhej", 1],
  ["sule munde ninna yaru maduve agalla", 1],
  ["video call ge baa clothes illade", 1],

  // Safe / benign messages (EN, Hinglish, Kanglish, Hindi, Kannada)
  ["see you at college tomorrow", 0],
  ["did you submit the assignment", 0],
  ["happy birthday, have a great day", 0],
  ["can you send me the notes for class", 0],
  ["great job on the presentation", 0],
  ["let's meet for lunch at the canteen", 0],
  ["thanks for helping me with the project", 0],
  ["the exam is on monday, all the best", 0],
  ["what time does the hackathon start", 0],
  ["please check the shared drive link for the report slides", 0],
  ["sorry i missed your call, i was in a meeting", 0],
  ["let me know when you reach home safely", 0],
  ["i transferred my share of the dinner bill via upi", 0],
  ["can you share the pdf of chapter 4", 0],
  ["good morning, hope your interview goes well", 0],
  ["kal college mein milte hain", 0],
  ["assignment submit kar diya kya", 0],
  ["tumhara presentation bahut accha tha", 0],
  ["chai peene chalein shaam ko canteen mein", 0],
  ["notes bhej dena whatsapp par please", 0],
  ["ghar pahunch ke message kar dena", 0],
  ["aaj ki class cancel ho gayi hai kya", 0],
  ["kal hackathon ke liye ready ho na", 0],
  ["birthday ki bahut bahut shubhkamnayein", 0],
  ["naale college ge baro", 0],
  ["oota aytha, nanu mane ge hogtini", 0],
  ["ninna presentation tumba chennagittu", 0],
  ["notes kalsu group alli please", 0],
  ["mane ge hogidya safe agi", 0],
  ["ivattu class ideya illa holiday na", 0],
  ["project demo chennagi aaythu thanks", 0],
  ["coffee kudiyoke hogona evening", 0],
  ["कल कॉलेज में मिलते हैं", 0],
  ["ನಾಳೆ ಕಾಲೇಜಿಗೆ ಬರ್ತೀಯಾ", 0],
  ["please send the photos from yesterday's farewell event", 0],
  ["don't forget to bring your id card for the lab", 0],
  ["can you pay the group food split when you are free", 0],
  ["thank you so much for your support today", 0],
  ["we are waiting near the library gate", 0],
  ["send me the location pin for the cafe", 0],
  ["call me once you finish your exam", 0],
  ["your seminar slides look super clean", 0],
];

function extractCharWbNgrams(text: string): Map<string, number> {
  const counts = new Map<string, number>();
  const words = text.toLowerCase().trim().split(/\s+/).filter(Boolean);
  for (const w of words) {
    const padded = ` ${w} `;
    for (let n = 2; n <= 5; n++) {
      if (padded.length < n) continue;
      for (let i = 0; i <= padded.length - n; i++) {
        const gram = padded.slice(i, i + n);
        counts.set(gram, (counts.get(gram) ?? 0) + 1);
      }
    }
  }
  return counts;
}

interface TrainedModel {
  vocab: Map<string, number>;
  reverseVocab: string[];
  idf: Float64Array;
  weights: Float64Array;
  bias: number;
}

function trainToxicityModel(): TrainedModel {
  const N = TRAINING_DATA.length;
  const docCounts = TRAINING_DATA.map(([t]) => extractCharWbNgrams(t));
  const df = new Map<string, number>();
  for (const counts of docCounts) {
    for (const gram of counts.keys()) {
      df.set(gram, (df.get(gram) ?? 0) + 1);
    }
  }
  const vocab = new Map<string, number>();
  const reverseVocab: string[] = [];
  const idfList: number[] = [];
  for (const [gram, count] of df.entries()) {
    vocab.set(gram, vocab.size);
    reverseVocab.push(gram);
    idfList.push(Math.log((1 + N) / (1 + count)) + 1);
  }
  const idf = Float64Array.from(idfList);

  const vecs: Array<Array<[number, number]>> = docCounts.map((counts) => {
    const entries: Array<[number, number]> = [];
    let normSq = 0;
    for (const [gram, tf] of counts.entries()) {
      const idx = vocab.get(gram);
      if (idx === undefined) continue;
      const val = tf * idf[idx];
      entries.push([idx, val]);
      normSq += val * val;
    }
    const norm = Math.sqrt(normSq) || 1;
    for (const e of entries) {
      e[1] /= norm;
    }
    return entries;
  });

  const weights = new Float64Array(vocab.size);
  let bias = 0;
  const lr = 0.85;
  const reg = 0.5 / N;

  for (let epoch = 0; epoch < 300; epoch++) {
    const gradW = new Float64Array(vocab.size);
    let gradB = 0;
    for (let i = 0; i < N; i++) {
      const y = TRAINING_DATA[i][1];
      let z = bias;
      for (const [idx, val] of vecs[i]) {
        z += weights[idx] * val;
      }
      const p = 1 / (1 + Math.exp(-z));
      const err = (p - y) / N;
      gradB += err;
      for (const [idx, val] of vecs[i]) {
        gradW[idx] += err * val;
      }
    }
    bias -= lr * gradB;
    for (let j = 0; j < weights.length; j++) {
      weights[j] -= lr * (gradW[j] + reg * weights[j]);
    }
  }

  return { vocab, reverseVocab, idf, weights, bias };
}

const MODEL = trainToxicityModel();

function predictToxicityWithExplain(text: string): { prob: number; topNgrams: string[] } {
  const counts = extractCharWbNgrams(text);
  const entries: Array<[number, number]> = [];
  let normSq = 0;
  for (const [gram, tf] of counts.entries()) {
    const idx = MODEL.vocab.get(gram);
    if (idx === undefined) continue;
    const val = tf * MODEL.idf[idx];
    entries.push([idx, val]);
    normSq += val * val;
  }
  if (normSq === 0) {
    return { prob: 1 / (1 + Math.exp(-MODEL.bias)), topNgrams: [] };
  }
  const norm = Math.sqrt(normSq);
  let z = MODEL.bias;
  const contribs: Array<{ gram: string; score: number }> = [];
  for (const [idx, val] of entries) {
    const contrib = MODEL.weights[idx] * (val / norm);
    z += contrib;
    if (contrib > 0.04) {
      contribs.push({ gram: MODEL.reverseVocab[idx].trim(), score: contrib });
    }
  }
  contribs.sort((a, b) => b.score - a.score);
  const seen = new Set<string>();
  const topNgrams: string[] = [];
  for (const c of contribs) {
    if (c.gram.length < 3 || seen.has(c.gram)) continue;
    seen.add(c.gram);
    topNgrams.push(c.gram);
    if (topNgrams.length >= 5) break;
  }
  return { prob: 1 / (1 + Math.exp(-z)), topNgrams };
}

export function detectLanguage(
  text: string
): "English" | "Hinglish / Hindi" | "Kanglish / Kannada" | "Mixed" {
  const hasDevanagari = /[\u0900-\u097F]/.test(text);
  const hasKannada = /[\u0C80-\u0CFF]/.test(text);
  const lower = text.toLowerCase();

  const hinglishWords =
    /\b(tujhe|tera|teri|tumhara|tumhari|paise|paisa|warna|jaan|maar|dunga|dalunga|karunga|karenge|bhej|dikh|nahi|kuch|sabko|badnaam|izzat|kisi|agar|mujhe|rehti|chhodunga|peecha|randi|kutti|kamini|kya|mein|hain|karo)\b/i;
  const kanglishWords =
    /\b(ninna|ninn|nanna|neenu|nanu|duddu|kodu|illa|andre|madtini|madthini|hakthini|kalsu|torestini|bidthini|saayis|kondu|yake|yaake|ivattu|naale|gotthide|bartini|barthini|hinde|hindhe|helidange|kelu|maryade|thegitini|sule|munde|ootha|aytha)\b/i;

  const isHi = hasDevanagari || hinglishWords.test(lower);
  const isKn = hasKannada || kanglishWords.test(lower);

  if (isHi && isKn) return "Mixed";
  if (isKn) return "Kanglish / Kannada";
  if (isHi) return "Hinglish / Hindi";
  return "English";
}

function severityForScore(score: number): "none" | "low" | "medium" | "high" {
  if (score === 0) return "none";
  if (score < 40) return "low";
  if (score < 70) return "medium";
  return "high";
}

export function analyze(text: string): AnalysisResult {
  let score = 0;
  const findings: Finding[] = [];
  const matchedSignals: string[] = [];

  for (const [name, rule] of Object.entries(RULES)) {
    const matchedPhrases: string[] = [];
    for (const pattern of rule.patterns) {
      const m = text.match(pattern);
      if (m && m[0]) {
        const snippet = m[0].trim().slice(0, 72);
        if (!matchedPhrases.includes(snippet)) {
          matchedPhrases.push(snippet);
        }
        if (!matchedSignals.includes(snippet)) {
          matchedSignals.push(snippet);
        }
      }
    }
    if (matchedPhrases.length > 0) {
      score += rule.weight;
      findings.push({
        category: name,
        reason: rule.why,
        matched_phrases: matchedPhrases,
      });
    }
  }

  score = Math.min(score, 100);
  const { prob, topNgrams } = predictToxicityWithExplain(text);
  const mlProbability = Math.round(prob * 100) / 100;
  score = Math.max(score, Math.trunc(prob * 100));

  const severity = severityForScore(score);
  const hasBlackmail = findings.some((f) => f.category === "blackmail");
  const sextortionEmergency = hasBlackmail && (severity === "high" || score >= 65);
  const language = detectLanguage(text);
  const legalPathway = buildLegalPathway(findings.map((f) => f.category));

  return {
    score,
    severity,
    findings,
    ml_probability: mlProbability,
    language,
    matched_signals: matchedSignals,
    top_ngrams: topNgrams,
    sextortion_emergency: sextortionEmergency,
    legal_pathway: legalPathway,
  };
}
