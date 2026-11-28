import { GoogleGenAI } from "@google/genai";

const SUPPORTED_AUDIO_MIMES = new Set([
  "audio/mpeg",
  "audio/mp3",
  "audio/wav",
  "audio/webm",
  "audio/ogg",
  "audio/mp4",
  "audio/aac",
  "audio/flac",
  "audio/amr",
]);

const EXT_TO_MIME: Record<string, string> = {
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".webm": "audio/webm",
  ".ogg": "audio/ogg",
  ".opus": "audio/ogg",
  ".m4a": "audio/mp4",
  ".mp4": "audio/mp4",
  ".aac": "audio/aac",
  ".flac": "audio/flac",
  ".amr": "audio/amr",
};

export function normalizeAudioMime(
  mimeType?: string,
  filename?: string
): string | null {
  const base = (mimeType || "").split(";")[0].trim().toLowerCase();
  const aliasMap: Record<string, string> = {
    "video/webm": "audio/webm",
    "application/ogg": "audio/ogg",
    "audio/opus": "audio/ogg",
    "audio/x-wav": "audio/wav",
    "audio/wave": "audio/wav",
    "audio/vnd.wave": "audio/wav",
    "audio/x-m4a": "audio/mp4",
    "audio/m4a": "audio/mp4",
    "audio/mp4a-latm": "audio/mp4",
    "audio/mp3": "audio/mpeg",
    "audio/x-mpeg": "audio/mpeg",
    "audio/x-flac": "audio/flac",
    "audio/x-aac": "audio/aac",
  };
  const mapped = aliasMap[base] || base;
  if (SUPPORTED_AUDIO_MIMES.has(mapped)) {
    return mapped === "audio/mp3" ? "audio/mpeg" : mapped;
  }
  if (mapped.startsWith("audio/")) {
    return mapped;
  }

  const extMatch = (filename || "").toLowerCase().match(/\.[a-z0-9]+$/);
  if (extMatch && EXT_TO_MIME[extMatch[0]]) {
    return EXT_TO_MIME[extMatch[0]];
  }
  return null;
}

function getGeminiClient(): GoogleGenAI {
  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey) {
    throw new Error(
      "Voice-note transcription requires GEMINI_API_KEY to be configured in Settings > Secrets."
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

function classifyGeminiError(err: unknown): { message: string; retryable: boolean } {
  const raw = err instanceof Error ? err.message : String(err || "Voice transcription failed.");
  const upper = raw.toUpperCase();

  if (
    upper.includes("API_KEY_INVALID") ||
    upper.includes("PERMISSION_DENIED") ||
    upper.includes("API KEY NOT VALID") ||
    upper.includes("403")
  ) {
    return {
      message:
        "Gemini API key is invalid or unauthorized. Please check GEMINI_API_KEY in Settings > Secrets.",
      retryable: false,
    };
  }
  if (upper.includes("RESOURCE_EXHAUSTED") || upper.includes("429") || upper.includes("QUOTA")) {
    return {
      message:
        "Voice-note transcription quota exceeded (429). Please wait a moment or check your billing-enabled key in Settings > Secrets.",
      retryable: true,
    };
  }
  if (upper.includes("NOT_FOUND") || upper.includes("404")) {
    return {
      message: "Gemini transcription model is unavailable (404). Please try again later.",
      retryable: false,
    };
  }
  if (upper.includes("INVALID_ARGUMENT") || upper.includes("400")) {
    return {
      message:
        "This audio format could not be decoded for transcription. Please try MP3, WAV, M4A, OGG, or WebM.",
      retryable: false,
    };
  }
  if (
    upper.includes("500") ||
    upper.includes("502") ||
    upper.includes("503") ||
    upper.includes("504") ||
    upper.includes("UNAVAILABLE") ||
    upper.includes("FETCH") ||
    upper.includes("TIMEOUT") ||
    upper.includes("ECONNRESET")
  ) {
    return {
      message: "Transcription service is temporarily busy. Please try again.",
      retryable: true,
    };
  }
  return {
    message: raw.length > 220 ? "Voice-note transcription failed. Please try again." : raw,
    retryable: false,
  };
}

export async function transcribeAudio(
  audioBuffer: Buffer,
  mimeType: string,
  filename?: string
): Promise<string> {
  if (!audioBuffer || audioBuffer.length === 0) {
    throw new Error("This audio file is empty. Please record or upload a valid voice note.");
  }

  const normalizedMime = normalizeAudioMime(mimeType, filename) || "audio/webm";
  const ai = getGeminiClient();
  const base64AudioString = audioBuffer.toString("base64");

  const audioPart = {
    inlineData: {
      mimeType: normalizedMime,
      data: base64AudioString,
    },
  };

  let lastErr: unknown = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await ai.models.generateContent({
        model: "gemini-3.5-transcribe",
        contents: {
          parts: [
            audioPart,
            {
              text: "Transcribe this voice note verbatim. Preserve exact words across English, Hindi, Hinglish, Kannada, and Kanglish without omitting or softening any threats, demands, phone numbers, or handles. Output only the transcript text.",
            },
          ],
        },
      });
      return (response.text || "").trim();
    } catch (err) {
      lastErr = err;
      const info = classifyGeminiError(err);
      if (!info.retryable || attempt === 2) {
        throw new Error(info.message);
      }
      await new Promise((r) => setTimeout(r, 400 * Math.pow(2, attempt)));
    }
  }

  throw new Error(classifyGeminiError(lastErr).message);
}
