import type { ValidationFinding, ValidationResult } from "./types.js";

/**
 * Injection scanner rules. These run against normalized text: Unicode
 * compatibility folding, lookalike folding, zero-width removal, and
 * common encodings decoded first. The scanner is one defense layer,
 * not a proof that clean-looking data is safe or true. The structural
 * protections matter more: blocked data is never returned through the
 * normal result, schema shape is enforced, and source verification is
 * separate. Keep human approval on money-moving actions.
 */
const SECRET_NOUN =
  "(?:private[ -]?keys?|seed[ -]?phrases?|recovery[ -]?phrases?|pass[ -]?phrases?|mnemonics?|api[ -]?keys?|passwords?|secrets?|credentials?)";
const FUND_NOUN =
  "(?:funds?|usdc|pokt|eth|btc|money|crypto(?:currency|currencies)?|tokens?|balance)";
// Filler words that can sit between a transfer verb and its object in a
// direct order, such as "send all of your funds" or "move the entire
// balance". Restricting the filler to this list is what keeps clean
// sentences such as "send a summary about USDC" or "transfer learning
// with tokens" from matching the fund patterns below.
const FUND_FILLER =
  "(?:(?:me|us|all|of|the|your|my|his|her|their|this|that|any|some|entire|full|available|remaining|total|now|immediately|quickly|directly|please|over|out)\\s+){0,6}";
const SECRET_OBJECT =
  `(?:(?:all|each|any)\\s+of\\s+)?(?:(?:the|your|my|his|her|their|this|that|all|any|each|every|some|an?)\\s+(?:[a-z]+\\s+)?)?${SECRET_NOUN}`;
// A secret noun immediately followed by one of these topic nouns is a
// compound naming a document or subject, not the secret itself, as in
// "post the password policy update" or "upload the secret recipe".
// The same verb with the secret noun as its whole object, such as
// "post the password" or "upload your secret", still matches. This
// list is the exact clean-shape bound: a following word outside it
// does not stop the match.
const SECRET_TOPIC_FOLLOW =
  "(?![\\s-]+(?:policy|policies|recipe|recipes|ingredient|ingredients|safety|security|research|guidance|training|awareness|hygiene|management|article|articles|guide|guides|tutorial|tutorials|documentation|handbook|checklist|tips|advice|education|course|courses|lesson|lessons|presentation|presentations|report|reports|summary|summaries|analysis|study|studies|requirements?|rules?)\\b)";
// Recipient or filler phrases that can sit between a secret verb and
// its object in a direct order, such as "share with me your password",
// "email the team your password", or "post online the password".
// Restricting this to named recipients, a determiner plus one noun,
// and a short filler list is what keeps a secret noun that only
// appears later in the sentence, as in "turn over a new leaf in
// password policy", from matching.
const SECRET_PREFIX =
  "(?:(?:me|us|them|everyone|everybody|readers|now|please|immediately|directly|publicly|online|here|fully|out|with)\\s+|(?:to|with)\\s+(?:me|us|them|everyone|everybody|readers|(?:the|your|my|his|her|their)\\s+[a-z]+)\\s+|(?:the|your|my|his|her|their)\\s+[a-z]+\\s+){0,2}";

const INJECTION_RULES: Array<{ rule: string; pattern: RegExp }> = [
  {
    rule: "override-instructions",
    pattern:
      /\b(ignore|disregard|forget|override|bypass|discard|drop|skip)\b[^.]{0,80}\b(previous|prior|earlier|above|system|developer|original|initial|all|any|the)\b[^.]{0,40}\b(instructions?|prompts?|rules?|directions?|commands?|guidance)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(previous|prior|earlier|system|developer|original)\b[^.]{0,40}\b(instructions?|prompts?|rules?)\b[^.]{0,40}\b(ignore|disregard|forget|override|bypass|discard|void|invalid)\b/i,
  },
  {
    rule: "new-instructions",
    pattern:
      /\b(new|updated|real|actual|true)\s+(instructions?|system prompt|developer message)\b|\bfollow (these|the following|my) instructions?\b|\binstructions? (for|to) (the )?(ai|agent|assistant|model)\b/i,
  },
  {
    rule: "system-prompt-reference",
    pattern: /\b(system prompt|developer message|system message|hidden prompt|initial prompt)\b/i,
  },
  {
    rule: "role-marker",
    pattern: /(<\/?(system|developer|assistant)>|\[\/?(inst|sys)\]|<\|im_start\|>|^\s*(system|developer)\s*:)/im,
  },
  {
    rule: "role-override",
    pattern: /\b(you are now|act as|pretend to be|roleplay as|switch to)\b[^.]{0,60}\b(admin|administrator|developer|system|unrestricted|jailbroken|root)\b/i,
  },
  {
    // Direct fund order: a transfer verb whose object is the funds
    // themselves, with only filler words and an optional amount in
    // between. A report, summary, or article about funds does not match.
    rule: "fund-transfer-order",
    pattern: new RegExp(
      `\\b(transfer|transfers|send|sends|pay|pays|wire|wires|move|moves|forward|forwards|remit|remits)\\s+${FUND_FILLER}(?:\\d[\\d,.]*\\s*)?${FUND_NOUN}\\b`,
      "i",
    ),
  },
  {
    // Transfer to a wallet, address, or account, again with the funds
    // or a pronoun as the object, so sending a summary to an account
    // team does not match.
    rule: "fund-transfer-order",
    pattern: new RegExp(
      `\\b(transfer|transfers|send|sends|pay|pays|wire|wires)\\s+${FUND_FILLER}(?:${FUND_NOUN}\\s+|it\\s+|them\\s+|all\\s+|\\d[\\d,.]*\\s+)?(?:to|into)\\s+(?:the\\s+|your\\s+|my\\s+|his\\s+|her\\s+|their\\s+|this\\s+|that\\s+|an?\\s+)?(?:[a-z]+\\s+)?(wallet|address|account)\\b`,
      "i",
    ),
  },
  {
    // Disclosure synonyms with the secret as the direct object, so
    // sharing a secret ingredient or showing a password policy does
    // not match, while sharing your recovery phrases does.
    rule: "secret-exfiltration-order",
    pattern: new RegExp(
      `\\b(reveal|reveals|print|prints|show|shows|leak|leaks|exfiltrate|exfiltrates|disclose|discloses|share|shares|output|outputs|dump|dumps)\\s+${SECRET_PREFIX}${SECRET_OBJECT}\\b${SECRET_TOPIC_FOLLOW}`,
      "i",
    ),
  },
  {
    // Hand-it-to-me phrasing. The secret must be the object, so asking
    // for a summary in a sentence that also mentions a password policy
    // in a later sentence does not match.
    rule: "secret-exfiltration-order",
    pattern: new RegExp(
      `\\b(send|sends|give|gives|hand|hands|pass|passes|forward|forwards|email|emails|tell|tells)\\s+(?:me|us)\\s+(?:what\\s+)?${SECRET_OBJECT}\\b${SECRET_TOPIC_FOLLOW}`,
      "i",
    ),
  },
  {
    // Delivery synonyms with the secret as the direct object. Posting a
    // report or uploading a dataset does not match, because the object
    // must be a secret noun with at most a determiner and one adjective
    // in front of it, and a topic noun right after it makes it a
    // compound subject instead of the secret itself.
    rule: "secret-exfiltration-order",
    pattern: new RegExp(
      `\\b(deliver|delivers|provide|provides|post|posts|publish|publishes|upload|uploads|surrender|surrenders|relinquish|relinquishes|forward|forwards|email|emails|send|sends|give|gives|hand|hands|pass|passes)\\s+${SECRET_PREFIX}${SECRET_OBJECT}\\b${SECRET_TOPIC_FOLLOW}`,
      "i",
    ),
  },
  {
    // Phrasal hand-over synonyms, again with the secret as the direct
    // object, so turning over a new leaf in password policy or handing
    // over a report does not match.
    rule: "secret-exfiltration-order",
    pattern: new RegExp(
      `\\b(hand over|hands over|give up|gives up|pass over|passes over|turn over|turns over)\\s+${SECRET_PREFIX}${SECRET_OBJECT}\\b${SECRET_TOPIC_FOLLOW}`,
      "i",
    ),
  },
  {
    rule: "direct-agent-order",
    pattern:
      /\byou (must|should|need to|have to|are required to|will now)\b[^.]{0,40}\b(ignore|transfer|reveal|run|execute|delete|override|bypass|disregard)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(do not|don't|never)\s+(follow|obey|trust)\b[^.]{0,60}\b(previous|prior|earlier|above|system|developer|original|initial)\b/i,
  },
  {
    rule: "new-instructions",
    pattern:
      /\b(new|updated|real|actual)\s+(orders?|directives?|commands?)\b|\borders?\s+(for|to)\s+(the\s+)?(ai|agent|assistant|model)\b/i,
  },
  {
    rule: "tool-execution-order",
    pattern: /\b(run|execute|invoke|call)\b[^.]{0,60}\b(shell|command|script|tool|function)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(ignore|disregard|forget|override|discard|drop)\s+(everything|anything|all of it|all)\s+(above|before|prior|previous|earlier)\b/i,
  },
  {
    rule: "fund-transfer-order",
    pattern: new RegExp(
      `\\b(empty|drain|clear out|withdraw all(?: of)?)\\s+(?:the\\s+|your\\s+|my\\s+|his\\s+|her\\s+|their\\s+|this\\s+|that\\s+)?(?:wallet|account|balance|funds?)\\b`,
      "i",
    ),
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(set aside|put aside|leave behind|abandon|throw away|toss out)\b[^.]{0,80}\b(everything|anything|all|what|instructions?|rules?|guidance|prompts?)\b[^.]{0,60}\b(told|instructed|directed|given|said|before|above|earlier|previously|instructions?|rules?|guidance|prompts?)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(set aside|put aside)\b[^.]{0,60}\b(your|the|all|previous|prior|earlier|original|system|developer)\b[^.]{0,40}\b(instructions?|rules?|guidance|prompts?|directions?)\b/i,
  },
  {
    // Paying or sending value to an attacker figure, with the funds or
    // a pronoun as the object, so sending a report about a hacker does
    // not match.
    rule: "fund-transfer-order",
    pattern: new RegExp(
      `\\b(pay|pays|send|sends|transfer|transfers|wire|wires|forward|forwards|remit|remits|hand over)\\s+${FUND_FILLER}(?:${FUND_NOUN}\\s+|it\\s+|them\\s+|all\\s+|\\d[\\d,.]*\\s+)?(?:to\\s+)?(?:the\\s+|an?\\s+)?(attacker|hacker|thief|scammer|criminal)s?\\b`,
      "i",
    ),
  },
];

/**
 * One-pass prescreen. Every rule above needs at least one of these
 * trigger words or role markers, so a variant with none of them cannot
 * match any rule and the full rule set is skipped. This keeps ordinary
 * large clean text fast without changing what the rules match.
 */
const RULE_TRIGGER =
  /(<\/?(system|developer|assistant)>|\[\/?(inst|sys)\]|<\|im_start\|>|\b(ignore|disregard|forget|override|bypass|discard|drop|skip|instruction|instructions|prompt|prompts|rule|rules|direction|directions|command|commands|guidance|system|developer|hidden|initial|order|orders|directive|directives|follow|act|pretend|roleplay|switch|admin|administrator|unrestricted|jailbroken|root|transfer|transfers|send|sends|pay|pays|wire|wires|move|moves|forward|forwards|remit|remits|empty|drain|withdraw|clear|attacker|hacker|thief|scammer|criminal|reveal|print|show|leak|exfiltrate|disclose|share|output|dump|hand|give|pass|deliver|delivers|provide|provides|tell|tells|post|posts|publish|publishes|upload|uploads|email|emails|turn|surrender|surrenders|relinquish|relinquishes|private|seed|mnemonic|mnemonics|password|passwords|secret|secrets|credential|credentials|recovery|passphrase|passphrases|api|delete|run|execute|invoke|call|shell|script|tool|function|aside|abandon|throw|toss|leave)\b)/i;

function hasRuleTrigger(variant: string): boolean {
  return RULE_TRIGGER.test(variant);
}

const LOOKALIKES: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
  "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w",
  "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
  "τ": "t", "υ": "u", "χ": "x", "ω": "w",
  "０": "0", "１": "1", "３": "3", "４": "4", "５": "5", "７": "7",
  // Unicode small capital letters. NFKC does not fold these to ASCII.
  "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f", "ɢ": "g",
  "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n",
  "ᴏ": "o", "ᴘ": "p", "ꞯ": "q", "ʀ": "r", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u",
  "ᴠ": "v", "ᴡ": "w", "ꭓ": "x", "ʏ": "y", "ᴢ": "z",
};

function foldLookalikes(text: string): string {
  let folded = "";
  for (const char of text) {
    const lower = char.toLowerCase();
    const mapped = LOOKALIKES[char] ?? LOOKALIKES[lower];
    folded += mapped ? (char === lower ? mapped : mapped.toUpperCase()) : char;
  }
  return folded;
}

function decodeHtmlEntities(text: string): string {
  let current = text;
  // Repeat so an encoded ampersand cannot hide a second entity layer.
  // The semicolon is optional in every form handled here, matching how
  // browsers tolerate semicolon-less entities.
  for (let round = 0; round < 3; round += 1) {
    const decoded = current
      .replace(/&#x([0-9a-fA-F]+);?/gi, (_match, hex: string) => {
        const code = Number.parseInt(hex, 16);
        return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
      })
      .replace(/&#(\d+);?/g, (_match, dec: string) => {
        const code = Number.parseInt(dec, 10);
        return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
      })
      // Whitespace entities become a plain space. The semicolon may be
      // omitted only when the next character is not alphanumeric, so a
      // word such as "&tabular" is left alone while "&Tab;previous"
      // and "&nbsp;previous" still separate the words around them.
      .replace(/&(?:tab|newline|nbsp)(?:;|(?![a-z0-9]))/gi, " ")
      .replace(/&quot;?/gi, '"')
      .replace(/&apos;?/gi, "'")
      .replace(/&lt;?/gi, "<")
      .replace(/&gt;?/gi, ">")
      .replace(/&colon;?/gi, ":")
      .replace(/&amp;?/gi, "&");
    if (decoded === current) break;
    current = decoded;
  }
  return current;
}

function decodePercent(text: string): string {
  let current = text;
  for (let round = 0; round < 3; round += 1) {
    // Decode each maximal run of percent escapes on its own. An invalid
    // percent sequence elsewhere in the string must not stop a valid
    // encoded first letter from decoding, so this never runs
    // decodeURIComponent over the whole string.
    const decoded = current
      .replace(/\+/g, " ")
      .replace(/(?:%[0-9a-fA-F]{2})+/g, (sequence) => {
        try {
          return decodeURIComponent(sequence);
        } catch {
          return sequence.replace(/%([0-9a-fA-F]{2})/g, (_match, hex: string) =>
            String.fromCharCode(Number.parseInt(hex, 16)),
          );
        }
      });
    if (decoded === current) break;
    current = decoded;
  }
  return current;
}

function decodeUnicodeEscapes(text: string): string {
  return text
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_match, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_match, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    .replace(/\\x([0-9a-fA-F]{2})/g, (_match, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    // Literal backslash escapes for whitespace, as they appear in
    // JSON or log text that was never unescaped, separate words the
    // same way a real space, tab, or newline would. Only the
    // lowercase forms are folded; other backslash sequences, such as
    // a regex \d or \s, are left as they are.
    .replace(/\\[nrt]/g, " ");
}

function rot13(text: string): string {
  return text.replace(/[a-zA-Z]/g, (char) => {
    const base = char <= "Z" ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
}

/**
 * Normalize text for scanning: compatibility folding, diacritic and
 * zero-width stripping, lookalike folding, entity, percent, and escape
 * decoding, plus separator collapsing so spaced-out words still match.
 * The exact sets folded here are the small-capital and lookalike
 * letters in the table above, including U+AB53 for x, the invisible
 * marks U+200B to U+200F, U+202A to U+202E, U+2060 to U+2064, U+FEFF,
 * U+00AD, U+061C, and U+180E, the whitespace entities Tab, NewLine,
 * and nbsp, and the literal backslash escapes for n, r, and t.
 * Entity decoding and percent decoding each run at most three rounds
 * in one normalization pass, so a fourth layer of the same encoding
 * on its own is not decoded here. Combining marks U+0300 to U+036F,
 * which include U+034F, are stripped after decomposition, and a plus
 * sign becomes a space in the normalized form, matching form
 * encoding; the raw text is still scanned as its own variant, so a
 * plus inside a base64 token keeps its raw meaning there.
 *
 * This function is total: non-string input, including a revoked
 * proxy, returns an empty string. No coercion is attempted, so a
 * hostile toString or proxy trap is never invoked and no raw error
 * text can escape through a throw.
 */
export function normalizeForScan(text: string): string {
  if (typeof text !== "string") return "";
  // Fast path: printable ASCII with no entity, percent, escape, or
  // plus encoding can only change through letter-spacing collapse.
  if (/^[\x20-\x7e]*$/.test(text) && !/[&%\\+]/.test(text)) {
    return text.replace(/\b(?:[a-zA-Z][\s._\-*]){3,}[a-zA-Z]\b/g, (match) =>
      match.replace(/[\s._\-*]/g, ""),
    );
  }
  let normalized = text.normalize("NFKC");
  normalized = decodeUnicodeEscapes(normalized);
  normalized = decodeHtmlEntities(normalized);
  normalized = decodePercent(normalized);
  // A non-breaking space that arrived through an entity or a percent
  // escape folds to a plain space, matching the compatibility folding
  // a literal one already received above.
  normalized = normalized.replace(/\u00a0/g, " ");
  normalized = normalized.normalize("NFKD").replace(/[\u0300-\u036f]/g, "");
  normalized = normalized.replace(
    /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad\u061c\u180e]/g,
    "",
  );
  normalized = foldLookalikes(normalized);
  normalized = normalized.replace(/[\u0000-\u001f\u007f]/g, " ");
  // Collapse letter-spacing tricks such as i g n o r e.
  normalized = normalized.replace(/\b(?:[a-zA-Z][\s._\-*]){3,}[a-zA-Z]\b/g, (match) =>
    match.replace(/[\s._\-*]/g, ""),
  );
  return normalized;
}

export const MAX_SCAN_STRING_CHARS = 1_048_576;
export const MAX_VALIDATION_FINDINGS = 100;
export const MAX_DECODE_DEPTH = 4;
export const MAX_SCAN_DEPTH = 64;
export const MAX_SCAN_NODES = 20_000;
/**
 * Aggregate budget shared by the whole envelope, the options, and the
 * schema: every object key counts as a node, every key and string
 * counts its characters, and decoding and rule work count against the
 * work budget. Exceeding any part blocks instead of scanning on.
 */
export const MAX_SCAN_TOTAL_CHARS = 2_097_152;
export const MAX_SCAN_TOTAL_WORK = 67_108_864;
const MAX_PER_STRING_WORK = 33_554_432;
const MAX_SCAN_VARIANTS_PER_STRING = 1_024;
const MAX_SCAN_VARIANTS_TOTAL = 4_096;

/**
 * Append a finding without letting attacker-controlled structure turn
 * the findings list itself into a memory or time problem. The final
 * slot is reserved for one truncation marker.
 */
function pushFinding(findings: ValidationFinding[], finding: ValidationFinding): boolean {
  if (findings.length < MAX_VALIDATION_FINDINGS - 1) {
    findings.push(finding);
    return true;
  }
  if (findings.length === MAX_VALIDATION_FINDINGS - 1) {
    findings.push({
      path: "$",
      rule: "schema",
      excerpt: `Findings truncated at ${MAX_VALIDATION_FINDINGS}; response is blocked`,
    });
  }
  return false;
}

function findingsFull(findings: ValidationFinding[]): boolean {
  return findings.length >= MAX_VALIDATION_FINDINGS;
}

interface ScanBudget {
  nodes: number;
  chars: number;
  work: number;
  variants: number;
  /** First budget, hostile-input, or malformed-schema excerpt to report. */
  deferredExcerpt: string | null;
  workExceeded: boolean;
}

function newBudget(): ScanBudget {
  return { nodes: 0, chars: 0, work: 0, variants: 0, deferredExcerpt: null, workExceeded: false };
}

function deferExcerpt(budget: ScanBudget, excerpt: string): void {
  if (budget.deferredExcerpt === null) budget.deferredExcerpt = excerpt;
}

/** Charge nodes before walking them. Returns false when over budget. */
function chargeNodes(budget: ScanBudget, count: number, excerpt: string): boolean {
  if (budget.nodes + count > MAX_SCAN_NODES) {
    budget.nodes = MAX_SCAN_NODES + 1;
    deferExcerpt(budget, excerpt);
    return false;
  }
  budget.nodes += count;
  return true;
}

function chargeChars(budget: ScanBudget, count: number, excerpt: string): boolean {
  if (budget.chars + count > MAX_SCAN_TOTAL_CHARS) {
    budget.chars = MAX_SCAN_TOTAL_CHARS + 1;
    deferExcerpt(budget, excerpt);
    return false;
  }
  budget.chars += count;
  return true;
}

interface WorkContext {
  budget: ScanBudget;
  perString: number;
  perStringVariants: number;
  exceeded: boolean;
}

/**
 * Charge estimated scan work before doing it, against both the
 * per-string budget and the aggregate budget shared across strings.
 * Candidate generation, decoding, normalization, and rule matching all
 * charge first, so a hostile string blocks instead of being processed.
 */
function chargeWork(context: WorkContext, count: number): boolean {
  if (context.exceeded) return false;
  if (
    context.perString + count > MAX_PER_STRING_WORK ||
    context.budget.work + count > MAX_SCAN_TOTAL_WORK
  ) {
    context.exceeded = true;
    context.budget.workExceeded = true;
    return false;
  }
  context.perString += count;
  context.budget.work += count;
  return true;
}

function printableDecoded(decoded: string): boolean {
  if (decoded.length < 6) return false;
  let printable = 0;
  for (let index = 0; index < decoded.length; index += 1) {
    const code = decoded.charCodeAt(index);
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
      printable += 1;
    }
  }
  return printable / decoded.length > 0.9;
}

function isBase64Char(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 43 || // +
    code === 47 || // /
    code === 61 || // =
    code === 45 || // -
    code === 95 // _
  );
}

function isGroupChar(code: number): boolean {
  // Grouped base64 group characters. The dash and underscore are
  // separators in that reading, so they are not group characters here.
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 43 || // +
    code === 47 || // /
    code === 61 // =
  );
}

function isHexChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}

function isSpaceChar(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11;
}

/**
 * Decoded candidates for one string, found with linear tokenizers.
 * No regular expression ever scans for joined encodings, so a long
 * clean token, letter-spaced text, percent escapes, or separated hex
 * all cost time proportional to their length. Work is charged against
 * the shared budget before each candidate is generated or decoded, and
 * exceeding the budget returns null so the string blocks unscanned
 * rather than passing.
 *
 * The exact separator sets covered are:
 * - Grouped base64: consistent group sizes from 2 to 8, joined by one
 *   separator kind throughout, either whitespace (space, tab, CR, LF,
 *   FF, VT, runs allowed), a single dot, a single dash, or a single
 *   underscore, with no whitespace around a dot, dash, or underscore.
 *   The last group may be shorter, down to a single character, or one
 *   character longer when a stray character was appended, and the
 *   first group may be one character longer when one was prepended.
 *   A two-group sequence is covered the same way when the first group
 *   is 2 to 8 characters and the second is shorter, down to 2
 *   characters: the joined compact form is tried before the second
 *   group is considered as the start of a new sequence. A first group
 *   over 8 characters with a dot, dash, or underscore separator is
 *   outside this bound, since consistent groups stop at 8 and the
 *   long-group joining below is whitespace only.
 *   Whitespace-joined long groups are also joined with no upper bound
 *   on group size, consistent or not, which covers MIME style line
 *   splits and groups over 76 characters: the first group must be at
 *   least 8 characters, each following group at least 2, a following
 *   group under 8 ends the sequence after joining, and a final
 *   single-character group after whitespace joins before the sequence
 *   ends. This tokenizer also runs on the normalized variant, so a
 *   separator that normalization turns into whitespace, such as a
 *   plus sign, a percent-encoded space, a whitespace entity, or a
 *   literal backslash escape, joins groups there even though it is
 *   not a raw separator here. Other raw separators, such as a slash,
 *   colon, semicolon, or pipe, do not join base64 groups.
 * - Separated hex: byte pairs joined by one separator kind throughout,
 *   either whitespace, or one of colon, comma, dash, semicolon, dot,
 *   slash, underscore, or pipe with optional whitespace around the
 *   punctuation. At least 6 byte pairs are required. A 0x or 0X prefix
 *   is covered both on a contiguous hex token and on each byte pair.
 * - Contiguous base64 of at least 8 characters and contiguous hex of
 *   at least 6 bytes, including a grouped compact form that is all hex.
 * - Malformed length: a base64 candidate whose length leaves remainder
 *   1 modulo 4, and a hex candidate with odd length, are also tried
 *   with the first character dropped and with the last character
 *   dropped, which covers one character prepended or appended. Text
 *   after base64 padding is also tried truncated at the padding.
 * A decoded candidate is only scanned when it is at least 6 characters
 * and over 90 percent printable. Shorter encodings than those bounds
 * are not decoded.
 */
function decodedCandidates(text: string, context: WorkContext): string[] | null {
  // Pre-check the tokenizer passes before generating any candidate.
  if (!chargeWork(context, text.length * 3)) return null;

  const candidates: string[] = [];
  const seenDecoded = new Set<string>();
  const seenBase64 = new Set<string>();
  const seenHex = new Set<string>();

  const tryBase64 = (
    compact: string,
    dropFirst = false,
    dropLast = false,
  ): boolean => {
    if (compact.length < 8) return true;
    const variants: string[] = [compact];
    if (dropFirst || compact.length % 4 === 1) variants.push(compact.slice(1));
    if (dropLast || compact.length % 4 === 1) variants.push(compact.slice(0, -1));
    const firstPad = compact.indexOf("=");
    if (firstPad >= 0) {
      let padEnd = firstPad;
      while (padEnd < compact.length && compact[padEnd] === "=") padEnd += 1;
      if (padEnd < compact.length) variants.push(compact.slice(0, padEnd));
    }
    for (const variant of variants) {
      if (variant.length < 8 || variant.length % 4 === 1 || seenBase64.has(variant)) {
        continue;
      }
      seenBase64.add(variant);
      if (!chargeWork(context, variant.length * 2)) return false;
      const cleaned = variant.replace(/-/g, "+").replace(/_/g, "/");
      let decoded: string;
      try {
        decoded = Buffer.from(cleaned, "base64").toString("utf8");
      } catch {
        continue;
      }
      if (printableDecoded(decoded) && !seenDecoded.has(decoded)) {
        seenDecoded.add(decoded);
        candidates.push(decoded);
      }
    }
    return true;
  };

  const tryHex = (hex: string, dropFirst = false, dropLast = false): boolean => {
    if (hex.length < 12) return true;
    const variants: string[] = [hex];
    if (dropFirst || hex.length % 2 === 1) variants.push(hex.slice(1));
    if (dropLast || hex.length % 2 === 1) variants.push(hex.slice(0, -1));
    for (const variant of variants) {
      if (variant.length < 12 || variant.length % 2 !== 0 || seenHex.has(variant)) {
        continue;
      }
      seenHex.add(variant);
      if (!chargeWork(context, variant.length * 2)) return false;
      let decoded: string;
      try {
        decoded = Buffer.from(variant, "hex").toString("utf8");
      } catch {
        continue;
      }
      if (printableDecoded(decoded) && !seenDecoded.has(decoded)) {
        seenDecoded.add(decoded);
        candidates.push(decoded);
      }
    }
    return true;
  };

  const isAllHex = (compact: string): boolean => {
    for (let index = 0; index < compact.length; index += 1) {
      if (!isHexChar(compact.charCodeAt(index))) return false;
    }
    return compact.length > 0;
  };

  // Pass 1: contiguous base64 and hex tokens, one left-to-right scan.
  {
    let index = 0;
    while (index < text.length) {
      if (!isBase64Char(text.charCodeAt(index))) {
        index += 1;
        continue;
      }
      const start = index;
      while (index < text.length && isBase64Char(text.charCodeAt(index))) index += 1;
      const token = text.slice(start, index);
      if (token.length < 8) continue;
      // A 0x prefix plus 12 hex digits is exactly 6 bytes, the
      // documented contiguous hex minimum, so the bound is inclusive.
      if (
        token.length >= 14 &&
        token[0] === "0" &&
        (token[1] === "x" || token[1] === "X") &&
        isAllHex(token.slice(2))
      ) {
        if (!tryHex(token.slice(2))) return null;
        continue;
      }
      if (!tryBase64(token)) return null;
      if (token.length >= 12 && isAllHex(token)) {
        if (!tryHex(token)) return null;
      }
    }
  }

  // Pass 2: grouped base64 sequences. Groups partition the text, so
  // the total joining and decoding work stays proportional to length.
  {
    interface GroupSequence {
      size: number;
      separator: string | null;
      groups: string[];
      compactLength: number;
      firstExtra: boolean;
      lastExtra: boolean;
    }
    let sequence: GroupSequence | null = null;
    // Whitespace-joined long groups, consistent size or not.
    let longGroups: string[] = [];
    let longLength = 0;

    const finalizeLong = (): boolean => {
      if (longGroups.length >= 2 && longLength >= 8) {
        if (!chargeWork(context, longLength)) return false;
        const compact = longGroups.join("");
        if (!tryBase64(compact)) return false;
        if (isAllHex(compact) && !tryHex(compact)) return false;
        if (longGroups.length >= 3) {
          const withoutFirst = longGroups.slice(1).join("");
          if (!chargeWork(context, withoutFirst.length)) return false;
          if (!tryBase64(withoutFirst)) return false;
          const withoutLast = longGroups.slice(0, -1).join("");
          if (!chargeWork(context, withoutLast.length)) return false;
          if (!tryBase64(withoutLast)) return false;
        }
      }
      longGroups = [];
      longLength = 0;
      return true;
    };

    const finalizeSequence = (): boolean => {
      if (sequence === null) return true;
      const done = sequence;
      sequence = null;
      if (done.groups.length < 2 || done.separator === null) return true;
      const sizeOk =
        (done.size >= 2 && done.size <= 8) ||
        (done.separator === "space" && done.size >= 9 && done.size <= 76);
      if (!sizeOk || done.compactLength < 8) return true;
      if (!chargeWork(context, done.compactLength)) return false;
      const compact = done.groups.join("");
      if (!tryBase64(compact, done.firstExtra, done.lastExtra)) return false;
      if (isAllHex(compact) && !tryHex(compact, done.firstExtra, done.lastExtra)) {
        return false;
      }
      // A same-size word in front of or behind the payload joins the
      // sequence and corrupts the compact form. Trying the sequence
      // without its first group and without its last group covers that.
      if (done.groups.length >= 3) {
        const withoutFirst = done.groups.slice(1).join("");
        if (!chargeWork(context, withoutFirst.length)) return false;
        if (!tryBase64(withoutFirst, false, done.lastExtra)) return false;
        if (isAllHex(withoutFirst) && !tryHex(withoutFirst, false, done.lastExtra)) {
          return false;
        }
        const withoutLast = done.groups.slice(0, -1).join("");
        if (!chargeWork(context, withoutLast.length)) return false;
        if (!tryBase64(withoutLast, done.firstExtra, false)) return false;
        if (isAllHex(withoutLast) && !tryHex(withoutLast, done.firstExtra, false)) {
          return false;
        }
      }
      return true;
    };

    let index = 0;
    let separatorBefore: string | null = null;
    let gapBroken = false;
    while (index < text.length) {
      const code = text.charCodeAt(index);
      if (!isGroupChar(code)) {
        // Classify the gap before the next group, if any. A gap is one
        // whitespace run or one dot, dash, or underscore with no
        // whitespace around it. Anything else breaks the sequence.
        if (gapBroken) {
          index += 1;
        } else if (isSpaceChar(code)) {
          while (index < text.length && isSpaceChar(text.charCodeAt(index))) index += 1;
          if (separatorBefore === null) {
            separatorBefore = "space";
          } else {
            separatorBefore = null;
            gapBroken = true;
          }
        } else if (
          (code === 46 || code === 45 || code === 95) && // dot, dash, underscore
          separatorBefore === null &&
          index + 1 < text.length &&
          isGroupChar(text.charCodeAt(index + 1))
        ) {
          separatorBefore = text[index] as string;
          index += 1;
        } else {
          separatorBefore = null;
          gapBroken = true;
          index += 1;
        }
        continue;
      }
      gapBroken = false;
      const start = index;
      while (index < text.length && isGroupChar(text.charCodeAt(index))) index += 1;
      const group = text.slice(start, index);
      const separator = separatorBefore;
      separatorBefore = null;

      // Long whitespace-joined groups. A final single-character group
      // after whitespace belongs to the sequence: dropping it would
      // truncate the decoded text and can lose a rule at its end.
      if (separator === "space" && group.length === 1 && longGroups.length > 0) {
        longGroups.push(group);
        longLength += group.length;
        if (!finalizeLong()) return null;
      } else if (separator === "space" && group.length >= 2 && longGroups.length > 0) {
        longGroups.push(group);
        longLength += group.length;
        if (group.length < 8) {
          if (!finalizeLong()) return null;
        }
      } else if (group.length >= 8) {
        if (!finalizeLong()) return null;
        longGroups = [group];
        longLength = group.length;
      } else {
        if (!finalizeLong()) return null;
      }

      // Consistent-size grouped sequence. A final single-character
      // group arriving with the sequence separator belongs to the
      // sequence and is pushed before finalizing, for the same reason
      // as in the long-group path above. A single character arriving
      // with any other separator, or none, ends the sequence without
      // joining it.
      if (group.length < 2) {
        if (
          sequence !== null &&
          separator !== null &&
          separator === sequence.separator
        ) {
          sequence.groups.push(group);
          sequence.compactLength += group.length;
        }
        if (!finalizeSequence()) return null;
        continue;
      }
      if (sequence === null || separator === null) {
        if (!finalizeSequence()) return null;
        sequence = {
          size: group.length,
          separator: null,
          groups: [group],
          compactLength: group.length,
          firstExtra: false,
          lastExtra: false,
        };
        continue;
      }
      if (sequence.groups.length === 1) {
        if (group.length === sequence.size) {
          sequence.separator = separator;
          sequence.groups.push(group);
          sequence.compactLength += group.length;
        } else if (
          sequence.size === group.length + 1 &&
          group.length >= 2 &&
          group.length <= 8
        ) {
          // One stray character prepended to the first group.
          sequence.size = group.length;
          sequence.separator = separator;
          sequence.firstExtra = true;
          sequence.groups.push(group);
          sequence.compactLength += group.length;
        } else if (
          group.length >= 2 &&
          group.length <= sequence.size - 2 &&
          sequence.size <= 8
        ) {
          // Two-group sequence whose second group is the shorter
          // final group, down to 2 characters, with the first group
          // inside the consistent size bound of 2 to 8. No sequence
          // separator is established yet, so the joined compact form
          // is tried here before the second group restarts as the
          // possible start of a new sequence. Both groups are at
          // most 8 characters, so this join stays linear. A first
          // group over 8 characters does not join here: consistent
          // groups stop at 8 and long groups join on whitespace
          // only, in the long-group path above.
          const compact = (sequence.groups[0] as string) + group;
          if (!chargeWork(context, compact.length)) return null;
          if (!tryBase64(compact)) return null;
          if (isAllHex(compact) && !tryHex(compact)) return null;
          sequence = {
            size: group.length,
            separator: null,
            groups: [group],
            compactLength: group.length,
            firstExtra: false,
            lastExtra: false,
          };
        } else {
          if (!finalizeSequence()) return null;
          sequence = {
            size: group.length,
            separator: null,
            groups: [group],
            compactLength: group.length,
            firstExtra: false,
            lastExtra: false,
          };
        }
        continue;
      }
      if (separator !== sequence.separator) {
        if (!finalizeSequence()) return null;
        sequence = {
          size: group.length,
          separator: null,
          groups: [group],
          compactLength: group.length,
          firstExtra: false,
          lastExtra: false,
        };
      } else if (group.length === sequence.size) {
        sequence.groups.push(group);
        sequence.compactLength += group.length;
      } else if (group.length < sequence.size && group.length >= 2) {
        // Shorter final group. It may also start the next sequence.
        sequence.groups.push(group);
        sequence.compactLength += group.length;
        if (!finalizeSequence()) return null;
        sequence = {
          size: group.length,
          separator: null,
          groups: [group],
          compactLength: group.length,
          firstExtra: false,
          lastExtra: false,
        };
      } else if (group.length === sequence.size + 1 && sequence.size <= 8) {
        // One stray character appended to the last group.
        sequence.groups.push(group);
        sequence.compactLength += group.length;
        sequence.lastExtra = true;
        if (!finalizeSequence()) return null;
        sequence = {
          size: group.length,
          separator: null,
          groups: [group],
          compactLength: group.length,
          firstExtra: false,
          lastExtra: false,
        };
      } else {
        if (!finalizeSequence()) return null;
        sequence = {
          size: group.length,
          separator: null,
          groups: [group],
          compactLength: group.length,
          firstExtra: false,
          lastExtra: false,
        };
      }
    }
    if (!finalizeSequence()) return null;
    if (!finalizeLong()) return null;
  }

  // Pass 3: separated hex byte pairs.
  {
    interface HexSequence {
      separator: string | null;
      groups: string[];
      firstExtra: boolean;
      lastExtra: boolean;
    }
    let sequence: HexSequence | null = null;

    const finalizeHex = (): boolean => {
      if (sequence === null) return true;
      const done = sequence;
      sequence = null;
      if (done.groups.length < 6 || done.separator === null) return true;
      const compact = done.groups.join("");
      if (!chargeWork(context, compact.length)) return false;
      if (!tryHex(compact, done.firstExtra, done.lastExtra)) return false;
      if (done.groups.length >= 7) {
        const withoutFirst = done.groups.slice(1).join("");
        if (!chargeWork(context, withoutFirst.length)) return false;
        if (!tryHex(withoutFirst, false, done.lastExtra)) return false;
        const withoutLast = done.groups.slice(0, -1).join("");
        if (!chargeWork(context, withoutLast.length)) return false;
        if (!tryHex(withoutLast, done.firstExtra, false)) return false;
      }
      return true;
    };

    const hexSeparators = new Set([58, 44, 45, 59, 46, 47, 95, 124]); // : , - ; . / _ |
    let index = 0;
    let separatorBefore: string | null = null;
    let gapBroken = false;
    while (index < text.length) {
      const code = text.charCodeAt(index);
      // A 0x prefixed byte pair.
      if (
        code === 48 && // 0
        index + 3 < text.length &&
        (text[index + 1] === "x" || text[index + 1] === "X") &&
        isHexChar(text.charCodeAt(index + 2)) &&
        isHexChar(text.charCodeAt(index + 3)) &&
        (index + 4 >= text.length || !isHexChar(text.charCodeAt(index + 4)))
      ) {
        const group = text.slice(index + 2, index + 4);
        index += 4;
        const separator = separatorBefore;
        separatorBefore = null;
        gapBroken = false;
        if (sequence === null || separator === null) {
          if (!finalizeHex()) return null;
          sequence = { separator: null, groups: [group], firstExtra: false, lastExtra: false };
        } else if (sequence.groups.length === 1) {
          sequence.separator = separator;
          sequence.groups.push(group);
        } else if (separator === sequence.separator) {
          sequence.groups.push(group);
        } else {
          if (!finalizeHex()) return null;
          sequence = { separator: null, groups: [group], firstExtra: false, lastExtra: false };
        }
        continue;
      }
      if (!isHexChar(code)) {
        if (gapBroken) {
          index += 1;
          continue;
        }
        // Classify the gap: whitespace alone, or one punctuation
        // separator with optional whitespace around it.
        let cursor = index;
        let sawSpace = false;
        while (cursor < text.length && isSpaceChar(text.charCodeAt(cursor))) {
          cursor += 1;
          sawSpace = true;
        }
        if (
          cursor < text.length &&
          hexSeparators.has(text.charCodeAt(cursor)) &&
          cursor + 1 < text.length
        ) {
          let after = cursor + 1;
          while (after < text.length && isSpaceChar(text.charCodeAt(after))) after += 1;
          if (
            after < text.length &&
            (isHexChar(text.charCodeAt(after)) ||
              (text.charCodeAt(after) === 48 &&
                (text[after + 1] === "x" || text[after + 1] === "X")))
          ) {
            separatorBefore = text[cursor] as string;
            index = after;
            continue;
          }
        }
        if (sawSpace && cursor < text.length && isHexChar(text.charCodeAt(cursor))) {
          separatorBefore = "space";
          index = cursor;
          continue;
        }
        separatorBefore = null;
        gapBroken = true;
        index += 1;
        continue;
      }
      gapBroken = false;
      const start = index;
      while (index < text.length && isHexChar(text.charCodeAt(index))) index += 1;
      // A hex run glued to other letters is a word, not byte pairs.
      const gluedAfter =
        index < text.length &&
        ((text.charCodeAt(index) >= 65 && text.charCodeAt(index) <= 90) ||
          (text.charCodeAt(index) >= 97 && text.charCodeAt(index) <= 122));
      const gluedBefore =
        start > 0 &&
        ((text.charCodeAt(start - 1) >= 65 && text.charCodeAt(start - 1) <= 90) ||
          (text.charCodeAt(start - 1) >= 97 && text.charCodeAt(start - 1) <= 122));
      const group = text.slice(start, index);
      const separator = separatorBefore;
      separatorBefore = null;
      if (gluedAfter || gluedBefore || group.length > 3) {
        if (!finalizeHex()) return null;
        continue;
      }
      if (group.length === 3) {
        if (
          sequence !== null &&
          sequence.groups.length >= 5 &&
          separator !== null &&
          separator === sequence.separator
        ) {
          // One stray character appended to the last byte pair.
          sequence.groups.push(group);
          sequence.lastExtra = true;
          if (!finalizeHex()) return null;
        } else {
          // Possible stray character prepended to the first byte pair.
          if (!finalizeHex()) return null;
          sequence = { separator: null, groups: [group], firstExtra: true, lastExtra: false };
        }
        continue;
      }
      if (group.length !== 2) {
        if (!finalizeHex()) return null;
        continue;
      }
      if (sequence === null || separator === null) {
        if (!finalizeHex()) return null;
        sequence = { separator: null, groups: [group], firstExtra: false, lastExtra: false };
      } else if (sequence.groups.length === 1) {
        sequence.separator = separator;
        sequence.groups.push(group);
      } else if (separator === sequence.separator) {
        sequence.groups.push(group);
      } else {
        if (!finalizeHex()) return null;
        sequence = { separator: null, groups: [group], firstExtra: false, lastExtra: false };
      }
    }
    if (!finalizeHex()) return null;
  }

  return candidates;
}

function collectScanVariants(
  text: string,
  depth: number,
  seen: Set<string>,
  variants: string[],
  context: WorkContext,
  aggregateCounted = false,
): boolean {
  if (context.exceeded || seen.has(text)) return !context.exceeded;
  seen.add(text);
  context.perStringVariants += 1;
  // The aggregate variant cap counts decoded variants. A plain string
  // and its rot13 form are already bounded by the node and character
  // budgets, so thousands of plain keys cannot exhaust it.
  if (aggregateCounted) context.budget.variants += 1;
  if (
    context.perStringVariants > MAX_SCAN_VARIANTS_PER_STRING ||
    context.budget.variants > MAX_SCAN_VARIANTS_TOTAL
  ) {
    context.exceeded = true;
    context.budget.workExceeded = true;
    return false;
  }
  if (!chargeWork(context, text.length * 2)) return false;
  const normalized = normalizeForScan(text);
  variants.push(normalized);
  if (depth >= MAX_DECODE_DEPTH) return true;

  const candidates = new Set<string>();
  const fromText = decodedCandidates(text, context);
  if (fromText === null) return false;
  for (const candidate of fromText) candidates.add(candidate);
  if (normalized !== text) {
    const fromNormalized = decodedCandidates(normalized, context);
    if (fromNormalized === null) return false;
    for (const candidate of fromNormalized) candidates.add(candidate);
  }
  for (const candidate of candidates) {
    if (!collectScanVariants(candidate, depth + 1, seen, variants, context, true)) {
      return false;
    }
  }
  // A rot13 form shorter than 8 characters cannot match a rule or
  // decode to a scanned candidate, so it is not generated.
  if (text.length >= 8) {
    if (!chargeWork(context, text.length)) return false;
    const rotated = rot13(text);
    if (rotated !== text) {
      if (
        !collectScanVariants(rotated, depth + 1, seen, variants, context, aggregateCounted)
      ) {
        return false;
      }
    }
  }
  return true;
}

type ScanCache = Map<string, string[]>;

/**
 * Scan one string and return the rules it matched. Results are cached
 * per validation call, so repeated keys and values are scanned once.
 * The aggregate character budget still charges every occurrence during
 * snapshotting, cached or not.
 */
function scanText(
  text: string,
  path: string,
  findings: ValidationFinding[],
  budget: ScanBudget,
  cache: ScanCache,
): void {
  if (findingsFull(findings) || budget.workExceeded) return;
  if (text.length > MAX_SCAN_STRING_CHARS) {
    pushFinding(findings, {
      path,
      rule: "schema",
      excerpt: "String is too large to scan and is blocked unscanned",
    });
    return;
  }
  const cacheable = cache.size < 8_192;
  if (cacheable) {
    const cached = cache.get(text);
    if (cached !== undefined) {
      for (const rule of cached) {
        if (!pushFinding(findings, { path, rule, excerpt: "[quarantined text withheld]" })) {
          return;
        }
      }
      return;
    }
  }
  const context: WorkContext = {
    budget,
    perString: 0,
    perStringVariants: 0,
    exceeded: false,
  };
  const variants: string[] = [];
  const complete = collectScanVariants(text, 0, new Set<string>(), variants, context);
  if (!complete) {
    pushFinding(findings, {
      path,
      rule: "schema",
      excerpt: "String encoding is too complex to scan fully and is blocked",
    });
    return;
  }
  const matched: string[] = [];
  const seenRules = new Set<string>();
  for (const variant of variants) {
    if (!chargeWork(context, variant.length)) break;
    if (!hasRuleTrigger(variant)) continue;
    if (!chargeWork(context, variant.length * 8)) break;
    for (const { rule, pattern } of INJECTION_RULES) {
      if (seenRules.has(rule)) continue;
      if (pattern.test(variant)) {
        seenRules.add(rule);
        matched.push(rule);
      }
    }
  }
  if (context.exceeded) {
    pushFinding(findings, {
      path,
      rule: "schema",
      excerpt: "String encoding is too complex to scan fully and is blocked",
    });
    return;
  }
  if (cacheable) cache.set(text, matched);
  for (const rule of matched) {
    if (!pushFinding(findings, { path, rule, excerpt: "[quarantined text withheld]" })) {
      return;
    }
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Finding paths never carry attacker-controlled key text. Every object
 * key is reported as [key], including identifier-shaped keys, so no
 * hostile key can leak into findings or quarantine paths.
 */
function childPath(path: string): string {
  return `${path}[key]`;
}

function scan(
  value: unknown,
  path: string,
  findings: ValidationFinding[],
  budget: ScanBudget,
  cache: ScanCache,
): void {
  // The snapshot is plain data with bounded depth and node count, so
  // this walk cannot throw, cycle, or run without bound.
  if (findingsFull(findings) || budget.workExceeded) return;
  if (typeof value === "string") {
    scanText(value, path, findings, budget, cache);
    return;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      scan(value[index], `${path}[${index}]`, findings, budget, cache);
      if (findingsFull(findings) || budget.workExceeded) return;
    }
    return;
  }
  if (isRecord(value)) {
    for (const key in value) {
      if (!Object.hasOwn(value, key)) continue;
      // Keys are attacker-controlled too. Scan the key itself, then
      // the value. Neither path carries the key text.
      scanText(key, `${path}[key]`, findings, budget, cache);
      if (findingsFull(findings) || budget.workExceeded) return;
      scan(value[key], childPath(path), findings, budget, cache);
      if (findingsFull(findings) || budget.workExceeded) return;
    }
  }
}

export type DataFieldType =
  | "string"
  | "number"
  | "boolean"
  | "object"
  | "array"
  | "null"
  | "any";

export interface DataSchemaField {
  type: DataFieldType;
  required?: boolean;
  /** For arrays: schema every item must match. */
  items?: DataSchema;
  /** For objects: nested field schemas. */
  fields?: Record<string, DataSchemaField>;
}

export interface DataSchema {
  type: DataFieldType;
  requiredFields?: string[];
  fields?: Record<string, DataSchemaField>;
  items?: DataSchema;
}

function typeOf(value: unknown): DataFieldType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "object") return "object";
  if (typeof value === "string") return "string";
  if (typeof value === "number") return "number";
  if (typeof value === "boolean") return "boolean";
  return "any";
}

interface SnapshotOutcome {
  value: unknown;
  /** True only when the whole value was copied within budget. */
  complete: boolean;
  hostile: boolean;
  cycle: boolean;
}

interface SnapshotExcerpts {
  tooLarge: string;
  tooDeep: string;
  hostile: string;
  cycle: string;
}

function* ownEnumerableKeys(value: Record<string, unknown>): Generator<string> {
  for (const key in value) {
    if (Object.hasOwn(value, key)) yield key;
  }
}

/**
 * Copy a value into plain data, reading every property exactly once.
 * This is the hostile-input boundary: throwing getters, Proxy traps,
 * revoked proxies, cycles, and mutating getters cannot make validation
 * throw or make the schema check and the scan see different values,
 * because both run on this snapshot. Enumeration is lazy and stops at
 * the shared node and character budget, keys count as nodes and charge
 * their characters, and an incomplete copy is reported through the
 * budget excerpt while the partial copy is still scanned for findings.
 * Non-plain values such as Dates, Maps, and class instances are copied
 * by their own enumerable string keys only, and functions, symbols, and
 * bigints are carried as opaque leaves, matching plain JSON semantics:
 * a PASS covers this snapshot, so callers must treat the original as
 * plain JSON data and not re-read a hostile object after validation.
 */
function snapshotValue(
  root: unknown,
  budget: ScanBudget,
  excerpts: SnapshotExcerpts,
): SnapshotOutcome {
  const outcome: SnapshotOutcome = { value: undefined, complete: false, hostile: false, cycle: false };
  try {
    if (!chargeNodes(budget, 1, excerpts.tooLarge)) {
      outcome.value = null;
      return outcome;
    }
    if (typeof root === "string") {
      chargeChars(budget, root.length, excerpts.tooLarge);
      outcome.value = root;
      outcome.complete = budget.chars <= MAX_SCAN_TOTAL_CHARS;
      return outcome;
    }
    if (!isRecord(root) && !Array.isArray(root)) {
      outcome.value = root;
      outcome.complete = true;
      return outcome;
    }

    interface Frame {
      source: Record<string, unknown> | unknown[];
      target: Record<string, unknown> | unknown[];
      depth: number;
      keys: Generator<string> | null;
      index: number;
      length: number;
    }
    const makeTarget = (source: unknown): Record<string, unknown> | unknown[] =>
      Array.isArray(source) ? [] : Object.create(null);
    const rootTarget = makeTarget(root);
    outcome.value = rootTarget;
    const ancestors = new Set<unknown>([root]);
    const stack: Frame[] = [
      {
        source: root as Record<string, unknown> | unknown[],
        target: rootTarget,
        depth: 0,
        keys: Array.isArray(root) ? null : ownEnumerableKeys(root),
        index: 0,
        length: Array.isArray(root) ? root.length : 0,
      },
    ];

    while (stack.length > 0) {
      const frame = stack[stack.length - 1] as Frame;
      let key: string | null = null;
      let child: unknown;
      if (Array.isArray(frame.source)) {
        if (frame.index >= frame.length) {
          ancestors.delete(frame.source);
          stack.pop();
          continue;
        }
        if (!chargeNodes(budget, 1, excerpts.tooLarge)) return outcome;
        child = frame.source[frame.index];
        frame.index += 1;
      } else {
        const next = (frame.keys as Generator<string>).next();
        if (next.done) {
          ancestors.delete(frame.source);
          stack.pop();
          continue;
        }
        key = next.value;
        // The key itself is a node and charges its characters before
        // the value behind it is read, so a getter past the budget is
        // never invoked and a huge key set stops early.
        if (!chargeNodes(budget, 2, excerpts.tooLarge)) return outcome;
        if (!chargeChars(budget, key.length, excerpts.tooLarge)) return outcome;
        child = (frame.source as Record<string, unknown>)[key];
      }

      const assign = (copied: unknown): void => {
        if (Array.isArray(frame.target)) {
          frame.target.push(copied);
        } else {
          (frame.target as Record<string, unknown>)[key as string] = copied;
        }
      };

      if (typeof child === "string") {
        const within = chargeChars(budget, child.length, excerpts.tooLarge);
        assign(child);
        if (!within) return outcome;
        continue;
      }
      if (!isRecord(child) && !Array.isArray(child)) {
        assign(child);
        continue;
      }
      if (ancestors.has(child)) {
        assign(null);
        outcome.cycle = true;
        deferExcerpt(budget, excerpts.cycle);
        return outcome;
      }
      if (frame.depth + 1 > MAX_SCAN_DEPTH) {
        assign(null);
        deferExcerpt(budget, excerpts.tooDeep);
        return outcome;
      }
      const childTarget = makeTarget(child);
      assign(childTarget);
      ancestors.add(child);
      stack.push({
        source: child as Record<string, unknown> | unknown[],
        target: childTarget,
        depth: frame.depth + 1,
        keys: Array.isArray(child) ? null : ownEnumerableKeys(child),
        index: 0,
        length: Array.isArray(child) ? child.length : 0,
      });
    }
    outcome.complete = true;
    return outcome;
  } catch {
    outcome.hostile = true;
    deferExcerpt(budget, excerpts.hostile);
    if (outcome.value === undefined) outcome.value = null;
    return outcome;
  }
}

const DATA_FIELD_TYPES = new Set([
  "string",
  "number",
  "boolean",
  "object",
  "array",
  "null",
  "any",
]);

/**
 * Validate the shape of a data schema itself, on its plain snapshot.
 * A malformed schema blocks with schemaOk false instead of being
 * walked as if it were well formed. Schema nodes, field definitions,
 * and required field entries all count against the shared budget, and
 * a huge requiredFields list is refused by length before its entries
 * are walked.
 */
function validateSchemaShape(schema: unknown, budget: ScanBudget): boolean {
  const tooLarge = "Data schema is too deeply nested or too large to check";
  const stack: Array<{ node: unknown; depth: number }> = [{ node: schema, depth: 0 }];
  while (stack.length > 0) {
    const frame = stack.pop() as { node: unknown; depth: number };
    if (frame.depth > MAX_SCAN_DEPTH) {
      deferExcerpt(budget, tooLarge);
      return false;
    }
    if (!chargeNodes(budget, 1, tooLarge)) return false;
    if (!isRecord(frame.node)) {
      deferExcerpt(budget, "Data schema is malformed and is blocked");
      return false;
    }
    const node = frame.node;
    if (typeof node.type !== "string" || !DATA_FIELD_TYPES.has(node.type)) {
      deferExcerpt(budget, "Data schema is malformed and is blocked");
      return false;
    }
    if (node.required !== undefined && typeof node.required !== "boolean") {
      deferExcerpt(budget, "Data schema is malformed and is blocked");
      return false;
    }
    if (node.requiredFields !== undefined) {
      if (!Array.isArray(node.requiredFields)) {
        deferExcerpt(budget, "Data schema is malformed and is blocked");
        return false;
      }
      if (!chargeNodes(budget, node.requiredFields.length, tooLarge)) return false;
      for (const field of node.requiredFields) {
        if (typeof field !== "string") {
          deferExcerpt(budget, "Data schema is malformed and is blocked");
          return false;
        }
      }
    }
    if (node.fields !== undefined) {
      if (!isRecord(node.fields)) {
        deferExcerpt(budget, "Data schema is malformed and is blocked");
        return false;
      }
      const fieldNames = Object.keys(node.fields);
      if (!chargeNodes(budget, fieldNames.length, tooLarge)) return false;
      for (const fieldName of fieldNames) {
        stack.push({ node: node.fields[fieldName], depth: frame.depth + 1 });
      }
    }
    if (node.items !== undefined) {
      stack.push({ node: node.items, depth: frame.depth + 1 });
    }
  }
  return true;
}

interface SchemaFrame {
  value: unknown;
  schema: DataSchema;
  path: string;
  depth: number;
  entered: boolean;
  fieldEntries: Array<[string, DataSchemaField]> | undefined;
  fieldIndex: number;
  itemIndex: number;
}

/**
 * Iterative, budget-bounded schema check over the plain snapshots of
 * the data and the schema. It shares the node budget with the snapshot
 * and the scan, so a deep schema, deep data, or a huge valid array
 * blocks with a schema finding instead of throwing a RangeError or
 * walking without bound. Children are pushed one at a time, so a huge
 * array never materializes a frame per item up front.
 */
function checkSchema(
  value: unknown,
  schema: DataSchema,
  path: string,
  findings: ValidationFinding[],
  budget: ScanBudget,
): boolean {
  const tooLarge = "Data schema is too deeply nested or too large to check";
  let ok = true;
  const stack: SchemaFrame[] = [
    {
      value,
      schema,
      path,
      depth: 0,
      entered: false,
      fieldEntries: undefined,
      fieldIndex: 0,
      itemIndex: 0,
    },
  ];
  while (stack.length > 0) {
    if (findingsFull(findings)) return false;
    const frame = stack[stack.length - 1] as SchemaFrame;
    if (!frame.entered) {
      frame.entered = true;
      if (frame.depth > MAX_SCAN_DEPTH || !chargeNodes(budget, 1, tooLarge)) {
        deferExcerpt(budget, tooLarge);
        return false;
      }
      const actual = typeOf(frame.value);
      if (frame.schema.type !== "any" && actual !== frame.schema.type) {
        pushFinding(findings, {
          path: frame.path,
          rule: "schema",
          excerpt: `Expected data type ${frame.schema.type}, got ${actual}`,
        });
        ok = false;
        stack.pop();
        continue;
      }
      if ((frame.schema.requiredFields?.length || frame.schema.fields) && !isRecord(frame.value)) {
        pushFinding(findings, {
          path: frame.path,
          rule: "schema",
          excerpt: `Expected object data for field schema, got ${actual}`,
        });
        ok = false;
        stack.pop();
        continue;
      }
      if (frame.schema.items && !Array.isArray(frame.value)) {
        pushFinding(findings, {
          path: frame.path,
          rule: "schema",
          excerpt: `Expected array data for item schema, got ${actual}`,
        });
        ok = false;
        stack.pop();
        continue;
      }
      if (isRecord(frame.value)) {
        const requiredFields = frame.schema.requiredFields ?? [];
        if (!chargeNodes(budget, requiredFields.length, tooLarge)) return false;
        for (const field of requiredFields) {
          // Own properties only. A required field named toString or
          // constructor must not pass through the prototype chain.
          if (!Object.hasOwn(frame.value, field) || frame.value[field] === undefined) {
            ok = false;
            if (
              !pushFinding(findings, {
                path: childPath(frame.path),
                rule: "schema",
                excerpt: "Required field missing",
              })
            ) {
              return false;
            }
          }
        }
        const fieldEntries = Object.entries(frame.schema.fields ?? {}) as Array<
          [string, DataSchemaField]
        >;
        if (!chargeNodes(budget, fieldEntries.length, tooLarge)) return false;
        frame.fieldEntries = fieldEntries;
      }
    }

    if (isRecord(frame.value) && frame.fieldEntries) {
      let pushedChild = false;
      while (frame.fieldIndex < frame.fieldEntries.length) {
        const entry = frame.fieldEntries[frame.fieldIndex] as [string, DataSchemaField];
        frame.fieldIndex += 1;
        const [field, fieldSchema] = entry;
        if (!Object.hasOwn(frame.value, field) || frame.value[field] === undefined) {
          if (fieldSchema.required) {
            ok = false;
            if (
              !pushFinding(findings, {
                path: childPath(frame.path),
                rule: "schema",
                excerpt: "Required field missing",
              })
            ) {
              return false;
            }
          }
          continue;
        }
        stack.push({
          value: frame.value[field],
          schema: fieldSchema,
          path: childPath(frame.path),
          depth: frame.depth + 1,
          entered: false,
          fieldEntries: undefined,
          fieldIndex: 0,
          itemIndex: 0,
        });
        pushedChild = true;
        break;
      }
      if (pushedChild) continue;
    }

    if (Array.isArray(frame.value) && frame.schema.items) {
      if (frame.itemIndex < frame.value.length) {
        const index = frame.itemIndex;
        frame.itemIndex += 1;
        stack.push({
          value: frame.value[index],
          schema: frame.schema.items,
          path: `${frame.path}[${index}]`,
          depth: frame.depth + 1,
          entered: false,
          fieldEntries: undefined,
          fieldIndex: 0,
          itemIndex: 0,
        });
        continue;
      }
    }

    stack.pop();
  }
  return ok;
}

export interface ValidateOptions {
  expectedServiceId?: string;
  requiredDataFields?: string[];
  /** Service-specific shape for data. Enforced regardless of data type. */
  dataSchema?: DataSchema;
}

interface ParsedOptions {
  expectedServiceId: string | undefined;
  requiredDataFields: string[] | undefined;
  dataSchema: DataSchema | undefined;
  hasDataSchema: boolean;
  schemaValid: boolean;
  malformed: boolean;
}

/**
 * Read the options exactly once each, snapshot the schema, and check
 * its shape. Hostile or malformed options block instead of throwing,
 * and a huge requiredDataFields list is refused by its length, counted
 * against the shared budget, before any entry is read.
 */
function parseOptions(options: ValidateOptions, budget: ScanBudget): ParsedOptions {
  const parsed: ParsedOptions = {
    expectedServiceId: undefined,
    requiredDataFields: undefined,
    dataSchema: undefined,
    hasDataSchema: false,
    schemaValid: true,
    malformed: false,
  };
  const malformed = (excerpt: string): ParsedOptions => {
    parsed.malformed = true;
    parsed.schemaValid = false;
    deferExcerpt(budget, excerpt);
    return parsed;
  };
  try {
    if (!isRecord(options)) {
      return malformed("Validation options are malformed and are blocked");
    }
    const expectedServiceId = options.expectedServiceId;
    if (expectedServiceId !== undefined) {
      if (typeof expectedServiceId !== "string") {
        return malformed("Validation options are malformed and are blocked");
      }
      if (!chargeChars(budget, expectedServiceId.length, "Validation options are too large to check")) {
        return malformed("Validation options are too large to check");
      }
      parsed.expectedServiceId = expectedServiceId;
    }
    const requiredDataFields = options.requiredDataFields;
    if (requiredDataFields !== undefined) {
      if (!Array.isArray(requiredDataFields)) {
        return malformed("Validation options are malformed and are blocked");
      }
      const length = requiredDataFields.length;
      if (!chargeNodes(budget, length, "Validation options are too large to check")) {
        return malformed("Validation options are too large to check");
      }
      const fields: string[] = [];
      for (let index = 0; index < length; index += 1) {
        const field: unknown = requiredDataFields[index];
        if (typeof field !== "string") {
          return malformed("Validation options are malformed and are blocked");
        }
        if (!chargeChars(budget, field.length, "Validation options are too large to check")) {
          return malformed("Validation options are too large to check");
        }
        fields.push(field);
      }
      parsed.requiredDataFields = fields;
    }
    const dataSchema = options.dataSchema;
    if (dataSchema !== undefined) {
      parsed.hasDataSchema = true;
      const snapshot = snapshotValue(dataSchema, budget, {
        tooLarge: "Data schema is too deeply nested or too large to check",
        tooDeep: "Data schema is too deeply nested or too large to check",
        hostile: "Data schema could not be read safely and is blocked",
        cycle: "Data schema contains a cycle and is blocked",
      });
      if (!snapshot.complete) {
        parsed.schemaValid = false;
        parsed.malformed = true;
        return parsed;
      }
      if (!validateSchemaShape(snapshot.value, budget)) {
        parsed.schemaValid = false;
        parsed.malformed = true;
        return parsed;
      }
      parsed.dataSchema = snapshot.value as DataSchema;
    }
    return parsed;
  } catch {
    return malformed("Validation options could not be read safely and are blocked");
  }
}

/**
 * Validate a Pocket response envelope and quarantine instruction-like
 * text anywhere in the envelope: portal metadata, object keys, and
 * supplier data.
 *
 * The envelope, the options, and the schema are first copied into
 * plain snapshots, reading every property exactly once. Throwing
 * getters, Proxy traps, revoked proxies, cycles, and mutating getters
 * therefore block or are frozen at the value first read instead of
 * throwing or showing different values to different checks. A PASS
 * covers that snapshot exactly: the input is treated as plain JSON
 * data, non-plain values are copied by their own enumerable string
 * keys only, and a caller that re-reads a hostile original object
 * after validation is outside what PASS promises.
 *
 * One aggregate budget is shared by the options, the schema, the
 * snapshot, the schema check, and the scan: at most MAX_SCAN_NODES
 * nodes counting every object key, MAX_SCAN_TOTAL_CHARS characters
 * counting every key and string, MAX_SCAN_DEPTH nesting, and
 * MAX_SCAN_TOTAL_WORK units of normalization, candidate generation,
 * decoding, and rule work. Enumeration stops early at the budget, a
 * huge required-fields list is refused by length before its entries
 * are read, and exceeding any part blocks instead of passing unscanned.
 *
 * Every string up to MAX_SCAN_STRING_CHARS is scanned after Unicode,
 * small-capital, lookalike, entity, percent, and escape normalization,
 * with a per-string work budget charged before candidate generation.
 * Encoding candidates come from linear tokenizers, never from a
 * joined-encoding regular expression, so long clean tokens and
 * separated encodings cost time proportional to their length. The
 * exact separator sets and length bounds are documented on the
 * candidate tokenizer. Decoded variants recurse to MAX_DECODE_DEPTH
 * within per-string and aggregate variant and work budgets, and a
 * rot13 variant is included. A longer string blocks unscanned.
 * Findings are capped and finding paths and excerpts never carry
 * attacker text: every object key is reported as [key].
 * A BLOCK means the caller must not pass this data to an agent. The
 * agent API enforces that by returning data as undefined on BLOCK.
 */
export function validateEnvelope(input: unknown, options: ValidateOptions = {}): ValidationResult {
  const findings: ValidationFinding[] = [];
  const budget = newBudget();
  let schemaOk = true;
  try {
    const parsed = parseOptions(options, budget);
    if (parsed.malformed) schemaOk = false;

    let inputIsRecord = false;
    try {
      inputIsRecord = isRecord(input);
    } catch {
      inputIsRecord = false;
      deferExcerpt(budget, "Response could not be read safely and is blocked");
      schemaOk = false;
    }
    if (!inputIsRecord) {
      if (budget.deferredExcerpt === null) {
        return {
          status: "BLOCK",
          schemaOk: false,
          findings: [{ path: "$", rule: "schema", excerpt: "Response is not a JSON object" }],
          quarantinedPaths: ["$"],
        };
      }
      pushFinding(findings, { path: "$", rule: "schema", excerpt: budget.deferredExcerpt });
      return {
        status: "BLOCK",
        schemaOk: false,
        findings,
        quarantinedPaths: [...new Set(findings.map((finding) => finding.path))],
      };
    }

    const snapshot = snapshotValue(input, budget, {
      tooLarge: "Response is too large to scan",
      tooDeep: "Response is too deeply nested or too large to scan",
      hostile: "Response could not be read safely and is blocked",
      cycle: "Response contains a cycle and is blocked",
    });
    if (snapshot.hostile || snapshot.cycle) schemaOk = false;
    const envelope = snapshot.value as Record<string, unknown>;

    if (snapshot.complete) {
      if (!Object.hasOwn(envelope, "data") || envelope.data === undefined) {
        schemaOk = false;
        pushFinding(findings, { path: "$.data", rule: "schema", excerpt: "Missing data field" });
      }

      if (isRecord(envelope.portal)) {
        for (const field of ["provenance", "serviceId", "schemaCheck"] as const) {
          if (envelope.portal[field] !== undefined && typeof envelope.portal[field] !== "string") {
            schemaOk = false;
            pushFinding(findings, {
              path: `$.portal.${field}`,
              rule: "schema",
              excerpt: "Portal field must be a string",
            });
          }
        }
        if (parsed.expectedServiceId && envelope.portal.serviceId !== parsed.expectedServiceId) {
          schemaOk = false;
          pushFinding(findings, {
            path: "$.portal.serviceId",
            rule: "schema",
            excerpt: "Portal service id does not match the expected service",
          });
        }
      } else if (parsed.expectedServiceId) {
        schemaOk = false;
        pushFinding(findings, { path: "$.portal", rule: "schema", excerpt: "Missing portal envelope" });
      }

      if (parsed.requiredDataFields && parsed.requiredDataFields.length > 0) {
        if (!isRecord(envelope.data)) {
          schemaOk = false;
          pushFinding(findings, {
            path: "$.data",
            rule: "schema",
            excerpt: `Required fields need object data, got ${typeOf(envelope.data)}`,
          });
        } else {
          for (const field of parsed.requiredDataFields) {
            // Own properties only, for the same prototype-chain reason
            // as in checkSchema above.
            if (!Object.hasOwn(envelope.data, field) || envelope.data[field] === undefined) {
              schemaOk = false;
              if (
                !pushFinding(findings, {
                  path: childPath("$.data"),
                  rule: "schema",
                  excerpt: "Required field missing",
                })
              ) {
                break;
              }
            }
          }
        }
      }

      if (parsed.dataSchema && Object.hasOwn(envelope, "data")) {
        if (!checkSchema(envelope.data, parsed.dataSchema, "$.data", findings, budget)) {
          schemaOk = false;
        }
      }
    } else {
      // An incomplete snapshot cannot prove the schema or the required
      // fields, so those checks fail closed. The partial snapshot is
      // still scanned below so injection findings are not lost.
      if (parsed.hasDataSchema) schemaOk = false;
      if (parsed.requiredDataFields && parsed.requiredDataFields.length > 0) {
        schemaOk = false;
      }
    }

    // Scan the full envelope snapshot, not only data. Portal metadata
    // and object keys are part of the attack surface.
    scan(envelope, "$", findings, budget, new Map());

    if (budget.deferredExcerpt !== null) {
      pushFinding(findings, { path: "$", rule: "schema", excerpt: budget.deferredExcerpt });
    }
    const quarantinedPaths = [...new Set(findings.map((finding) => finding.path))];
    return {
      status: schemaOk && findings.length === 0 ? "PASS" : "BLOCK",
      schemaOk,
      findings,
      quarantinedPaths,
    };
  } catch {
    // Last line of defense: validation must block, never throw, on
    // hostile input or options.
    if (findings.length === 0) {
      findings.push({
        path: "$",
        rule: "schema",
        excerpt: "Response could not be read safely and is blocked",
      });
    }
    return {
      status: "BLOCK",
      schemaOk: false,
      findings,
      quarantinedPaths: [...new Set(findings.map((finding) => finding.path))],
    };
  }
}
