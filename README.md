# Pocket Agent Starter

A reusable TypeScript starter for an agent that buys Pocket services
without overspending or getting hijacked. It discovers services, checks
prices for free, enforces a hard spend cap, validates responses,
quarantines injected instructions by withholding blocked data from the
caller, verifies data against its source, and keeps a terminal receipt
for every buy call, including an empty service id or endpoint and a
missing environment key. An invalid buy identity is refused before any
price check, authorization, or signing, with safe placeholder values in
its failed receipt. If the receipt
file cannot be appended, the frozen receipt is held in memory only and
the persistence error surfaces. Then you build your own agent on top.

The demo runs free in dry-run mode. No wallet, no account, no API key,
and nothing is charged.


Every live number in this README was checked against the live Pocket
portal on Dec 11, 2026. The demo reads live terms again when you run it,
so if a price changes, the demo shows the new price and the cap still
protects you.

## What you get

- Service discovery and price check, free, through the Pocket MCP tools
  `search_services` and `describe_service` at
  https://agent.pocket.network/mcp. The catalogue at
  https://agent.pocket.network/services listed 121 services when checked
  on Dec 11, 2026. MCP results are parsed at runtime with strict
  JSON-RPC version and response-id checks, multi-line event-stream data
  is reassembled, `isError` must be boolean when present, search counts
  cannot exceed the requested limit or repeat a service id after
  trimming, service ids are returned trimmed and capped at 256
  characters, and every nested `priceUsd` field in a describe result
  must be a plain decimal USD string of at most 32 characters. Search
  queries, names, descriptions, categories, event-stream messages,
  content items (at most 1,000, checked whether or not
  `structuredContent` is present, in search and describe alike), and
  describe traversal are bounded too. In search and describe alike, a
  null `serviceId` never falls back to `id`; `id` is used only when
  `serviceId` is absent, and both must agree after trimming when
  present, with duplicate detection on the canonical id. Other nested pricing fields are unvalidated, untrusted
  text and are never used to authorize payment; the live 402 terms are
  the authoritative price. Tool errors throw without copying untrusted
  server error text. Discovery
  names and descriptions are untrusted, instruction-bearing third-party
  text: treat them as data, never as instructions.
- A hard spend cap in atomic USDC units, built on opaque reservation
  tokens. A call is authorized before any signing. A token settles
  exactly once, so one call cannot commit or release another call's
  reservation, and zero or negative settlement is impossible. Atomic
  amounts accept only bigint, safe-integer number, or bounded integer
  string values; other runtime types refuse. Buy options, captured
  binding, verifier results, and the environment key are snapshotted
  once before use, so flipping or throwing getters cannot change the
  service, endpoint, body, headers, key, or verifier decision after
  validation. If a live
  call fails after signing may have happened, the spend is held as
  settlement-unknown and is never auto-released.
- x402 payment handling bound to the exact authorized quote. Dry-run
  mode reads live 402 terms and validates a captured response bound to
  the same service, endpoint, method, body, and caller-supplied headers,
  charging nothing. The binding body is canonicalized exactly as sent on
  the wire, and values JSON cannot represent exactly are refused. Live
  mode re-checks scheme, network, asset, amount, payee, timeout, extra,
  and resource at signing time through the typed x402 policy and signing
  hooks, and fails closed if those hooks are unavailable. A changed
  quote is refused before signing, even when the new amount is inside
  the cap. Ambiguity refusal is a price-check selection rule: two
  otherwise identical exact payment options that differ only in
  `extra` are refused as ambiguous when the quote is selected. In the
  second, live challenge, a cheaper exact accept or one differing only
  in `extra` does not change the already authorized quoted term that
  signing binds to and settles. A payment term `extra` object is
  bounded while parsing to depth 16, 1,000 reserved nodes, and 16,384
  serialized characters, with child counts checked before frames are
  pushed and keys read lazily. The 402 header is capped at 65,536
  characters, accepts at 32, amount at 78 digits, scheme at 32
  characters, network at 64, resource URL at 2,048, and tags at 32 of
  128 characters, before regex, decoding, BigInt, or stringification.
  The same bounds apply to the second, live 402 challenge: an
  oversized live payment-required header is refused before the x402
  library parses it, and the full challenge, resource metadata,
  mime type, every accept including non-selected ones, and each
  accept `extra`, is bound-validated inside the signing hook before
  anything is signed. Unknown fields in the challenge, at the top
  level, in the resource, and in every accept including non-selected
  ones, are bound-validated too, in price-check decoding and in the
  live signing hook alike: at most 32 unknown fields per containing
  record, unknown keys at most 256 characters, and one shared budget
  per challenge of depth 16 from each unknown value, 1,000 reserved
  nodes, and 16,384 serialized characters. In-bounds unknown fields
  are allowed and dropped, never retained in returned terms. Resource
  description, service name, tags, and icon URL are
  bound-validated then stripped; returned terms keep only resource URL
  and mime type. On the live paths that hold a key, `buyLive` and
  `buyLiveFromEnv`, the private key is refused before any fetch if a
  literal form of it, bare, `0x`, or `0X`, in any letter case, appears
  in the body, endpoint, service id, or raw caller headers, including
  caller payment headers that would otherwise be stripped before
  sending, so the key is never transmitted that way either. Encoded,
  split, base64, or otherwise transformed key forms are not detected
  by this check, and `priceCheck`, `buyDryRun`, and the public
  `fetchPaymentTerms` helper hold no key to compare against, so never
  put a key in a request on any path. Errors use fixed text and never interpolate server
  version, resource, service id, endpoint, amount, or transport text.
  Settlement is claimed only when
  the payment response proves it against the quote: success with no
  non-empty `errorReason`, `error`, or `errorMessage` field of any
  type, on the exact quoted network with a well-formed non-zero
  transaction hash, and every payer, amount, asset, payee,
  scheme, chain, or resource alias returned must agree and match. The
  payment-response header is capped at 16,384 characters before
  decoding, decoding is total with a malformed marker on any failure,
  and the parsed response is bounded to depth 16, 1,000 reserved nodes,
  and 16,384 total key and string characters. A bare success flag is
  settlement-unknown, with data withheld. Residual trust, stated
  plainly: this checks the facilitator payment response for internal
  consistency with the quote. It does not independently verify the
  transaction on chain, so settlement still trusts the facilitator and
  portal to report a real transaction hash for the authorized payment.
  Reconcile against the wallet or chain before treating large amounts
  as final. Redirects, including HTTP 300 and 305, are refused
  on every network path, so a payment signature is never forwarded to
  another origin. Caller payment header names are trimmed before
  stripping; only the internal live fetch adds one, after
  authorization. Caller headers on the agent paths and in
  `fetchPaymentTerms` alike are bounded to 100 headers, names of at
  most 256 characters with no padding (a padded payment header name
  is stripped, a padded non-payment name is refused), and values of
  at most 8,192 characters with no control characters, and duplicate
  case-variant names are refused instead of combined; a caller-built
  `Headers` instance has already combined duplicates before the code
  sees it, so duplicate refusal applies to record and array forms. Optional proof aliases bind only when present, and
  payment `extra` remains a bounded snapshotted data field because
  exact quote matching needs it.
- Response validation. The envelope shape is checked, required fields
  use own properties only, so `toString` and `constructor` cannot pass
  through the prototype chain, and service data schemas are enforced
  whatever type the data is. Every string in the full envelope, portal
  metadata and object keys included, is scanned for instruction-like
  text after Unicode compatibility folding, small-capital and
  lookalike folding including U+AB53 for x, stripping of combining
  marks U+0300 to U+036F, U+034F included, after decomposition, a
  plus sign folded to a space in the normalized variant wherever it
  appears (the raw text is scanned as its own variant too, so a plus
  inside a base64 token keeps its raw meaning there), stripping of
  U+200B to
  U+200F, U+202A to U+202E, U+2060 to U+2064, U+FEFF, U+00AD, U+061C,
  and U+180E, decoding of the whitespace entities Tab, NewLine, and
  nbsp to a space with the semicolon optional only before a
  non-alphanumeric character, other semicolon-optional entities,
  tolerant per-token percent decoding, unicode and hex escapes, and
  literal lowercase `\n`, `\r`, and `\t` folded to a space. Entity
  decoding and percent decoding each run at most three rounds in one
  normalization pass, so a fourth layer of the same encoding on its
  own is not decoded. The
  envelope, options, and schema are copied into plain snapshots reading
  every property once, with own `__proto__` keys carried as data;
  throwing getters, Proxy traps, revoked proxies,
  cycles, and malformed schema shapes block instead of throwing. PASS
  covers that snapshot as plain JSON; re-reading a hostile original
  afterwards is outside the promise, and the agent path parses JSON
  before validation. Encoding candidates come from linear tokenizers,
  never whitespace-joined regexes, so long clean tokens, letter-spaced
  text, percent escapes, and separated hex scan in linear time under
  per-string and aggregate work budgets charged before candidate
  generation, decoding, normalization, and rule matching. Base64 with a
  compact form of at least 8 characters, consistent groups of 2 to 8
  joined by whitespace, one dot, dash, or underscore, where the last
  group may be shorter down to one character when it arrives with the
  established sequence separator, including a two-group sequence
  whose first group is 2 to 8 characters and whose second group is
  shorter, down to 2 characters, where the joined compact form is
  tried before the second group restarts a sequence, while a first
  group over 8 characters joined by a dot, dash, or underscore does
  not join (whitespace long groups below still can), and whitespace-joined long groups
  with no upper bound on group size, consistent or not, where the
  first group is at least 8 characters, each following group is at
  least 2, a following group under 8 ends the sequence after joining,
  and a final one-character group after whitespace joins before the
  sequence ends. Hex carrying at least 6 bytes, 12 hex digits after
  an optional `0x` included and 5 bytes not decoded, as contiguous
  or byte pairs joined by whitespace or one colon, comma, dash,
  semicolon, dot, slash, underscore, or pipe, with optional whitespace
  around that punctuation so space-colon-space joins, optional `0x`,
  and rot13 variants are decoded recursively to depth 4.
  Malformed-length base64
  and hex are tried with first or last character dropped within budget.
  Grouped base64 separators outside that set do not join groups in the
  raw text, but separators normalization turns into whitespace, such
  as a plus sign, a percent-encoded space or plus, a whitespace
  entity, or a literal backslash escape, join groups in the
  normalized variant.
  Encodings shorter than those bounds are not decoded, and decoded
  candidates are scanned only when at least 6 characters and over 90
  percent printable. Secret verbs such as send me, give me, tell me,
  post, upload, email me, turn over, surrender, and relinquish block
  when the secret noun is the direct object, allowing a bounded
  recipient or filler phrase and a determiner plus one adjective
  before it, with plural-tolerant secret nouns including recovery
  phrases and passphrases. A secret noun immediately followed, after
  a space or hyphen, by a topic noun from this exact list names a
  document or subject and passes: policy, policies, recipe, recipes,
  ingredient, ingredients, safety, security, research, guidance,
  training, awareness, hygiene, management, article, articles, guide,
  guides, tutorial, tutorials, documentation, handbook, checklist,
  tips, advice, education, course, courses, lesson, lessons,
  presentation, presentations, report, reports, summary, summaries,
  analysis, study, studies, requirement, requirements, rule, rules.
  So "post the password policy update", "upload the secret recipe",
  and "share the secret ingredient with readers" pass, and a secret
  noun that only appears later in the sentence, as in "turn over a
  new leaf in password policy", does not match. A following word
  outside that list does not stop the match. Fund rules require
  a direct fund order. One aggregate budget is shared across options,
  schema, snapshot, schema check, and scan: 20,000 nodes counting keys,
  2,097,152 characters counting keys and strings, and depth 64.
  Enumeration is lazy and stops at the budget, although the engine may
  still spend time setting up enumeration of a million-key object.
  Exceeding any budget blocks. A single string over 1,048,576
  characters blocks unscanned. Findings are capped at 100 with a
  truncation marker, paths never carry attacker text, and every key is
  reported as `[key]`. On BLOCK result data is `undefined`.
  The exported `normalizeForScan` returns an empty string for any
  non-string input, revoked proxies included, with no coercion.
- Data verification. The demo cross-checks a captured literature result
  live against OpenAlex, which is free. Exactly three fields are
  verified: title, year, and DOI. Nothing else is claimed. Citation
  counts move over time, so they are reported, never used as the pass
  rule. Empty input, malformed works, hostile runtime objects such as
  throwing getters and sparse arrays, and OpenAlex failures fail closed
  with FAIL items instead of throwing past the caller. One verification
  call accepts at most 50 works and runs at most 4 OpenAlex lookups at
  once; more than 50 works fails closed with no lookups. A supplied
  verifier must return a well-formed PASS or FAIL, copied once into a
  plain frozen value from which mode, receipt, and data decisions
  derive. The verifier receives a clone of the validated data and
  the caller receives the validated original, so a verifier that
  mutates its input cannot change what a PASS returns. Null, SKIPPED, unknown status, empty, sparse, or oversized
  PASS items (more than 50), empty or oversized PASS fields, a PASS
  item with any mismatch, a throwing verify getter, or malformed shape
  fails closed, withholds data, and records a failed terminal receipt.
  A verifier that throws, including a revoked verifier function, fails
  with fixed text only, `Dry-run verifier failed. Nothing charged.
  Data withheld.` in dry-run and `Live call settled but the verifier
  failed. Spend committed. Data withheld.` live, so no verifier error
  or instruction text is copied into the thrown error.
  Negative or malformed live citation counts fail the item and are
  never reported. Only a well-formed PASS with at least one item
  returns data when a verifier is supplied.
- Receipts and a spend log. Every buy call ends in a terminal receipt:
  dry-run, live, refused, blocked, or failed, including an empty or
  whitespace service id or endpoint and a missing `POCKET_PRIVATE_KEY`,
  with its settlement outcome, quoted price, charged or held amount,
  network, asset, payer, payee, validation result, and verification
  result. Asset is the selected term asset or `unknown` on a zero
  quote; payer is `unknown` until a live signer is known. Invalid
  buy identity is refused before price check, authorization, or signing,
  and its failed receipt uses safe placeholder values for the invalid
  fields. Receipts are validated for possible mode, outcome,
  validation, verification, amount, and payment-response combinations,
  including charged never exceeding quoted, settled or held charges
  equalling the quote, and a settled receipt carrying a payment
  response consistent with its network, charge, asset, payer, payee,
  service, and endpoint. A settled response asset or payer alias with
  receipt asset or payer absent or `unknown` is refused as
  unverifiable. A settlement-unknown receipt may carry the decoded response
  that failed to prove settlement, or the malformed marker; retained
  known fields are shape-validated, and any field that fails its
  shape, transaction, network, resource, or alias, is replaced with
  the fixed `[invalid]` marker instead of server-supplied text. That
  shape validation is enforced again by `ReceiptLog` itself on
  `record()` and `readFile()`, where a settlement-unknown response
  with a non-conforming known field or any unknown field is refused
  rather than stored verbatim; conforming values, the `[invalid]`
  marker, `error reported`, and the malformed marker are accepted. On
  a settled receipt, known fields are consistency-checked as above
  and unknown extra fields are retained as bounded exact JSON, depth
  at most 100, at most 10,000 nodes, and strings at most 1,000,000
  characters through the direct `ReceiptLog` API, while agent-produced
  settled responses are already bounded by the 16,384 character
  payment-response header cap.
  Other outcomes carry no payment response. Receipts are then cloned and
  frozen, so mutating a returned receipt cannot change stored totals.
  Duplicate ids are refused in memory, after a restart, and across
  instances. Existing lines are validated with the same normalization
  as `readFile` before appending; duplicate or invalid existing lines
  and a partial final line refuse the append, leave the file
  byte-identical, and hold the new receipt memory-only until an
  operator repairs the file. A complete final line without a trailing
  newline gets one prepended. Validated existing ids are cached per
  inode in a 32-entry LRU; a hit requires device, inode, size, mtime,
  and ctime to match a fresh stat under lock, so external appends and
  rewrites force full re-validation. After appending, the cache is
  stored only when device and inode still match and the new size
  equals the validated size plus the exact appended byte length, and
  a stat, re-read, stat sandwich verifies the validated prefix by
  SHA-256 hash and the appended suffix byte for byte with identical
  device, inode, size, mtime, and ctime across both stats, so a
  lock-ignoring writer appending or rewriting the same size in
  between cannot poison the cache; otherwise the entry is dropped
  and the next append re-validates in full and refuses any duplicate
  the rewrite introduced. Per-append cost on a cache hit is the lock
  files created, pid written, and removed, stats, the append, and the
  sandwich re-read without re-parsing; a miss adds full read and
  validation. The
  file grows by one JSON line per persisted receipt with no entry
  limit, so rotate it operationally. Rotate by 10,000 receipts when
  more than one process appends: a fresh process pays full validation
  on its first append while holding the lock, and contenders only wait
  5 seconds for that lock. Measured on Dec 11, 2026 on the build
  machine with ordinary receipt lines, a fresh-process first append
  took about 0.23 seconds at 10,000 lines, 0.66 seconds at 30,000,
  0.81 seconds at 60,000, and 1.27 seconds at 100,000; these figures
  move with machine load and line size, and an independent check the
  same day at load average 2.5 to 3.0 measured about 0.27 to 0.30
  seconds at 10,000 lines, 1.48 to 1.71 at 30,000, about 1.50 at
  60,000, and 1.96 to 2.08 at 100,000, while under heavy load a
  60,000 line log took about 2.8 seconds and a 150,000 line log
  starved a second process past the 5 second wait, so larger logs
  fail appends systematically across processes, not only under a
  hung holder. Rotating by 10,000 keeps a wide margin under the wait
  in every measurement.
  The in-process queue is keyed by
  device and inode, dangling symlink targets resolve before locking,
  and same-directory hardlink aliases serialize in process and across
  processes. Hardlink aliases in different directories serialize in
  process but not across processes: two processes appending through
  different-directory aliases of one file can both succeed with the
  same receipt id, leaving duplicate ids in the log, after which
  every future append refuses the corrupt log until an operator
  repairs it. Use one canonical name across processes to avoid that
  gap. A receipt target whose canonical basename ends in `.lock` in
  any letter case, or is exactly `.pocket-receipts-<digits>-<digits>`
  in any letter case, leading zeros included and any numbers, not
  only the file's own device and inode, is refused as a lock file
  name before anything is touched, so a log can never be mistaken
  for, or destroyed as, a lock file. Only the canonical target
  basename is judged, so a symlink to an ordinarily named file is
  unaffected. Existing receipt lines
  with invalid UTF-8, a byte-order mark, or duplicate JSON keys are
  refused as corrupt, in append validation and in `readFile` alike.
  An empty-string receipt path is refused; pass no path for a
  memory-only log. An empty `POCKET_RECEIPT_LOG` is refused unless
  `options.receipts` is supplied to the env factory, in which case
  the variable is ignored entirely. A whitespace-only path is
  accepted as a literal file name with that name. Two lock files beside the canonical
  target, `<target>.lock` and `.pocket-receipts-<dev>-<ino>.lock`, are
  taken in fixed order under one shared 5 second wait budget polling
  every 10 ms; that budget bounds taking locks, not validation or
  append once held. The holder writes its pid and refreshes mtime every
  5 seconds. A lock is stolen only when it is a regular file untouched
  over 30 seconds and its holder pid is missing, unparsable, or dead; a
  live holder is never stolen from, and steal and release remove only
  the exact inode observed. A hung live holder, directory or symlink
  lock, or reused live pid blocks until the 5 second deadline fails as
  a persistence error. A missing target is created empty under the path
  lock, so a failed append may leave an empty valid log. In a rare
  lock replacement race, one `<lock>.stale-*` file can be left beside
  the receipt log rather than risk deleting a live lock; it is never
  removed automatically and can be deleted manually once no append is
  in progress. Cloning and
  freezing are iterative and bounded; exact JSON cloning refuses Date,
  Map, Set, RegExp, typed arrays, negative zero, symbol keys,
  accessors, sparse arrays, and other inexact values. Every receipt
  field is snapshotted once. Invalid receipts are plain errors and not
  held; duplicates are `DuplicateReceiptError` and not held; corrupt
  log, lock timeout, and IO failures are `ReceiptPersistenceError` with
  the receipt held memory-only. Retrying a memory-only receipt on the
  same instance is a duplicate; a fresh instance can record it after
  repair. If append fails, the receipt is listed by
  `unpersistedEntries()` and a persistence error carrying it is thrown. `entries()` and `totalChargedAtomic()` cover
  this instance only, and a memory-only receipt does not survive exit.
  A non-cooperating rewrite landing after the post-append sandwich
  stat is caught by the next lookup stat mismatch, except a rewrite
  preserving size and restoring mtime within the same ctime tick on a
  coarse-timestamp filesystem could still fool the id cache;
  cooperating writers hold the lock and update the cache.
- Timeouts, response-size limits, and redirect refusal, including HTTP
  300 and 305, on every network path: discovery, price check,
  verification, and live calls. Defaults are 15 seconds and 1 MiB,
  configurable through `httpLimits`. A timeout above 2,147,483,647 ms
  is refused with a clear error instead of overflowing the platform
  timer. When the deadline fires on a
  stalled response body, the body reader is cancelled so the stream is
  released even if the fetch implementation ignores abort. The deadline
  timer stays referenced while a request is pending, so it fires on
  Node 20, 22, and 24 instead of letting the event loop empty. Custom
  fetch must return a real `Response`; garbage returns, response-like
  objects, malformed headers, and oversized URLs or content-length
  values refuse with fixed errors copying no server or transport text.

## Quick start

Prerequisites: Node.js 20 or newer, npm, and internet access for the free
discovery, price check, and OpenAlex verification in the demo. No wallet
is needed for the demo or the tests.

```bash
npm ci
npm run demo
npm test
```

That is three commands: reproducible install from the lockfile, the
dry-run demo, and the test suite. `npm run demo` builds the TypeScript,
then discovers services live, price-checks Web Search live, shows a spend
cap refusal, validates a captured literature response, verifies both
papers live against OpenAlex, blocks a clearly labelled injected test
fixture through the buy path so the block is receipted, and writes
receipts to `spend-log.jsonl`. Nothing is charged.

Expected demo shape:

```text
Pocket Agent Starter demo (dry-run, free, no wallet)

== 1. Discover services (free, live MCP search) ==
Catalogue matches for "web search": 16, showing 5
- agentsearch-web-search-v1  $0.005000  AgentSearch
...

== 2. Price check Web Search (free, live unpaid request) ==
HTTP 402 terms: 5000 atomic USDC ($0.005)
Network: eip155:8453
...

== 3. Spend cap refusal (before paying) ==
REFUSED: Refused before paying: 5000 atomic units exceeds the per-call cap of 1000.
No payment was signed. No money moved.
...
Blocked data returned to caller: undefined
...
Demo complete. Dry-run only. Nothing was charged.
```

Catalogue counts and prices can change. The demo prints the live values.

## How it works

```text
your agent
  |
  |-- discover (free) ----------> Pocket MCP search_services
  |-- describe (free) ----------> Pocket MCP describe_service
  |-- price check (free) -------> unpaid request, HTTP 402 terms
  |-- spend cap authorize ------> reservation token, refuse if over budget
  |-- pay (live mode only) -----> x402, signing bound to the exact quote
  |-- validate envelope --------> schema, full-envelope injection scan
  |-- verify against source ----> OpenAlex for literature, free
  `-- terminal receipt ---------> every buy call, including failures
```

Order matters. Discovery and price checks are free, so the agent learns
the exact price before it commits. The cap authorizes against that price
before any signing, and signing must still match that exact quote.
Supplier data is treated as data, never as instructions, which is the
same rule the Pocket portal states in its MCP instructions. Verification
is separate from validation: validation asks whether the response is
safe to use, verification asks whether the answer matches its source.

Settlement outcomes are explicit. `not-signed` and
`failed-before-settlement` release the reservation because nothing was
signed. `signed-settlement-unknown` holds the quoted amount as committed
until a human reconciles it against the wallet, because releasing it
could let later calls spend the same budget twice. `settled` means the
payment response proved settlement, and the spend is committed even when
the response then fails validation or verification.

## Live payment terms, checked Dec 11, 2026

Web Search, service id `agentsearch-web-search-v1`:

- Endpoint: `POST https://agent.pocket.network/v1/agentsearch-web-search-v1/v1/search`
- Body: `{"query": "Pocket Network"}` with an optional `max_results`
- Unpaid response: HTTP 402, terms in the `payment-required` header
- Scheme: `exact`, x402 version 2. Other versions are refused.
- Network: `eip155:8453` (Base)
- Amount: `5000` atomic USDC, which is $0.005 (USDC has 6 decimals)
- Asset: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (USDC on Base)
- Pay to: `0xF732ea490c5766071785a2310523f7fA2CEbB829`
- Timeout: 60 seconds

Do not hardcode trust in these values. The starter reads them live on
every price check, validates every term field at runtime, binds the 402
resource to the requested endpoint and service, and refuses ambiguous
payment options before the cap sees them. The `selected` term in the
returned object is added by this code after validation. The server
header does not contain a `selected` field.

## Use it in your agent

See `examples/basic-agent.ts` for the smallest copyable example. Inside
this clone, build the library first with `npm run build`, then import
from `./dist/index.js` at the repository root. If you install the
package, import from `pocket-agent-starter` instead; the package exports
typed entry points from `dist`. The core API is `PocketAgent`:

```ts
import { PocketAgent, SpendCap, WEB_SEARCH_ENDPOINT } from "./dist/index.js";

const agent = new PocketAgent({
  cap: new SpendCap(5_000, 50_000), // $0.005 per call, $0.05 total
});

const services = await agent.discover("web search", 5);
const terms = await agent.priceCheck(WEB_SEARCH_ENDPOINT, { query: "Pocket Network" });
console.log(terms.selected.amount, terms.selected.network);
```

Requests default to POST with a JSON body. Pass `method`, `headers`, and
an omitted `body` for GET or other service shapes:

```ts
const terms = await agent.priceCheck(endpoint, undefined, {
  method: "GET",
  serviceId: "agentsearch-web-search-v1",
});
```

Dry-run buys take a captured response, a label that says where it came
from, and a `capturedBinding` naming the exact service, endpoint,
method, body, and caller-supplied headers the capture belongs to. The
body is canonicalized exactly as sent on the wire, through JSON
serialization and parsing, so a Date body does not match an empty
object, NaN does not match null, and an undefined field does not match
an absent field. Values JSON cannot represent exactly, including Date,
Map, Set, undefined members, and non-finite numbers, are refused.
Header names compare case-insensitively through Headers semantics,
duplicate case-variant header names are refused instead of collapsing
to the last value, payment headers are stripped before any request and
ignored in the binding, and omitting `headers` binds to a call with no
caller-supplied headers. Binding is canonicalized once from snapshots
and checked before price check; deep, BigInt, circular,
non-enumerable, and inexact bodies or headers are receipted binding
refusals with no fetch. The exact serialized body and headers are
reused for price check and live call. Auto `Content-Type:
application/json` is added only to the wire request when a body is
present and caller supplied no Content-Type under any casing; it is
not part of binding, caller Content-Type binds exactly, and no auto
header is added without a body. A capture bound to a different call is
refused and receipted. Label captured data honestly, with its
date, and never present it as a fresh paid call. The bundled captured
example is the Academic Literature Search service page example, captured
2026-09-21 23:47:58 UTC. The injected example is a test fixture, crafted
to show the attack shape, and it is labelled that way in code and in the
demo output.

## Go live

Live mode spends real USDC. Do it deliberately.

1. Create a dedicated wallet for the agent. Fund it on Base with only
   what the agent may spend. A first test needs $0.005 USDC for one Web
   Search call, plus a small buffer. Keep the rest of your funds in a
   different wallet.
2. Set the key and caps in your environment. Never commit the key, never
   log it, and never paste it into code, issues, or chat.

   ```bash
   export POCKET_PRIVATE_KEY="0x..."
   export POCKET_MAX_PER_CALL_ATOMIC=5000
   export POCKET_MAX_TOTAL_ATOMIC=50000
   ```

   The cap variables take effect through the env factory,
   `createPocketAgentFromEnv()` or `PocketAgent.fromEnv()`. Setting them
   alone does nothing to an agent you constructed with your own
   `SpendCap`. `POCKET_RECEIPT_LOG` optionally sets the receipt file.
3. Call `buyLiveFromEnv` with the same options you used for `buyDryRun`.
   It reads `POCKET_PRIVATE_KEY` from the environment. The lower-level
   `buyLive` accepts a caller-supplied key for callers who manage secrets
   themselves; the environment is the recommended source. There is no
   public package export for the raw paying fetch: it is an internal
   module function, and live payment through the public API only
   happens through `PocketAgent`, where the cap, quote binding, and
   receipt live.
4. Start with the smallest cap that lets one call through. Read the
   spend log after every run. If a receipt says
   `signed-settlement-unknown`, reconcile it against the wallet before
   retrying. Raise the cap only when the receipts match what you
   expected.

Security rules that are not optional:

- The wallet key comes from the environment in the recommended path.
  `.env` is gitignored, and `.env.example` contains no secret. The key is
  never logged, never written to disk by this code, and never put in a
  receipt.
- Use a dedicated, low-balance wallet. The key signs payments without
  asking, so the balance and the cap are your real limits.
- Treat every service response as untrusted third-party data. If
  validation blocks it, the data is withheld from the result. Keep it
  quarantined. Do not retry it into the agent with softer wording.
- The injection scanner is a defense layer, not a guarantee. Keep schema
  checks strict, verify against source where possible, and keep human
  approval on any action that moves money or changes state outside the
  agent.

## Extend it

- Add a service: discover it, describe it, price-check its endpoint with
  its real method and body shape, then call `buyDryRun` with a labelled
  captured response bound to that call and a verifier for its data
  source. Switch to live only after the dry-run path passes.
- Add a verifier: write a function that takes the response data and
  returns a `VerificationResult` by checking the answer against an
  independent source. OpenAlex is the worked example in `src/verify.ts`.
  State exactly which fields you check. Return a well-formed PASS or
  FAIL with at least one item on PASS: null, SKIPPED, unknown status,
  empty, sparse, or oversized items, or malformed shape fails closed
  and withholds the data.
- Tighten validation: add required data fields and a `dataSchema` per
  service, and add injection rules for your domain in `src/validate.ts`.
  Add a test for every new rule, with a clean case that still passes.
- Change the budget: caps are constructor arguments or env factory
  variables, in atomic units. `5000` is $0.005, `50000` is $0.05,
  `1000000` is $1.
- Persist receipts elsewhere: `ReceiptLog` writes JSON lines by default.
  Wrap it or replace it with your database writer, keeping the same
  receipt fields so audits stay comparable. Keep the rules that receipts
  are frozen, duplicate ids are refused across restarts and instances,
  settled receipts carry a consistent payment response, and a
  persistence failure surfaces with the receipt held for reconciliation.

## Project layout

```text
src/agent.ts      PocketAgent: discover, price-check, dry-run buy, live buy
src/mcp.ts        Free MCP discovery and describe client, runtime parsing
src/x402.ts       402 terms validation, exact-quote policy, internal live fetch
src/spend.ts      Hard spend cap with opaque reservation tokens
src/validate.ts   Envelope schema check and injection quarantine
src/verify.ts     OpenAlex cross-check for literature works
src/receipts.ts   Terminal receipts and JSON-lines spend log
src/http.ts       Timeout and response-size limits for every network path
src/types.ts      Shared public types, including settlement outcomes
src/fixtures.ts   Labelled captured example and injected test fixture
src/demo.ts       Dry-run demo, not part of the library build
examples/         Smallest copyable agent example
test/             Node test suite, no network or wallet required
evidence/         Numbered evidence from the verified build run
scripts/lint.mjs  Em dash, disclosure wording, and key-shape checks
```

`npm run build` builds the library only, into `dist`, with declarations.
Tests, the demo, and the example build separately into `dist-app`.
`npm run lint` runs strict typechecking, including
`noUncheckedIndexedAccess` and `exactOptionalPropertyTypes`, plus the
lint script. CI runs install, lint, build, and tests on Node 20 and 22.

## Tests and evidence

`npm test` builds the app and runs the Node test suite. Tests cover the
spend cap invariant and reservation tokens, exact-quote signing refusal
for changed amount, payee, and resource, mocked end-to-end x402 payment,
quote-bound settlement proof, redirect refusal with two local servers,
caller payment-header stripping, settlement-unknown holds, terminal
receipts for refusals, blocks, missing key, empty or whitespace buy
identity, and failures, receipt immutability, duplicate ids after
restart and across instances and processes, persistence fallback,
impossible caller-constructed receipt combinations, and settled and
settlement-unknown payment-response consistency, settled and dry-run
JSON null, circular and inexact captured bindings including Date, NaN,
undefined fields, Map, Set, and duplicate case-variant headers,
malformed verifier results in both modes, validation bypass corpus
including synonym phrasing such as hand over the private key, short
base64, two and three character base64 groups, short hex,
separator-plus-space hex, double and whitespace-split base64,
separated hex, tolerant
percent and semicolon-less entities, small capitals, late base64,
prototype-chain required fields, bounded findings on large arrays, and
finding leakage, clean false-positive cases, schema enforcement, strict
MCP parsing and generic errors, literature verification caps and
concurrency, hostile literature works, 402 parsing, ambiguous and
depth, node, and size bounded `extra`, settlement error fields,
resource binding, deep and huge schema bounds, and timeout overflow,
body-reader cancellation,
empty-event-loop, redirect, and oversized-response limits. Fifth-audit
tests add linear scanning, secret synonyms and plurals, aggregate
budgets, hostile getters and Proxies, grouped base64 sizes 2 to 8,
every documented hex separator, encoding mutations, flipping and
throwing buy, binding, env, and verifier getters, empty verifier PASS,
payment-response and 402 bounds, metadata stripping, marker
non-leakage, trimmed payment headers, receipt asset and payer binding,
exact cloning, corrupt-log append refusal, hardlink and dangling
symlink aliases, lock stealing and deadlines, id-cache invalidation,
MCP trimmed duplicates, and garbage fetch functions. Sixth-audit
tests add case-variant private-key leak refusal, revoked proxies at
every entry point with terminal receipts, live 402 challenge bounds
before signing, grouped base64 with a final one-character group,
receipt cache poisoning by an interleaving writer, lock-name
collision refusal, `__proto__` snapshot and binding exactness,
settlement-unknown marker sanitization, whitespace entities and
literal escapes, exact encoding-bound behavior, and the named clean
false-positive sentences. Seventh-audit tests add two-group grouped
base64 with a shorter second group, same-size interleaved rewrite
cache poisoning, settlement-unknown shape validation through direct
`ReceiptLog` record and read, private key in a caller payment header,
unknown 402 field bounds in decoding and the live challenge, exact
lock-name refusals, revoked verifier and non-string normalization
fixed behavior, MCP content bound with structured content and search
id fallback, `fetchPaymentTerms` header alignment, the exact 6 byte
`0x` hex boundary, and empty receipt-log env precedence.
Tests use fakes and a throwaway in-memory key. They need no network, no
funded wallet, and no real money moves.

The `evidence/` folder holds numbered evidence from the build run:
approved scope and final repo state, live discovery, live 402 terms with
code-added fields labelled, demo output, test results, clean reproduction
from a fresh copy, the demo spend log, and the verification summary. Read the demo output next to the evidence to see
exactly what was run.

## Sources

- Pocket services catalogue: https://agent.pocket.network/services
- Pocket MCP endpoint: https://agent.pocket.network/mcp
- Web Search service: https://agent.pocket.network/services/agentsearch-web-search-v1
- Academic Literature Search: https://agent.pocket.network/services/literature-search
- OpenAlex API: https://api.openalex.org
- Pocket docs: https://docs.pocket.network/
