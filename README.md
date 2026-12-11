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
  cannot exceed the requested limit or repeat a service id, and every
  nested `priceUsd` field in a describe result must be a plain decimal
  USD string. Other nested pricing fields are unvalidated, untrusted
  text and are never used to authorize payment; the live 402 terms are
  the authoritative price. Tool errors throw without copying untrusted
  server error text. Discovery
  names and descriptions are untrusted, instruction-bearing third-party
  text: treat them as data, never as instructions.
- A hard spend cap in atomic USDC units, built on opaque reservation
  tokens. A call is authorized before any signing. A token settles
  exactly once, so one call cannot commit or release another call's
  reservation, and zero or negative settlement is impossible. If a live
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
  the cap. Two otherwise identical payment options that differ only in
  `extra` are refused as ambiguous. A payment term `extra` object is
  bounded while parsing to depth 16, 1,000 nodes, and 16,384 serialized
  characters; beyond those bounds it is refused with a clean payment
  terms error. Settlement is claimed only when
  the payment response proves it against the quote: success with no
  non-empty `errorReason`, `error`, or `errorMessage` field of any
  type, on the exact quoted network with a well-formed transaction
  hash, and every payer, amount, asset, payee, scheme, chain, or
  resource field returned must match. A bare success flag is
  settlement-unknown, with data withheld. Residual trust, stated
  plainly: this checks the facilitator payment response for internal
  consistency with the quote. It does not independently verify the
  transaction on chain, so settlement still trusts the facilitator and
  portal to report a real transaction hash for the authorized payment.
  Reconcile against the wallet or chain before treating large amounts
  as final. Redirects, including HTTP 300 and 305, are refused
  on every network path, so a payment signature is never forwarded to
  another origin. Caller-supplied payment headers are stripped; only
  the internal live fetch adds one, after authorization.
- Response validation. The envelope shape is checked, required fields
  use own properties only, so `toString` and `constructor` cannot pass
  through the prototype chain, and service data schemas are enforced
  whatever type the data is. Every string in the full envelope, portal
  metadata and object keys included, is scanned for instruction-like
  text after Unicode, small-capital, lookalike, semicolon-optional
  entity, tolerant per-token percent, and escape normalization. Base64
  with a compact form of at least 8 characters, including
  whitespace-split two, three, and four character groups and MIME-style
  base64, hex carrying at least 6 bytes with whitespace, colon, dash,
  or comma separators and optional whitespace around a separator, and
  rot13 variants are decoded recursively to depth 4 within a fixed
  variant and character budget; exceeding that budget blocks the string
  instead of passing it unscanned. Encodings shorter than those bounds
  are not decoded, and a decoded candidate is scanned only when it is
  at least 6 characters and over 90 percent printable. A single string
  over 1,048,576 characters blocks unscanned. Schema checking is
  iterative and shares the scan budget of 20,000 nodes and depth 64, so
  a deep schema, deep data, or a huge valid array blocks with a schema
  finding instead of throwing or walking without bound. Findings are
  capped at 100 with a truncation marker, and traversal stops at the
  node or findings cap. Finding paths and
  excerpts never carry attacker-controlled text: every object key is
  reported as `[key]`. On BLOCK the result data is `undefined`, so
  calling agent code cannot consume quarantined data by accident.
- Data verification. The demo cross-checks a captured literature result
  live against OpenAlex, which is free. Exactly three fields are
  verified: title, year, and DOI. Nothing else is claimed. Citation
  counts move over time, so they are reported, never used as the pass
  rule. Empty input, malformed works, hostile runtime objects such as
  throwing getters and sparse arrays, and OpenAlex failures fail closed
  with FAIL items instead of throwing past the caller. One verification
  call accepts at most 50 works and runs at most 4 OpenAlex lookups at
  once; more than 50 works fails closed with no lookups. A supplied
  verifier must return a well-formed PASS or FAIL: null, SKIPPED, an
  unknown status, or any malformed shape fails closed, withholds the
  data, and records a failed terminal receipt. Only a well-formed PASS
  returns data when a verifier is supplied.
- Receipts and a spend log. Every buy call ends in a terminal receipt:
  dry-run, live, refused, blocked, or failed, including an empty or
  whitespace service id or endpoint and a missing `POCKET_PRIVATE_KEY`,
  with its settlement outcome, quoted price, charged or held amount,
  network, payee, validation result, and verification result. Invalid
  buy identity is refused before price check, authorization, or signing,
  and its failed receipt uses safe placeholder values for the invalid
  fields. Receipts are validated for possible mode, outcome,
  validation, verification, amount, and payment-response combinations,
  including charged never exceeding quoted, settled or held charges
  equalling the quote, and a settled receipt carrying a payment
  response consistent with its network, charge, payee, service, and
  endpoint. A settlement-unknown receipt may carry the decoded response
  that failed to prove settlement, or the malformed marker; other
  outcomes carry no payment response. Receipts are then cloned and
  frozen, so mutating a returned receipt cannot change stored totals.
  Duplicate ids are refused in memory, after a restart, and across
  instances: before every file append the existing ids are loaded from
  the file under a cross-process lock file beside it, and instances
  pointing at the same file share one append queue within the process.
  If the JSON-lines append fails, the frozen receipt stays held in
  memory only, is listed by `unpersistedEntries()`, and a persistence
  error carrying it is thrown. `entries()` and
  `totalChargedAtomic()` cover this instance only, not receipts loaded
  from the file. A crash during append can leave a partial final line,
  which the reader rejects loudly, a crashed writer can leave a lock
  file that blocks appends until it is 30 seconds old, and a
  memory-only receipt does not survive process exit.
- Timeouts, response-size limits, and redirect refusal, including HTTP
  300 and 305, on every network path: discovery, price check,
  verification, and live calls. Defaults are 15 seconds and 1 MiB,
  configurable through `httpLimits`. A timeout above 2,147,483,647 ms
  is refused with a clear error instead of overflowing the platform
  timer. When the deadline fires on a
  stalled response body, the body reader is cancelled so the stream is
  released even if the fetch implementation ignores abort. The deadline
  timer stays referenced while a request is pending, so it fires on
  Node 20, 22, and 24 instead of letting the event loop empty.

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
caller-supplied headers. A capture bound to a
different call is refused and receipted. Label captured data honestly, with its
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
  FAIL: null, SKIPPED, an unknown status, or a malformed shape fails
  closed and withholds the data.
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
empty-event-loop, redirect, and oversized-response limits.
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
