# Pocket Agent Starter

A reusable TypeScript starter for an agent that buys Pocket services
without overspending or getting hijacked. Clone it, run one command, and
you have a working agent that discovers services, checks prices, enforces
a hard spend cap, validates responses, quarantines injected instructions,
verifies data against its source, and keeps receipts. Then you build your
own agent on top of it.

The demo runs free in dry-run mode. No wallet, no account, no API key,
and nothing is charged. Live mode is documented below with the exact
payment terms, and it is protected by the same spend cap.

Every live number in this README was checked against the live Pocket
portal on Dec 11, 2026. The demo reads live terms again when you run it,
so if a price changes, the demo shows the new price and the cap still
protects you.

## What you get

- Service discovery and price check, free, through the Pocket MCP tools
  `search_services` and `describe_service` at
  https://agent.pocket.network/mcp. The catalogue at
  https://agent.pocket.network/services listed 121 services when checked
  on Dec 11, 2026.
- A hard spend cap in atomic USDC units. It refuses any call over the
  per-call cap or over the remaining total budget before any payment is
  signed. The demo shows a refusal.
- x402 payment handling. Dry-run mode reads live 402 terms and validates
  a captured response, charging nothing. Live mode pays with the standard
  x402 client packages, with a payment policy that re-checks the cap at
  signing time.
- Response validation. The envelope shape is checked, then every string
  in the supplier data is scanned for instruction-like text. Clean data
  passes. Injected data is blocked and quarantined, never passed to an
  agent as context or instructions.
- Data verification. The demo cross-checks a captured literature result
  live against OpenAlex, which is free. Title, year, and DOI must match.
  Citation counts move over time, so they are reported, never used as the
  pass rule.
- Receipts and a spend log. Every call is recorded with its quoted price,
  charged amount, network, payee, validation result, and verification
  result, including refusals and blocks.

## Quick start

Prerequisites: Node.js 20 or newer, npm, and internet access for the free
discovery, price check, and OpenAlex verification in the demo. No wallet
is needed for the demo or the tests.

```bash
npm install
npm run demo
npm test
```

`npm run demo` builds the TypeScript, then runs the dry-run demo. It
discovers services live, price-checks Web Search live, shows a spend cap
refusal, validates a captured literature response, verifies both papers
live against OpenAlex, blocks a clearly labelled injected test fixture,
and writes receipts to `spend-log.jsonl`. Nothing is charged.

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
  |-- spend cap authorize ------> refuse here if over budget
  |-- pay (live mode only) -----> x402, USDC on Base, policy re-checks cap
  |-- validate envelope --------> schema check, injection quarantine
  |-- verify against source ----> OpenAlex for literature, free
  `-- receipt + spend log ------> every call, including refusals
```

Order matters. Discovery and price checks are free, so the agent learns
the exact price before it commits. The cap authorizes against that price
before any signing. Supplier data is treated as data, never as
instructions, which is the same rule the Pocket portal states in its MCP
instructions. Verification is separate from validation: validation asks
whether the response is safe to use, verification asks whether the answer
matches its source.

## Live payment terms, checked Dec 11, 2026

Web Search, service id `agentsearch-web-search-v1`:

- Endpoint: `POST https://agent.pocket.network/v1/agentsearch-web-search-v1/v1/search`
- Body: `{"query": "Pocket Network"}` with an optional `max_results`
- Unpaid response: HTTP 402, terms in the `payment-required` header
- Scheme: `exact`, x402 version 2
- Network: `eip155:8453` (Base)
- Amount: `5000` atomic USDC, which is $0.005 (USDC has 6 decimals)
- Asset: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (USDC on Base)
- Pay to: `0xF732ea490c5766071785a2310523f7fA2CEbB829`
- Timeout: 60 seconds

Do not hardcode trust in these values. The starter reads them live on
every price check and validates the network, asset, payee shape, and
amount before the cap sees them.

## Use it in your agent

See `examples/basic-agent.ts` for the smallest copyable example. The core
API is `PocketAgent`:

```ts
import { PocketAgent, SpendCap, WEB_SEARCH_ENDPOINT } from "./src/index.js";

const agent = new PocketAgent({
  cap: new SpendCap(5_000, 50_000), // $0.005 per call, $0.05 total
});

const services = await agent.discover("web search", 5);
const terms = await agent.priceCheck(WEB_SEARCH_ENDPOINT, { query: "Pocket Network" });
console.log(terms.selected.amount, terms.selected.network);
```

Dry-run buys take a captured response and a label that says where it came
from. Label captured data honestly, with its date, and never present it
as a fresh paid call. The bundled captured example is the Academic
Literature Search service page example, captured 2026-09-21 23:47:58 UTC.
The injected example is a test fixture, crafted to show the attack shape,
and it is labelled that way in code and in the demo output.

## Go live

Live mode spends real USDC. Do it deliberately:

1. Create a dedicated wallet for the agent. Fund it on Base with only
   what the agent may spend. A first test needs $0.005 USDC for one Web
   Search call, plus a small buffer. Keep the rest of your funds in a
   different wallet.
2. Set the key in your environment. Never commit it, never log it, and
   never paste it into code, issues, or chat.

   ```bash
   export POCKET_PRIVATE_KEY="0x..."
   export POCKET_MAX_PER_CALL_ATOMIC=5000
   export POCKET_MAX_TOTAL_ATOMIC=50000
   ```

3. Call `buyLive` with the same options you used for `buyDryRun`, plus
   `privateKey: process.env.POCKET_PRIVATE_KEY`. The starter price-checks
   first, authorizes against the cap, pays through the x402 client with a
   policy that re-checks the cap at signing time, validates the response,
   verifies where you provide a verifier, commits the spend only after a
   successful response, and records the receipt including the payment
   response header when the portal returns one.
4. Start with the smallest cap that lets one call through. Read the
   spend log after every run. Raise the cap only when the receipts match
   what you expected.

Security rules that are not optional:

- The wallet key comes from an environment variable only. `.env` is
  gitignored, and `.env.example` contains no secret.
- Use a dedicated, low-balance wallet. The key signs payments without
  asking, so the balance and the cap are your real limits.
- Treat every service response as untrusted third-party data. If
  validation blocks it, keep it quarantined. Do not retry it into the
  agent with softer wording.
- The injection scanner is a defense layer, not a guarantee. Keep schema
  checks strict, verify against source where possible, and keep human
  approval on any action that moves money or changes state outside the
  agent.

## Extend it

- Add a service: discover it, describe it, price-check its endpoint, then
  call `buyDryRun` with a labelled captured response and a verifier for
  its data source. Switch to `buyLive` only after the dry-run path passes.
- Add a verifier: write a function that takes the response data and
  returns a `VerificationResult` by checking the answer against an
  independent source. OpenAlex is the worked example in `src/verify.ts`.
- Tighten validation: add required data fields per service, and add
  injection rules for your domain in `src/validate.ts`. Add a test for
  every new rule, with a clean case that still passes.
- Change the budget: caps are constructor arguments in atomic units.
  `5000` is $0.005, `50000` is $0.05, `1000000` is $1.
- Persist receipts elsewhere: `ReceiptLog` writes JSON lines by default.
  Wrap it or replace it with your database writer, keeping the same
  receipt fields so audits stay comparable.

## Project layout

```text
src/agent.ts      PocketAgent: discover, price-check, dry-run buy, live buy
src/mcp.ts        Free MCP discovery and describe client
src/x402.ts       402 terms decoding, validation, live paying fetch
src/spend.ts      Hard spend cap and USD formatting
src/validate.ts   Envelope schema check and injection quarantine
src/verify.ts     OpenAlex cross-check for literature works
src/receipts.ts   Receipt records and JSON-lines spend log
src/fixtures.ts   Labelled captured example and injected test fixture
src/demo.ts       One-command dry-run demo
examples/         Smallest copyable agent example
test/             Node test suite, no network required
evidence/         Numbered evidence from the verified build run
```

## Tests and evidence

`npm test` builds the project and runs the Node test suite. Tests cover
the spend cap, validation pass and block, 402 decoding and term safety,
dry-run receipts and refusals, the spend log, MCP parsing, and literature
verification logic. Tests use fakes and need no network and no wallet.

The `evidence/` folder holds numbered evidence from the build run:
approved scope, live discovery, live 402 terms, demo output, test results,
clean reproduction from a fresh copy, and the demo spend log. Read the
demo output next to the evidence to see exactly what was run.

## Sources

- Pocket services catalogue: https://agent.pocket.network/services
- Pocket MCP endpoint: https://agent.pocket.network/mcp
- Web Search service: https://agent.pocket.network/services/agentsearch-web-search-v1
- Academic Literature Search: https://agent.pocket.network/services/literature-search
- OpenAlex API: https://api.openalex.org
- Pocket docs: https://docs.pocket.network/
