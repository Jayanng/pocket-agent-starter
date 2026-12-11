# Pocket Agent Starter

Pocket gives your agent access to a catalogue of paid services. That is
useful, and it is also where things can go wrong. An agent that can pay
for API calls can overspend, pay the wrong terms, or treat text inside a
service response as an instruction.

This starter is the careful middle layer. It finds services, checks the
price before paying, enforces a hard budget, checks the response before
your agent sees it, and writes a receipt for every attempt. You bring
the agent logic. The starter handles the money path.

The demo is free. It uses live discovery and live prices, but it runs in
dry-run mode, so no wallet is needed and nothing is charged.


All live figures below were checked on Dec 11, 2026. Prices can change,
so the code reads them fresh on every run instead of trusting this file.

## Quick start

You need Node.js 20 or newer, npm, and internet access for the demo.

```bash
npm ci
npm run demo
npm test
```

The demo walks through the whole idea:

1. It searches the live Pocket catalogue for web search services. The
   catalogue listed 121 services when checked on Dec 11, 2026, and the
   search returned 16 matches, showing 5.
2. It price-checks Web Search with an unpaid request and reads the
   payment terms from the HTTP 402 response: 5000 atomic USDC, which is
   $0.005, on Base.
3. It tries a call against a cap that is too small, so you can see the
   refusal happen before anything is signed.
4. It runs a dry-run buy using a captured literature search response,
   validates it, and checks both papers against OpenAlex.
5. It feeds a clearly labelled injected response through the same path
   and shows the data being blocked and withheld.
6. It prints the receipts and writes them to `spend-log.jsonl`.

Nothing is charged at any point. Total charged in the demo is 0.

## What you get

**Discovery and price checks are free.** The starter talks to the Pocket
MCP tools at https://agent.pocket.network/mcp to search and describe
services, then makes an unpaid request to read the exact payment terms.
Your agent learns the price before it commits to anything. Service names
and descriptions come from third parties, so the starter treats them as
data to display, never as instructions to follow.

**A budget the agent cannot talk its way past.** You set a per-call cap
and a total cap in atomic USDC units, where 5000 is $0.005 and 1000000
is $1. Each call reserves its quoted price before signing. A reservation
can be settled once, by its own call only, so calls cannot release or
spend each other's budget. If a payment may have gone through but the
outcome is unclear, the money stays held until a human reconciles it.
That is deliberate. Releasing it quietly is how budgets get spent twice.

**Payment bound to the quote.** In live mode, signing is checked against
the exact terms you authorized: amount, asset, network, payee, timeout,
and resource. If the second payment challenge changes any of them, the
call is refused before signing, even if the new price is still inside
your cap. Redirects are refused too, so a payment signature is never
forwarded to a different origin.

**Responses checked before your agent reads them.** The envelope shape
and your required fields are validated first. Then every string in the
response is scanned for instruction-like text, including common encoded
and obfuscated forms. If something looks like an injection, the result
comes back blocked with the data withheld, not handed over with a
warning attached. The scanner is a strong defense layer, not a
guarantee, so keep your schema checks strict and verify answers against
their source where you can.

**Verification against the source.** Validation asks whether a response
is safe to use. Verification asks whether it is true. The worked example
checks literature results against OpenAlex, comparing title, year, and
DOI. Citation counts are reported but never used as the pass rule,
because they move over time. You can plug in your own verifier for other
services.

**A receipt for every call.** Refused, blocked, failed, dry-run, or
settled, every buy ends with a terminal receipt recording the service,
quoted price, amount charged or held, network, and the validation and
verification results. Receipts are written to a JSON-lines spend log,
duplicate ids are refused, and a corrupt log stops appends instead of
being quietly overwritten. If a receipt cannot be saved, you get an
error and the receipt is held in memory so it is not lost silently.

## How it works

```text
your agent
  |
  |-- discover (free) --------> Pocket MCP search and describe
  |-- price check (free) -----> unpaid request, HTTP 402 terms
  |-- authorize --------------> spend cap reservation, or refusal
  |-- pay (live only) --------> x402, signing bound to the quote
  |-- validate ---------------> schema check and injection scan
  |-- verify -----------------> check the answer against its source
  `-- receipt ----------------> every call, including failures
```

The order is the point. Price first, budget second, payment third, and
the response is only trusted after it has been checked.

Settlement outcomes are explicit in every receipt:

- `refused` and `not-signed` mean nothing was signed and no money moved.
- `failed-before-settlement` releases the reservation.
- `signed-settlement-unknown` holds the quoted amount. Reconcile it
  against your wallet before retrying.
- `settled` means the payment response proved settlement against the
  quote. The spend stays committed even if the response then fails
  validation or verification, because the money already moved.

## The service used in the demo

Web Search, service id `agentsearch-web-search-v1`, checked live on
Dec 11, 2026:

- Endpoint: `POST https://agent.pocket.network/v1/agentsearch-web-search-v1/v1/search`
- Body: `{"query": "Pocket Network"}`, with an optional `max_results`
- Unpaid response: HTTP 402, terms in the `payment-required` header
- Scheme: `exact`, x402 version 2
- Network: `eip155:8453` (Base)
- Amount: `5000` atomic USDC, which is $0.005
- Asset: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (USDC on Base)
- Pay to: `0xF732ea490c5766071785a2310523f7fA2CEbB829`
- Timeout: 60 seconds

Do not hardcode these values into your own logic. The starter reads and
validates them on every price check, which is what keeps a price change
from becoming a surprise.

## Use it in your agent

`examples/basic-agent.ts` is the smallest copyable example. Run it with
`npm run example`. The core API is `PocketAgent`:

```ts
import { PocketAgent, SpendCap, WEB_SEARCH_ENDPOINT } from "./dist/index.js";

const agent = new PocketAgent({
  cap: new SpendCap(5_000, 50_000), // $0.005 per call, $0.05 total
});

const services = await agent.discover("web search", 5);
const terms = await agent.priceCheck(WEB_SEARCH_ENDPOINT, { query: "Pocket Network" });
console.log(terms.selected.amount, terms.selected.network);
```

Inside this clone, build first with `npm run build` and import from
`./dist/index.js`. If you install the package, import from
`pocket-agent-starter`.

For a dry-run buy, you pass a captured response, a label saying where it
came from, and a binding naming the exact service, endpoint, method,
body, and headers the capture belongs to. A capture bound to a different
call is refused. Label captured data honestly, with its date, and never
present it as a fresh paid call. The bundled example is the Academic
Literature Search service page example, captured 2026-09-21 23:47:58
UTC. The injected example is a test fixture, made to show the attack
shape, and it is labelled that way wherever it appears.

## Going live

Live mode spends real USDC. Treat the first run as a test with real
money, because it is one.

1. Create a dedicated wallet for the agent and fund it on Base with only
   what the agent may spend. One Web Search call needs $0.005 USDC, plus
   a small buffer. Keep the rest of your funds somewhere else.
2. Set the key and caps in your environment:

   ```bash
   export POCKET_PRIVATE_KEY="0x..."
   export POCKET_MAX_PER_CALL_ATOMIC=5000
   export POCKET_MAX_TOTAL_ATOMIC=50000
   ```

   The cap variables take effect through `createPocketAgentFromEnv()` or
   `PocketAgent.fromEnv()`. `POCKET_RECEIPT_LOG` optionally sets the
   receipt file. See `.env.example`. It contains no secret, and `.env`
   is gitignored.
3. Call `buyLiveFromEnv` with the same options you used for
   `buyDryRun`. The key is read from the environment, never logged, and
   never written to a receipt. There is no public export for the raw
   paying fetch, so live payment always goes through the cap, the quote
   check, and the receipt.
4. Read the spend log after every run. Raise the cap only when the
   receipts match what you expected.

A few rules worth keeping:

- The wallet balance and the cap are your real limits. The key signs
  without asking, so keep both small.
- Never commit the key, log it, or paste it into code, issues, or chat.
- If validation blocks a response, leave it blocked. Do not retry it
  into your agent with softer wording.
- Keep human approval on anything that moves money or changes state
  outside the agent.

## Extending it

- **Add a service.** Discover it, describe it, price-check its real
  endpoint and body shape, then run a dry-run buy with a labelled
  captured response and a verifier for its data source. Go live only
  after the dry-run path passes.
- **Add a verifier.** Write a function that checks the answer against an
  independent source and returns a PASS or FAIL result. `src/verify.ts`
  is the worked example. Say exactly which fields you check, and fail
  closed when the source cannot confirm them.
- **Tighten validation.** Add required fields and a data schema per
  service, and add scanner rules for your domain in `src/validate.ts`.
  Add a test for every new rule, with a clean case that still passes.
- **Change the budget.** Caps are constructor arguments or environment
  variables, in atomic units.
- **Store receipts elsewhere.** `ReceiptLog` writes JSON lines. Wrap it
  or replace it with your own writer, keeping the same receipt fields,
  frozen receipts, duplicate refusal, and loud persistence failures.

## Project layout

```text
src/agent.ts      PocketAgent: discover, price-check, dry-run buy, live buy
src/mcp.ts        Free MCP discovery and describe client
src/x402.ts       Payment terms, quote policy, and the internal live fetch
src/spend.ts      Hard spend cap with reservation tokens
src/validate.ts   Envelope checks and injection quarantine
src/verify.ts     OpenAlex cross-check for literature works
src/receipts.ts   Receipts and the JSON-lines spend log
src/http.ts       Timeouts and response-size limits
src/types.ts      Shared public types
src/fixtures.ts   Labelled captured example and injected test fixture
src/demo.ts       The dry-run demo
examples/         Smallest copyable agent example
test/             Test suite, no network or wallet required
evidence/         Numbered proof from the verified build
```

`npm run build` builds the library into `dist` with type declarations.
The demo, example, and tests build separately into `dist-app`.
`npm run lint` typechecks strictly and runs the repo lint checks. CI runs
install, lint, build, and tests on Node 20 and 22.

## Tests and evidence

`npm test` runs 224 tests. They cover the spend cap, quote-bound
signing, the mocked end-to-end payment flow, settlement outcomes,
redirect refusal, injection blocking and clean-text false positives,
receipt integrity and locking, malformed payment terms, and verifier
failures. Tests use fakes and a throwaway in-memory key. They need no
network, no funded wallet, and no real money moves.

The `evidence/` folder holds the proof in order: the approved scope,
live discovery, the live 402 terms, demo output, test results, a clean
reproduction from a fresh copy, the demo spend log, and a short note on
limits and verification. The demo output and spend log come from the
same run, so the receipt ids match.

## Sources

- Pocket services catalogue: https://agent.pocket.network/services
- Pocket MCP endpoint: https://agent.pocket.network/mcp
- Web Search service: https://agent.pocket.network/services/agentsearch-web-search-v1
- Academic Literature Search: https://agent.pocket.network/services/literature-search
- OpenAlex API: https://api.openalex.org
- Pocket docs: https://docs.pocket.network/

## License

MIT. See `LICENSE`.
