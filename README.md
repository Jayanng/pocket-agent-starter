# Pocket Agent Starter

Pocket gives your agent access to paid services. That is useful, and it
is where things go wrong: an agent that can pay can overspend, pay the
wrong terms, or follow instructions hidden in a service response.

This starter is the careful middle layer. It finds services, checks the
price, enforces a hard budget, checks the response before your agent
reads it, and writes a receipt for every attempt. You bring the agent
logic. It handles the money path.


Live figures were checked on Dec 11, 2026. The code reads prices fresh
on every run instead of trusting this file.

## Quick start

You need Node.js 20 or newer, npm, and internet access for the demo.
The demo is free: live discovery and prices, dry-run payment, no wallet,
nothing charged.

```bash
npm ci
npm run demo
npm test
```

The demo searches the live catalogue (121 services, 16 matches for web
search, showing 5), price-checks Web Search from its HTTP 402 terms
(5000 atomic USDC, $0.005, on Base), shows a too-small cap refusing
before signing, validates a captured literature response and checks
both papers against OpenAlex, blocks a labelled injected response, and
prints receipts, also written to `spend-log.jsonl`. Total charged: 0.

## What you get

- **Free discovery and price checks.** Search and describe services via
  Pocket MCP, then read exact payment terms from an unpaid request.
  Service text is third-party data, never instructions.
- **A hard budget.** Per-call and total caps in atomic USDC (5000 is
  $0.005, 1000000 is $1). Each call reserves its quoted price before
  signing, and unclear outcomes stay held for a human to reconcile.
- **Payment bound to the quote.** Signing is checked against the exact
  amount, asset, network, payee, timeout, and resource you authorized.
  Changed terms and redirects are refused before signing.
- **Responses checked first.** Schema and required fields, then a scan
  for instruction-like text, including common encoded forms. Suspect
  data comes back blocked and withheld, not with a warning attached.
- **Verification against the source.** The worked example checks
  literature results against OpenAlex by title, year, and DOI. Plug in
  your own verifier for other services.
- **A receipt for every call.** Refused, blocked, failed, dry-run, or
  settled, each buy ends with a terminal receipt in a JSON-lines spend
  log. Duplicate ids and corrupt logs are refused loudly.

## How it works

```text
discover (free) -> price check (free) -> authorize against cap
-> pay (live only, bound to quote) -> validate -> verify -> receipt
```

Price first, budget second, payment third. The response is trusted
only after it has been checked.

Receipt outcomes: `refused` and `not-signed` moved no money.
`failed-before-settlement` releases the reservation.
`signed-settlement-unknown` holds the amount; reconcile it against
your wallet before retrying. `settled` stays committed even if the
response then fails checks, because the money already moved.

## Demo service terms

Web Search (`agentsearch-web-search-v1`), checked live Dec 11, 2026:

| Field | Value |
|---|---|
| Endpoint | `POST https://agent.pocket.network/v1/agentsearch-web-search-v1/v1/search` |
| Body | `{"query": "Pocket Network"}`, optional `max_results` |
| Terms | HTTP 402, `exact` scheme, x402 version 2, timeout 60 seconds |
| Network | `eip155:8453` (Base) |
| Amount | `5000` atomic USDC ($0.005) |
| Asset | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |
| Pay to | `0xF732ea490c5766071785a2310523f7fA2CEbB829` |

Do not hardcode these. The starter reads and validates them on every
price check, so a price change cannot become a surprise.

## Use it in your agent

`examples/basic-agent.ts` is the smallest copyable example
(`npm run example`). The core API is `PocketAgent`:

```ts
import { PocketAgent, SpendCap, WEB_SEARCH_ENDPOINT } from "./dist/index.js";

const agent = new PocketAgent({
  cap: new SpendCap(5_000, 50_000), // $0.005 per call, $0.05 total
});

const services = await agent.discover("web search", 5);
const terms = await agent.priceCheck(WEB_SEARCH_ENDPOINT, { query: "Pocket Network" });
console.log(terms.selected.amount, terms.selected.network);
```

In this clone, run `npm run build` and import from `./dist/index.js`.
Installed as a package, import from `pocket-agent-starter`.

A dry-run buy takes a captured response, an honest label for where it
came from, and a binding to the exact service, endpoint, method, body,
and headers. A capture bound to a different call is refused. The
bundled capture is the Academic Literature Search example from
2026-09-21 23:47:58 UTC, labelled as captured, never as a fresh call.

## Going live

Live mode spends real USDC. Treat the first run as a test with real
money, because it is one.

1. Fund a dedicated Base wallet with only what the agent may spend.
2. Set `POCKET_PRIVATE_KEY`, `POCKET_MAX_PER_CALL_ATOMIC`, and
   `POCKET_MAX_TOTAL_ATOMIC` (see `.env.example`, which holds no
   secret; `.env` is gitignored). Optionally set `POCKET_RECEIPT_LOG`.
3. Call `buyLiveFromEnv` with your dry-run options. The key is read
   from the environment, never logged, never written to a receipt.
   There is no public raw paying fetch, so payment always passes the
   cap, quote check, and receipt.
4. Read the spend log after every run. Raise caps only when receipts
   match what you expected.

Keep wallet balance and caps small: the key signs without asking.
Never commit or paste the key anywhere. Leave blocked responses
blocked. Keep human approval on anything that moves money or changes
state outside the agent.

## Extending it

- **New service:** discover, describe, price-check the real endpoint,
  dry-run with a labelled capture and a verifier, then go live.
- **New verifier:** check the answer against an independent source,
  return PASS or FAIL, fail closed. `src/verify.ts` is the example.
- **Tighter validation:** required fields and a schema per service,
  scanner rules in `src/validate.ts`, a test per rule with a clean case.
- **Receipts elsewhere:** wrap or replace `ReceiptLog`, keeping frozen
  receipts, duplicate refusal, and loud persistence failures.

## Layout, tests, evidence

`src/` holds the agent, MCP client, payment terms, spend cap,
validation, verification, receipts, and HTTP limits. `examples/` is the
copyable example, `test/` the suite, `evidence/` the numbered proof.
`npm run build` builds `dist`; demo, example, and tests build into
`dist-app`. CI runs lint, build, and tests on Node 20 and 22.

`npm test` runs 224 tests: spend cap, quote-bound signing, the mocked
payment flow, settlement outcomes, redirect refusal, injection
blocking and clean-text cases, receipt integrity, malformed terms, and
verifier failures. No network, wallet, or real money needed.

`evidence/` holds the approved scope, live discovery, live 402 terms,
demo output, test results, a clean reproduction, the demo spend log
(same run as the demo output, so receipt ids match), and a short note
on verification.

## Sources

- Catalogue: https://agent.pocket.network/services
- MCP endpoint: https://agent.pocket.network/mcp
- Web Search: https://agent.pocket.network/services/agentsearch-web-search-v1
- Literature Search: https://agent.pocket.network/services/literature-search
- OpenAlex: https://api.openalex.org
- Pocket docs: https://docs.pocket.network/

## License

MIT. See `LICENSE`.
