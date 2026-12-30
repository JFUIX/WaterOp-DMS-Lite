# WaterOp-DMS-Lite | Water distribution management

**Application URL:** Not yet confirmed for public use. [Source repository](https://github.com/JFUIX/WaterOp-DMS-Lite).

The successful GitHub Pages workflow publishes repository content; it does not deploy the Cloudflare Worker application. The Cloudflare hosting metadata still contains `REPLACE_WITH_NEW_PROJECT_ID`, and no verified public service URL is recorded here. Do not treat the GitHub Pages project page as the running SaaS.

Owner-operated, multi-tenant water distribution and refill shop SaaS — Lite edition. Daily operations, deliveries, shop refills, customer accounts, worker settlement, inventory, accounts and reports.

## Lite edition

Use Lite for a daily overview of deliveries, refills and balances. Open individual records for more detail.

For a local walkthrough, use a sample customer and record one delivery. Compare the outstanding balance and bottle count with the customer ledger before recording a payment. Keep this exercise on the disposable local database.

## Development and verification

Use Node.js 24 and run:

```sh
npm test
npm run build
npm run validate
npm run dev
```

The local preview uses a disposable SQLite fixture and mock identity. It is not production authentication.

## Deployment

This fresh repository is intentionally unbound from the original live project and database. Configure a new project ID in `.openai/hosting.json`, a separate DB binding and a verified identity gateway before deploying. Never expose the core worker directly where public requests can supply trusted identity headers. Preserve all database migrations and keep credentials, backups and customer records outside GitHub.

The verification workflow runs the automated tests and validates the build. Optional scheduled health monitoring uses the `WATEROP_PUBLIC_URL` repository variable. See the [operations runbook](docs/OPERATIONS.md).

### Cloudflare Workers (isolated deployment)

Run `npm test && node scripts/test-cloudflare.mjs` before deploying. Apply migrations to the dedicated D1 database and deploy:

```sh
npx wrangler d1 migrations apply waterop-dms-lite-db --remote
npx wrangler deploy --config wrangler.jsonc
```

Configure Google OAuth web client credentials and an independent session secret in Worker runtime settings, not in GitHub. Use the exact HTTPS callback URL ending in `/oauth/callback`. Enable `MIGRATION_READY=1` only after the isolated database is initialized and Google configuration is verified. This fresh deployment does not copy existing tenant records.
