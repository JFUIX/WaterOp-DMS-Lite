# WaterOp-DMS-Lite | Water distribution management

Owner-operated, multi-tenant water distribution and refill shop SaaS — Lite edition. Daily operations, deliveries, shop refills, customer accounts, worker settlement, inventory, accounts and reports.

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
