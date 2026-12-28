# ApnaBazaar — Backend (API & Business Logic Tier)

**"Aapka Poora Bazaar, Ab Online."**

Application & Business Logic tier for the **ApnaBazaar** 3-tier hyperlocal multi-vendor marketplace.

## Architecture
- `server.ts` — Express REST API controllers, `zod` validation, `express-rate-limit`, health endpoint (`/api/health`), and production static/SPA serving
- `src/server/services/marketplaceService.ts` — Business logic service layer (public config, categories, category-to-shop resolution, product discovery)
- `src/server/auth.ts` — `scrypt` password hashing, HMAC-SHA256 Bearer tokens, OTP verification, and RBAC middleware
- `src/server/helpers.ts` — Pricing, commission, coupon, CSV bulk import, and audit log helpers
- `src/server/db.ts` — Atomic transactional runtime store (`data/marketplace.json`)
- `src/server/seed.ts` — Seed data generator for Shyamgarh (`458883`) and nearby villages
- `src/server/types.ts` — Shared server domain types
- `docs/schema.sql` — PostgreSQL migration DDL

## Environment Variables
Copy `.env.example` to `.env`:
- `NODE_ENV=production`
- `PORT=3000`
- `JWT_SECRET=<at least 16 chars; generate with openssl rand -hex 32>`
- `APP_URL=https://your-domain.com`

## Commands
```bash
npm install
npm run lint     # TypeScript check (tsc --noEmit)
npm run start    # Runs server.ts on port 3000
```

Health check: `GET /api/health` → `{"ok":true,"service":"apnabazaar","architecture":"3-tier"}`

Related repositories:
- Frontend: `https://github.com/lakshyaright/apnabazar-dashboard`
- Database: `https://github.com/lakshyaright/apnabazar-database`
