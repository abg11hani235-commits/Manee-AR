# Manee (مَنيع) — Arabic RTL + English Security Console

SaaS-grade Next.js (App Router) + TypeScript + Tailwind CSS security console for **Manee (مَنيع)**.

## Features
- **Arabic RTL First (`dir="rtl"`) + Instant `AR / EN` Switcher** (`IBM Plex Sans Arabic` + `JetBrains Mono`).
- **Live Firewall Playground:** 4 one-click MENA & prompt-injection presets driving a live 3-stage pipeline visualizer (Threat & Dialect Analysis -> Encrypted Vault Output -> Streaming Re-hydration Preview).
- **Security Overview & Compliance:** Live KPIs from `GET /v1/audit/summary`, Protected PII distribution bars, and KSA PDPL / UAE PDPL / Egypt Law 151/2020 / GDPR readiness indicators.
- **Live Audit Log:** Action-filterable (`ALL`, `BLOCK`, `REDACTED`, `ALLOW`) + searchable table displaying zero-plaintext-PII masked previews from `GET /v1/audit/events`.
- **Quick Integration:** Copy-ready Python SDK, OpenAI Proxy client, and `curl` snippets.

## Local Development

1. Start the Manee FastAPI backend (from the repository root):
   ```bash
   uvicorn manee.proxy.app:app --reload --port 8000
   ```
2. Start the Next.js Security Console:
   ```bash
   cd frontend
   cp .env.example .env.local
   npm install
   npm run dev
   ```
3. Open [http://localhost:3000](http://localhost:3000).

## Deploying to Vercel
1. Import the repository in Vercel and set **Root Directory** to `frontend`.
2. Add Environment Variable:
   - `NEXT_PUBLIC_MANEE_API_URL=https://your-manee-proxy-domain.com`
3. On your Manee backend deployment, add your Vercel domain to `MANEE_CORS_ORIGINS`:
   - `MANEE_CORS_ORIGINS=https://your-vercel-app.vercel.app,http://localhost:3000`
