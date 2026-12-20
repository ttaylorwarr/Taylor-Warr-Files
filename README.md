# Taylor-Warr-Files# Family Vault
Private, invite-only photo and document site. Cloudflare Workers + D1 (accounts) + R2 (files).
Passwords: PBKDF2-SHA256. Optional 2-step login (authenticator app). Login lockout. Sessions in HttpOnly cookies.

## Deploy (one time)
1. `npm install`
2. `npx wrangler login`
3. `npx wrangler r2 bucket create family-vault-files`
4. `npx wrangler d1 create family-vault` -> paste the database_id into wrangler.jsonc
5. `npx wrangler d1 execute family-vault --remote --file=schema.sql`
6. `npx wrangler secret put SETUP_TOKEN`  (type any long random phrase; you'll need it once)
7. `npx wrangler deploy`
8. Open the URL it prints, enter the setup token, create your admin account, then turn on 2-step login under Account.
9. Account -> Invite someone -> send the link to family.

Later updates: push to GitHub and connect the repo in Cloudflare (Workers & Pages -> Create -> Import a repository), or run `npx wrangler deploy`.

## Limits
- Uploads max 100 MB each. R2 free tier: 10 GB; after that about $0.015/GB/month.
- Photos are shown full size (no thumbnails yet).
