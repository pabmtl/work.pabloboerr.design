# Pablo Boerr Private Portfolio

A minimal Cloudflare Worker portfolio with one shared password, no database, and protected portfolio assets.

## Security Model

The Worker executes before Cloudflare serves any asset. It validates a `PBKDF2-SHA-256` password hash stored as a Cloudflare secret and issues a signed, HTTP-only cookie after login. The portfolio page and product image are not returned without a valid cookie.

Changing `PASSWORD_HASH` invalidates all existing sessions automatically, so rotating the password does not require a user list or database.

## Cloudflare Deployment

The Cloudflare Worker project should be connected to the GitHub repository `pabmtl/work.pabloboerr.design`.

In the Cloudflare creation flow:

1. Choose that repository.
2. Use production branch `main`.
3. Leave the build command empty or use `npm install`.
4. Use deployment command `npx wrangler deploy`.
5. Confirm the Worker name is `work-pabloboerr-design`, matching `wrangler.jsonc`.

The app initially deploys to its `workers.dev` address. A custom domain such as `work.pabloboerr.design` can be added after the deployment succeeds.

## Secrets

Before sharing the deployed URL, open the Worker in Cloudflare and add these encrypted secrets under **Settings > Variables and Secrets**:

- `PASSWORD_HASH`: output from `npm run hash-password`
- `SESSION_SECRET`: output from `openssl rand -base64 48`

Do not add the plain password to Cloudflare or GitHub.

## Creating The Shared Password

Generate a strong password hash locally without saving the plaintext value in the repo:

```sh
read -s PORTFOLIO_PASSWORD
export PORTFOLIO_PASSWORD
npm run hash-password
unset PORTFOLIO_PASSWORD
```

Copy the printed `pbkdf2$...` value into the Cloudflare `PASSWORD_HASH` secret.

## Weekly Password Rotation

Run the hash command with the new shared password, replace `PASSWORD_HASH` in Cloudflare, and deploy a new Worker version if Cloudflare requests it. Old browser sessions fail immediately because the password hash is part of the cookie-signing key.

## Local Development

Install dependencies, copy `.dev.vars.example` to `.dev.vars`, fill in local test secrets, and run:

```sh
npm install
npm run dev
```

`.dev.vars` is excluded from Git.

## Additional Protection

For broad sharing, configure a Cloudflare rate-limiting rule or Turnstile challenge on `POST /login`. The Worker intentionally has no database-backed login-attempt store.
