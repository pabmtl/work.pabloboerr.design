# Pablo Boerr Private Portfolio

A minimal Cloudflare Worker portfolio with one shared password, no database, and protected portfolio assets.

## Security Model

The Worker executes before Cloudflare serves any asset. It reads the shared password from an encrypted Cloudflare runtime secret and issues a signed, HTTP-only cookie after login. The portfolio page and product image are not returned without a valid cookie.

Changing `PORTFOLIO_PASSWORD` invalidates all existing sessions automatically, so rotating the password does not require a user list or database.

The gate also sends `X-Robots-Tag: noindex, nofollow, noarchive`, serves a blocking `robots.txt`, rate-limits login attempts, and keeps sessions to 12 hours.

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

- `PORTFOLIO_PASSWORD`: the strong shared password you will give visitors
- `SESSION_SECRET`: output from `openssl rand -base64 48`
- `ALLOWED_HOST`: optional, set to `work.pabloboerr.design` after the custom domain is connected

Do not add the password to GitHub or a plaintext variable. Cloudflare Secret values are encrypted and hidden in its dashboard after saving.

## Weekly Password Rotation

Replace the `PORTFOLIO_PASSWORD` runtime secret in Cloudflare with the new shared password and deploy a new Worker version if Cloudflare requests it. Old browser sessions fail immediately because the password is part of the cookie-signing key.

## Local Development

Install dependencies, copy `.dev.vars.example` to `.dev.vars`, fill in local test secrets, and run:

```sh
npm install
npm run dev
```

`.dev.vars` is excluded from Git.

## Additional Protection

For maximum protection:

1. Connect `work.pabloboerr.design` as a custom domain.
2. Set `ALLOWED_HOST=work.pabloboerr.design` as a plaintext runtime variable.
3. Disable the `workers.dev` route in Cloudflare and keep `workers_dev=false` if you add that setting later.
4. Optionally add Cloudflare Turnstile to the login form if the URL is shared broadly.
