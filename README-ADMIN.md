# GETMODDEVICE Admin infrastructure

This branch adds the first server-side admin foundation. It does not modify the production GitHub Pages site.

## Components

- `admin/index.html`: responsive HTML/CSS/Vanilla JS dashboard.
- `workers/admin-api/src/index.js`: Cloudflare Worker API with GitHub OAuth, signed HttpOnly session cookie, CSRF checks, allowlisted GitHub login, D1 CRUD and audit logging.
- `wrangler.jsonc`: Worker entrypoint, static asset binding and D1 binding.

## Required Cloudflare Worker secrets

Set these as **Worker runtime secrets**, never in Git:

- `GITHUB_CLIENT_ID`: GitHub OAuth App client ID.
- `GITHUB_CLIENT_SECRET`: GitHub OAuth App client secret.
- `SESSION_SECRET`: a cryptographically random secret (at least 32 bytes).
- `GITHUB_CALLBACK_URL`: `https://getmoddevice-admin.getmoddevice.workers.dev/auth/callback`.

Allowed GitHub login is hard-coded to `getmoddevice` (the site owner account). If the intended admin account differs, change this allowlist only after confirming the correct GitHub login.

## GitHub OAuth App

Create an OAuth App under the intended GitHub account:
- Homepage URL: `https://getmoddevice-admin.getmoddevice.workers.dev`
- Authorization callback URL: `https://getmoddevice-admin.getmoddevice.workers.dev/auth/callback`
- Scope requested: `read:user` only.

## D1

The schema expected by the Worker is the `content_records` and `admin_audit_logs` tables already created in the D1 console. D1 binding must be named `DB` and use database ID `23c1d561-c0e8-45ca-af03-a600d5ca7b6f`.

## Deployment

The Cloudflare Worker currently created from the dashboard must be connected to this repository using the `admin-panel-foundation` branch and the root `wrangler.jsonc` configuration. Confirm that the Worker build uses this branch and `npx wrangler deploy` before deploying. The current dashboard-created Worker should not be assumed to run this source until a deployment from this branch is verified.

Set the four runtime secrets in Worker Settings → Variables and Secrets. Keep production deployment paused until secrets and OAuth callback are configured.

## Security notes

- Session cookie is `HttpOnly; Secure; SameSite=Lax` and HMAC-signed.
- Mutating API requests require same-origin and CSRF token.
- GitHub OAuth user identity is checked against the `getmoddevice` allowlist.
- Do not expose OAuth client secret or session secret in browser code, Git history, issue comments, or chat.
