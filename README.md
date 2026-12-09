# SASIYA HOST V2

Central Heroku app manager with admin/customer accounts, email-based app assignment, per-customer app limits, ZIP deployment, runtime logs and admin audit logs.

## Setup

1. Install Node.js 20 or newer.
2. Create a MongoDB database and copy its connection string.
3. Copy `.env.example` to `.env`.
4. Fill in `MONGODB_URI`, `HEROKU_API_KEY`, `SESSION_SECRET`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD`.
5. Run:

```bash
npm install
npm start
```

Open `http://localhost:3000`.

## Environment

- `PORT`: web server port.
- `MONGODB_URI`: MongoDB connection string.
- `HEROKU_API_KEY`: server-side Heroku Platform API token.
- `SESSION_SECRET`: random secret, minimum 32 characters.
- `ADMIN_EMAIL`: first admin email.
- `ADMIN_PASSWORD`: first admin password (minimum 12 characters).
- `APP_BASE_URL`: public base URL (reserved for deployment configuration).
- `MAX_UPLOAD_MB`: ZIP upload limit, default 50 MB.

The first admin is created automatically if the email does not already exist. Keep `.env` private and never commit it.

## Workflow

1. Log in as admin.
2. Create a customer account using their email and a temporary password.
3. Set the customer's app limit.
4. Create a Heroku app and assign it to that customer's email.
5. The customer logs in and sees only their assigned apps.
6. Customer uploads a Node.js ZIP. ZIP must contain `package.json` at its root and a `start` script.
7. Customer can inspect app status and recent runtime logs.

## Important

- Customers do not need Heroku accounts. The server uses the single Heroku API token.
- The admin must raise a customer's app limit before assigning more apps than the current limit.
- ZIP deployment uses Heroku's Sources and Build API. Heroku's API and account plan/limits determine whether an app can be created and built.
- Heroku runtime log sessions are finite snapshots in this panel, not a persistent log archive.
- Build output can be checked using the build ID returned after upload; the UI shows the ID for support/reference.
- This starter does not implement payment processing, email delivery, password-reset email, or live streaming logs. Give temporary passwords to customers through a private channel and ask them to change them outside this starter's current UI.
- Before public commercial use, add HTTPS, a strong production session configuration, CSRF token protection, account recovery, email verification, deployment quotas, malware scanning, and operational monitoring. Never expose the Heroku token to the browser.
