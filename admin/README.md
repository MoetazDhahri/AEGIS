# AEGIS Admin: setup guide

AEGIS Admin is the server your company hosts so that every employee machine running AEGIS Studio can report its reviews to you. You see a network map of all machines grouped by site and team, colored by their most severe finding, and you can open any machine to read its reviews and findings.

A deployed reference instance is at **https://aegis-admin.onrender.com/**; only Clerk organization admins can open the dashboard. The login button on the landing page points there.

Each company runs its own copy. Reports go only to your server, never to the AEGIS developers.

The free setup below uses three services. Create the accounts yourself; nothing here creates them for you.

| Service | Role | Free plan notes |
|---|---|---|
| [Clerk](https://clerk.com) | Sign-in for admins (GitHub) | Free tier covers a small team |
| [Neon](https://neon.tech) | Postgres database that keeps the data | Free tier, scales to zero when idle |
| [Render](https://render.com) | Runs the server from `Dockerfile.admin` | Free web service sleeps after 15 minutes idle; the first request after that takes about 30 seconds |

## 1. Clerk (sign-in)

1. Create an application. Under **Social connections**, turn on **GitHub**.
2. Turn on **Organizations**. Create one for your company and invite the people who should administer AEGIS with the **Admin** role. Only organization admins can open the dashboard. As an alternative, list Clerk user ids in `AEGIS_ADMIN_USER_IDS`.
3. In **API keys**, copy the **publishable key** and the **JWT public key** (PEM). The server never needs the Clerk secret key: it checks sign-in tokens itself with the public key.
4. After step 3 below, add your Render address (for example `https://aegis-admin.onrender.com`) to the application's allowed origins.

To use the same sign-in in employees' AEGIS Studio, put the same two keys in the desktop build (`packaging/aegis.defaults.env`, see [packaging/README.md](../packaging/README.md)).

## 2. Neon (database)

Create a project and copy its connection string. It looks like `postgresql://user:password@host/dbname?sslmode=require`. The server creates its tables on first start.

## 3. Render (hosting)

1. Push this repository to GitHub (already done if you are reading it there).
2. In Render choose **New**, then **Blueprint**, and select the repository. Render reads [render.yaml](../render.yaml) and creates two services on the free plan: `aegis-admin` (this dashboard) and `aegis-landing` (the public landing page, a static site with no JavaScript). The landing page needs no variables; its download buttons point at the public `v0.1.0` release assets through `landing/release.json`.
3. Fill in the environment variables it asks for:

| Variable | Value |
|---|---|
| `DATABASE_URL` | the Neon connection string |
| `AEGIS_CLERK_PUBLISHABLE_KEY` | from Clerk |
| `AEGIS_CLERK_JWT_KEY` | the PEM public key from Clerk (one line with `\n` escapes is fine) |
| `AEGIS_ADMIN_PUBLIC_URL` | the service address Render gives you, for example `https://aegis-admin.onrender.com` |
| `AEGIS_ADMIN_COMPANY` | your company name, shown on the dashboard |
| `AEGIS_ADMIN_JURY_CODE` | optional: a read-only access code for a jury or reviewers (at least 12 characters). Leave it unset to turn jury access off |

4. Deploy. `https://<your-service>.onrender.com/healthz` should answer `{"ok": true}`.

## 4. Enroll employee machines

1. Open your admin address and sign in as an organization admin.
2. Go to **Enrollment** and create a token. Choose how long it lasts and how many machines can use it. Copy it: it is shown once.
3. Send employees the server address and the token. In AEGIS Studio they open **Settings**, go to **Company admin**, fill in the address, token, site and team, and click **Connect**.
4. From then on, each machine sends all of its reviews (status, description, findings with explanations, file list) after every change. File contents are never sent. Secrets found in files are masked before anything else happens.

You can rename a machine, move it to another site or team, or remove it from the dashboard. A removed machine stops reporting until it enrolls again.

## Run it locally

```powershell
pip install -e ".[admin]"
aegis admin serve            # http://127.0.0.1:8080, SQLite in .aegis/admin.sqlite when DATABASE_URL is unset
```

## Security notes

- Device keys and enrollment tokens are stored as SHA-256 digests only.
- Every admin request carries a short-lived Clerk session token. It is verified for signature, issuer, expiry and this server's address, and the account must hold the organization admin role.
- Studio sends reports only over `https://` (plain `http` is accepted for `localhost` testing) and follows no redirects.
- Enrollment and reports are rate-limited per address, and request bodies are size-capped.
- The dashboard renders all machine data as text; only Clerk's own script host is allowed on the page.
