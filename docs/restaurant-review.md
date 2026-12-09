# Restaurant review: connecting SecureAccess to Food Atlas

SecureAccess is the admin console where Food Atlas restaurant submissions are approved or rejected.
It stores **no restaurant data**: submissions live in Food Atlas' own database, and SecureAccess asks
Food Atlas for them, server to server.

```
Admin browser --(SecureAccess login)--> SecureAccess backend --(signed 60s token)--> Food Atlas backend
                                              |                                            |
                                        audit_events (who/what/when)        restaurant_submissions + restaurants
```

## Why this design
* **Separate databases and permissions.** Neither project can read the other's database.
* **Food Atlas never depends on SecureAccess** for browsing or submitting.
* **Asymmetric signing.** SecureAccess signs with a private key only it holds. Food Atlas holds the public
  key, so a breach of Food Atlas cannot be used to forge an admin approval.
* **Two records of every decision.** Food Atlas stores who decided (inside the submission); SecureAccess
  stores an audit event. If one is lost, the other remains.

## One-time setup
1. Generate the key pair (from `backend/`):
   `python -m app.scripts.generate_signing_keys`
2. Put `ADMIN_SIGNING_PRIVATE_KEY=...` in the **SecureAccess** backend settings (secret, never commit).
3. Put `SECUREACCESS_PUBLIC_KEY=...` in the **Food Atlas** backend settings.
4. Set `FOOD_ATLAS_API_URL` in SecureAccess (e.g. `http://localhost:8000` locally, `https://...` in production).
5. Create the first admin: `python -m app.scripts.create_admin` (see setup guide). Administrators create
   other users from the Users page; public self-registration is off.
6. Recommended in production: enable MFA for administrators and set `REQUIRE_MFA_FOR_REVIEW=true`.

## Local test walk-through
1. Start MongoDB, then Food Atlas backend (port 8000), Food Atlas frontend (5173).
2. Start SecureAccess backend (port 8001: `uvicorn app.main:app --port 8001`) and frontend on another port
   (`npm run dev -- --port 5174`, with `VITE_API_URL=http://127.0.0.1:8001`). Add `http://localhost:5174` to
   SecureAccess' `CORS_ORIGINS`.
3. In Food Atlas, sign in, **Add a place**. Check it is **not** on Explore or Map, and shows as pending in My submissions.
4. In SecureAccess, sign in as the administrator, open **Restaurant review**, approve it.
5. It now appears on Explore and Map. My submissions shows **Approved**. Audit events shows
   `RESTAURANT_REVIEW / approve_restaurant / SUCCESS` with your username.

## If something is down
| Situation | Effect |
|---|---|
| SecureAccess down | Food Atlas works fully. Submissions wait as pending. |
| Food Atlas down | Review page shows "Food Atlas is unreachable". Retry later; nothing is lost. |
| Free host asleep | First request can take ~30-50 s. The client waits up to `FOOD_ATLAS_TIMEOUT_SECONDS`. |
| Crash between "decision saved" and "published" | Item shows as approved but unpublished; press **Finish publishing** (safe to repeat). |

## Behind a proxy
Start uvicorn with `--proxy-headers` so login throttling sees each visitor's real IP, not the proxy's.
