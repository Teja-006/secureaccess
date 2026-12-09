# API Documentation

Interactive OpenAPI documentation is available at `/docs` while the backend is running.

| Method | Endpoint | Purpose | Access |
|---|---|---|---|
| GET | `/api/health` | Health check | Public |
| POST | `/api/auth/login` | Login and create session | Public |
| POST | `/api/auth/logout` | End session | Signed in |
| GET | `/api/auth/me` | Current user | Signed in |
| POST | `/api/auth/register` | Create Viewer account. **Disabled by default** (`ALLOW_SELF_REGISTRATION=false`); admins create users instead | Public (when enabled) |
| GET/POST | `/api/users` | List/create users | Analyst/Admin; Admin for create |
| PATCH | `/api/users/{id}` | Change role/status | Admin |
| GET/POST | `/api/vault` | List/create encrypted secrets | Admin/Developer for create; Analyst can list metadata |
| POST | `/api/vault/{id}/reveal` | Decrypt authorized secret | Admin/Developer |
| DELETE | `/api/vault/{id}` | Delete secret | Admin |
| POST | `/api/mfa/enroll` | Begin TOTP enrollment | Signed in |
| POST | `/api/mfa/verify-enrollment` | Confirm TOTP enrollment | Signed in |
| GET | `/api/dashboard/stats` | Database-derived dashboard metrics | Admin/Analyst/Viewer |
| GET | `/api/dashboard/roles` | Permissions matrix | Admin/Analyst/Viewer |
| GET | `/api/security-events` | Filterable recent audit events | Admin/Analyst |

## Restaurant review (Food Atlas submissions)

| Method | Endpoint | Purpose | Access |
|---|---|---|---|
| GET | `/api/restaurant-review/submissions?status=pending` | List submissions held in Food Atlas (`pending`, `approved`, `rejected`, `withdrawn`, `all`) | Administrator |
| POST | `/api/restaurant-review/submissions/{id}/approve` | Publish a pending submission | Administrator |
| POST | `/api/restaurant-review/submissions/{id}/reject` | Reject with a reason (shown to the submitter) | Administrator |

Each call is relayed to Food Atlas with a one-minute token naming the acting administrator, and recorded as a `RESTAURANT_REVIEW` audit event.

Login (`POST /api/auth/login`) now answers `429` after repeated failures (see `LOGIN_*` settings).

