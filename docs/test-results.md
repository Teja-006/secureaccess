# Test Results

**Status: NOT RUN in the generation environment.** Do not interpret this file as evidence that tests passed.

Run from `backend/` after installing dependencies:
```powershell
pytest -q
```

| Test area | Expected result | Actual result |
|---|---|---|
| Argon2 hash and verify | Correct password succeeds; incorrect password fails | NOT RUN |
| Password minimum length | Short password rejected | NOT RUN |
| MongoDB integration | App starts only when configured DB is reachable | NOT RUN |
| Login / session | Valid login succeeds; invalid login fails | NOT RUN |
| RBAC | Protected endpoints reject unauthorized roles | NOT RUN |
| Vault encryption | Persisted value differs from plaintext; authorized reveal returns original | NOT RUN |
| MFA | Enrollment code verified and MFA required at login | NOT RUN |
| Audit events | Security actions recorded without secret values | NOT RUN |

Manual browser checklist:
- [ ] Administrator can sign in.
- [ ] Dashboard counts reflect MongoDB records.
- [ ] User creation and role assignment obey RBAC.
- [ ] Vault list never displays plaintext secrets.
- [ ] Reveal works only for authorized roles.
- [ ] MFA enrollment QR code scans in an authenticator app and verification enables MFA.
- [ ] Audit log is read-only through the application.
- [ ] Mobile layout remains usable.
