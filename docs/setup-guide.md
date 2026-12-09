# Setup Guide

1. Install Python 3.12+, Node.js 20+, and MongoDB Community Server (or configure MongoDB Atlas Free).
2. Follow the Windows PowerShell commands in the root README.
3. Generate a stable Fernet key once and keep it in `backend/.env`. If you change the key, previously encrypted vault entries cannot be decrypted.
4. Use `python -m app.scripts.create_admin --username admin --email admin@example.local` from `backend/` to create the first administrator.
5. Run `uvicorn app.main:app --reload --host 127.0.0.1 --port 8000`.
6. Run `npm install` and `npm run dev` from `frontend/`.
7. Open the frontend URL shown by Vite.

Troubleshooting:
- MongoDB connection error: verify the MongoDB service is running and `MONGODB_URI` is correct.
- Vault key error: set `VAULT_ENCRYPTION_KEY` to a valid Fernet key.
- CORS error: check `CORS_ORIGINS` matches the Vite origin exactly.
- PowerShell activation blocked: run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` only if permitted by your device policy, then activate the virtual environment again.
