# SecureAccess — Cloud Identity and Security Management Simulator
**Secure Identities. Control Access. Protect Data.**

A locally runnable academic PBL project demonstrating authentication, role-based access control, encrypted secrets, TOTP MFA primitives, conditional-access simulation, audit events, and dashboard analytics. It does not require Azure or paid APIs.

## Architecture
- `frontend/`: React + Vite dashboard.
- `backend/app/`: modular FastAPI application and MongoDB persistence.
- `backend/tests/`: automated API/security tests.
- `docs/`: setup and architecture notes.

## Requirements
- Python 3.12+
- Node.js 20+
- MongoDB Community Server locally, or a MongoDB Atlas Free connection string
- Windows PowerShell or a compatible terminal

## Setup (Windows PowerShell)
### 1. Configure backend
```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```
Copy the generated key into `VAULT_ENCRYPTION_KEY` in `backend/.env`. Set a long random `APP_SECRET_KEY` too. Configure `MONGODB_URI` and `MONGODB_DATABASE`. Never commit `.env`.

Start MongoDB, then initialize the first administrator:
```powershell
python -m app.scripts.create_admin --username admin --email admin@example.local
```
The script prompts for a password; it does not ship with a default password.

Run the backend:
```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
API docs: http://127.0.0.1:8000/docs

### 2. Start frontend (new terminal)
```powershell
cd frontend
npm install
Copy-Item .env.example .env
npm run dev
```
Open the Vite URL shown in the terminal (normally http://localhost:5173).

### 3. Tests
From `backend/` with the virtual environment active:
```powershell
pytest -q
```

## Security notes
- Passwords are Argon2 hashes, not plaintext.
- Vault values are encrypted with Fernet before MongoDB persistence.
- Authorization is enforced in backend dependencies; frontend route hiding is only a usability feature.
- The conditional-access engine evaluates explicitly supplied *simulated* location/device attributes. It does not inspect real geolocation or enforce network controls.
- This is an educational local simulator, not a replacement for Microsoft Entra ID or Azure Key Vault.
- MongoDB must be available; the app fails clearly if the configured database is unavailable rather than silently using ephemeral memory storage.
