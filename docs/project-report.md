# SecureAccess — Cloud Identity and Security Management Simulator
**Academic Project Report — Draft to be finalized after implementation verification**

> Student name: [Enter student name]  
> Roll number: [Enter roll number]  
> Institution: [Enter institution]  
> Supervisor: [Enter supervisor]  
> Submission date: [Enter date]

## Abstract
SecureAccess is a local web application designed to demonstrate identity and access management concepts in an academic setting. The implementation combines a React interface with a FastAPI backend and MongoDB persistence. Planned and implemented modules include role-based authorization, password hashing, encrypted sample-secret storage, TOTP enrollment, a conditional-access policy simulator, audit events, and dashboard analytics. It does not require an Azure subscription. Azure-specific behavior is simulated locally and is not presented as actual Microsoft Entra ID or Azure Key Vault integration.

## Keywords
Identity management, RBAC, MFA, TOTP, encrypted vault, audit logging, conditional access, FastAPI, MongoDB.

## 1. Introduction
Identity and access management helps ensure that only authorized users can access applications and resources. SecureAccess presents selected security concepts through a local dashboard suitable for demonstration and experimentation.

## 2. Problem Statement
Students may not have access to paid cloud subscriptions or production identity services. The project provides a local environment for learning security workflows without provisioning paid cloud resources.

## 3. Aim and Objectives
The aim is to implement a locally runnable identity and security simulator. Objectives include authentication, role-based authorization, encrypted vault storage, TOTP MFA enrollment, simulated conditional access, audit logging, dashboard analytics, and automated tests.

## 4. Scope
The project supports local development using MongoDB and does not claim to enforce real network restrictions or connect to Microsoft Entra ID. A production deployment would require additional hardening, security review, monitoring, and operational controls.

## 5. Existing and Proposed Systems
A real cloud IAM deployment can provide managed identity and policy enforcement but may require subscription setup. SecureAccess proposes a local educational implementation with transparent simulated inputs and no mandatory paid service.

## 6. Requirements
Functional requirements: sign-in/out, account registration and administration, RBAC, encrypted secret CRUD/reveal, TOTP enrollment, simulated policy evaluation, audit browsing, and dashboard statistics. Non-functional requirements: modularity, input validation, server-side authorization, persistent storage, accessible UI, and secure handling of secrets.

## 7. Technologies
| Technology | Purpose |
|---|---|
| React + Vite | Frontend |
| Tailwind CSS | Styling utilities |
| FastAPI | Backend API |
| Pydantic | Request validation |
| MongoDB/PyMongo | Persistent database |
| Argon2 | Password hashing |
| Fernet | Authenticated encryption for vault values |
| PyOTP | TOTP MFA |
| Pytest/HTTPX | Test tooling |

## 8. System Architecture
See `architecture.md`. The frontend communicates with FastAPI. The backend validates requests, enforces permissions, and persists data in MongoDB. Secret encryption keys are configured outside the database.

## 9. Database Design
Collections: `users` (identity, role, password hash, status and MFA metadata), `sessions` (hashed opaque session token and expiry), `vault_entries` (metadata and encrypted secret), `access_policies` (enabled rules and priorities), and `audit_events` (event type, actor, result, safe metadata and timestamp).

## 10. RBAC Permissions Matrix
| Capability | Administrator | Security Analyst | Developer | Viewer |
|---|---:|---:|---:|---:|
| Dashboard | Yes | Yes | Limited | Yes |
| List users | Yes | Yes | No | No |
| Create/change users | Yes | No | No | No |
| List vault metadata | Yes | Yes | Yes | No |
| Create/reveal secrets | Yes | No | Yes | No |
| Manage policies | Yes | No | No | No |
| Evaluate policies | Yes | Yes | Yes | No |
| View audit events | Yes | Yes | No | No |

## 11. Authentication and MFA
Passwords are hashed using Argon2. The API creates an opaque random session token and stores only its SHA-256 digest with an expiration. TOTP enrollment creates an authenticator-compatible secret and QR code; MFA is enabled only after successful code verification.

## 12. Secret Encryption Workflow
A vault value is encrypted with Fernet before insertion into MongoDB. Ordinary list responses omit the encrypted value. Decryption is available only through a separately authorized reveal endpoint. Secret contents are not written to audit metadata.

## 13. Conditional Access Algorithm
The simulator checks whether the test account is enabled, then evaluates enabled policies ordered by priority. A matching deny rule returns DENY; MFA rules may return REQUIRE MFA; otherwise the decision is ALLOW. Country and device values are user-supplied simulation fields, not observed device or location signals.

## 14. Audit Logging
Events record event type, action, result, actor where available, resource, safe metadata, and timestamp. Passwords, session tokens, TOTP codes, and decrypted secrets must not be logged.

## 15. API Design
See `api-documentation.md` and the interactive `/docs` page.

## 16. User Interface
The UI includes sign-in, dashboard, users, vault, policy simulator, and audit-event pages. Capture actual screenshots after launching the app and insert them here; do not use mock screenshots as evidence of successful execution.

## 17. Testing Methodology and Results
Run `pytest -q` in the backend virtual environment. Results must be recorded in `test-results.md` after execution. Tests that have not been executed are marked NOT RUN; failed tests are marked FAILED.

## 18. Limitations
This is an educational simulator. It does not integrate with Azure, implement enterprise-grade session revocation on every account change, or enforce real-world geolocation/device compliance. Production use would need CSRF controls, hardened cookie settings behind HTTPS, MFA recovery procedures, broader rate limiting, secret ownership policy refinement, backups, and security testing.

## 19. Future Enhancements
Add complete edit/disable controls for policies, secret updates, account recovery, richer filtering/pagination, frontend automated tests, deployment hardening, and optional real Azure integration clearly separated from the local simulator.

## 20. Conclusion
SecureAccess offers a local learning environment for demonstrating core identity and security management principles without a mandatory paid cloud subscription. Final claims and test outcomes should be updated after running and verifying the application.

## References
1. FastAPI documentation: https://fastapi.tiangolo.com/
2. MongoDB documentation: https://www.mongodb.com/docs/
3. OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/
4. PyOTP documentation: https://pyauth.github.io/pyotp/
5. Cryptography Fernet documentation: https://cryptography.io/en/latest/fernet/
