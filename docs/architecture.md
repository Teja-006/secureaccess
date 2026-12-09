# SecureAccess Architecture

```mermaid
flowchart LR
  Browser[React + Vite UI] -->|HTTP API / cookie| API[FastAPI application]
  API --> Auth[Authentication and RBAC]
  API --> Vault[Encrypted secret vault]
  API --> Audit[Audit event service]
  Auth --> DB[(MongoDB)]
  Vault --> Crypto[Fernet encryption key from environment]
  Vault --> DB
  Audit --> DB
```

The browser presents the management interface. FastAPI validates requests and applies authentication/authorization on the server. MongoDB stores users, sessions, vault entries, policies, and audit events. Vault contents are encrypted before persistence. The policy engine evaluates explicitly simulated attributes.
