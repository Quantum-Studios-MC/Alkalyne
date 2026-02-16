Alkalyne — minimal self-hosted messaging MVP

Quick start

1) Install Go 1.20+
2) Run on Windows: .\start.ps1 or on Linux/macOS: ./start.sh
3) Open http://localhost:8080 and register a user

What this MVP includes

- Server: single Go binary, WebSocket signaling, room hosting, attachment uploads
- Client: single-page web UI, room chat, direct messages via WebRTC data channels
- P2P: WebRTC for direct messages; E2EE layer using Web Crypto ECDH + AES-GCM
- Storage: in-memory (suitable for single-host testing)

Next steps (suggested)

- Persist storage to disk or database
- Add TURN server support for robust P2P across strict NATs
- Harden authentication/session management for production
- Add unit tests, RBAC, and persistent attachments
