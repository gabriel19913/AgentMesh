# Security Policy

AgentMesh is a security-critical, zero-trust networking and isolation daemon for autonomous AI agents. We take security vulnerabilities seriously and appreciate responsible disclosure.

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, report vulnerabilities privately via GitHub Security Advisories:

1. Go to the **Security** tab of this repository.
2. Click **Advisories** -> **Report a vulnerability**.
3. Include:
   - Affected component/crate (e.g., `agentmesh-crypto`, `agentmesh-transport`, `agentmesh-sentinel`, `agentmesh-cell`, `agentmesh-relay`).
   - Clear reproduction steps or proof of concept.
   - Potential security impact (e.g., E2EE downgrade, prompt injection escape, ticket bypass, plaintext leak in logs).

## Scope Highlights

We are especially interested in reports involving:
- Post-quantum hybrid handshake (`Noise_XX` + `ML-KEM-768` + `Ed25519`/`ML-DSA-65`) or key derivation flaws.
- `AdmissionTicket` expiration, replay, or revocation bypasses.
- `ConversationCell` isolation escapes or bypassing the `Sentinel Gate` (*fail-closed* invariant).
- Plaintext message, private key, or credential leakage in logs, audit trails, or relays.
- Unauthorized remote access to the Control API or MCP server.

## Response Timeline

- Initial acknowledgement within **72 hours**.
- Triage and severity assessment within **7 days**.
- Coordinated disclosure once a fix is verified and released.
