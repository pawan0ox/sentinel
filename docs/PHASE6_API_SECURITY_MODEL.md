# Phase 6 local API and operator accountability

Use the managed launcher, `python -m sentinel.local`, for an audit pilot. It listens on IPv4 loopback, refuses non-loopback or enforce configuration, disables proxy-derived addresses, and protects every data endpoint with a local bearer credential. Only the application shell, its static assets and the minimal health handshake are public to the local host. Managed mode enforces loopback Host values, rejects mismatched Origin when supplied, has no CORS opt-in, disallows streamed mutations and limits mutation bodies to 4 KiB. The web server caps concurrent connections and disables access logs. Dashboard assets contain no credentials or externally hosted resources. Credentials remain in React state until sign-out, page reload or closing the tab.

| Capability | Managed data reads | Incident review | Simulated response |
| --- | --- | --- | --- |
| Viewer | Redacted workspace | None | None |
| Analyst | Redacted workspace | Authenticated review and confirmation | Records the prerequisite confirmation on a separate request |
| Approver | Redacted workspace | None | May request a simulation after confirmation by a distinct active analyst |

For incident transitions, the API derives the persisted `operator:<name>` from the credential. The review uses a target state and reason, and rejects a supplied actor. The managed endpoint does not expose a transition to contained. The approving operator submits their own bearer on `POST /api/incidents/{id}/response-simulations` with a `decision_id`. The runtime checks under its existing processing and incident locks that the distinct active analyst previously authenticated and confirmed that incident. Neither party needs the other party's credential. Old token-only reviews and revoked analyst confirmations cannot authorize managed simulations. The recorded workflow stores both actor IDs at reservation. Simulations still require the Phase 5 persisted evidence, freshness, current process identity and single-use reservation. Existing durable retry and interrupted-outcome safeguards apply. Approval is intentionally an API integration, with no dashboard simulation or containment button.

The deployment locally manages distinct credential holders. It cannot prove two individual humans were physically involved. The project does not implement SSO, enterprise RBAC, multifactor authentication, remote account management or tamper-proof audit storage. A process with access to the same Linux account and its files is within the trust boundary. The launcher is not an internet-facing service configuration.

## Credential lifecycle

Generate an operator on the local console with `create <id> viewer`, `create <id> analyst` or `create <id> approver`. Use a lower-case pseudonymous identifier. A high-entropy secret is printed once. Keep it in an approved local password manager and out of shell history, command arguments, screenshots and shared logs. The registry contains SHA-256 fingerprints and named roles, with owner-only permissions and serialized, atomic edits. Reads require a regular owner-only file; symlinks and unsafe file permissions fail closed. The registry is limited to 64 identities, including revoked IDs.

`rotate <id>` issues a replacement for the same role. `revoke <id>` invalidates the credential for subsequent requests and reserves the old ID against reassignment. Requests already in progress may have passed their credential check. Operator and data-directory administration belong to the local Linux user. The system does not log credential values or rejected request bodies. Keep incident notes free of secrets because original notes are retained in local storage.

The existing `sentinel run` and `sentinel api` paths retain compatibility for earlier labs. Those paths have their prior open local reads and shared mutation credentials. Close earlier dashboard tabs before moving to a managed pilot because they may still hold the old team's session credential. The Phase 6 protected boundary applies to the managed launcher. Use it for actual telemetry and pseudonymous operator accounts.
