# PQMesh Cross-Medium Fleet Protocol

This document specifies the PQMesh protocol, an asynchronous, distributed event bus designed to synchronize post-quantum security state, vulnerability findings, and remediation actions across diverse execution environments within an enterprise.

---

## 1. Problem Statement and Objectives

In enterprise settings, cryptographic audits often suffer from operational fragmentation:
- A developer runs an initial scan via a CLI tool or IDE extension.
- A CI/CD runner performs an independent audit on pull requests.
- A Kubernetes cluster runs containers whose runtime crypto state may differ from source control.
- Security teams monitor compliance through a centralized dashboard.

PQMesh unifies these environments into an interoperable fleet without requiring centralized persistent databases or invasive agents.

---

## 2. Supported Operational Mediums

PQMesh nodes identify themselves via one of ten standardized `OperationalMedium` variants:

| Medium Identifier | Label (`as_str()`) | Typical Runtime Context |
| :--- | :--- | :--- |
| `Cli` | `CLI (Terminal / CI/CD)` | Local workstation shells, GitHub Actions, GitLab CI runners |
| `VsCode` | `VS Code Extension` | Visual Studio Code editor sessions |
| `Neovim` | `Neovim / Vim Plugin` | Neovim text editor sessions |
| `BrowserExtension` | `Browser Extension` | Chrome, Firefox, or Edge developer tools |
| `KubernetesDaemonSet` | `Kubernetes DaemonSet` | In-cluster daemon auditing running pod volumes |
| `McpAgent` | `MCP AI Agent` | Model Context Protocol AI agents |
| `WebDashboard` | `Web Dashboard` | Browser SPA operator console |
| `TauriDesktop` | `Tauri Desktop App` | Native Tauri v2 desktop client |
| `DockerContainer` | `Docker Container` | Containerized API/scanner deployments |
| `ApiHeadNode` | `Head Node API` | Local/central `pqcanary serve` daemon head node |

---

## 3. Protocol Message Structure and HTTP Endpoints

PQMesh state is managed inside the `pqcanary serve` head node (`FleetMeshState`) and synchronized over authenticated HTTP JSON endpoints:

- `POST /mesh/register`: Registers or refreshes a `MeshNode` (`node_id`, `medium`, `label`, `version`, `endpoint`, `status`, `registered_at_epoch`, `last_heartbeat_epoch`, `active_context`, `findings_count`, `scans_count`, `patches_applied`).
- `POST /mesh/event`: Records a `MeshEvent` and fans it out to subscribed SSE listeners / optional webhook targets.
- `POST /mesh/sync`: Synchronizes local `ComprehensiveFinding` batches into the head node's deduplicated finding map.
- `GET /mesh/summary` (alias `GET /mesh/nodes`): Returns `FleetMeshSummary` (`total_nodes_online`, `nodes_by_medium`, `total_fleet_findings`, `critical_findings_count`, `fleet_health_score`, `active_nodes`, `recent_events`).
- `GET /mesh/stream`: Server-Sent Events (SSE) live stream of `MeshEvent` updates with periodic keepalive comments.
- `GET /mesh/tenants`: Admin-only multi-tenant registry summary listing isolated tenant fleet states.

Every `MeshEvent` payload conforms to the following JSON schema:

```json
{
  "event_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "timestamp_epoch": 1791516600,
  "source_node_id": "node-us-east-4821",
  "source_medium": "KubernetesDaemonSet",
  "event_type": "FindingDiscovered",
  "title": "Classical RSA key detected",
  "details": "Legacy RSA public key detected in /var/run/secrets/tls.crt",
  "severity": "CRITICAL",
  "payload_json": "{\"rule_id\":\"RSA-001\",\"line_number\":1}"
}
```

### Event Types (`MeshEventType`)

PQMesh defines nine standardized event types:

1. **`NodeJoined`**: Emitted when a new node registers with the head node.
2. **`NodeHeartbeat`**: Periodic node liveness update updating `last_heartbeat_epoch`.
3. **`FindingDiscovered`**: Emitted when a medium identifies a cryptographic vulnerability or classical asset.
4. **`LiveEndpointAudited`**: Emitted after a TLS 1.3 or SSH 2.0 network probe completes.
5. **`RuntimeProcessAlert`**: Emitted by host/runtime process inspection for loaded classical crypto libraries.
6. **`PatchApplied`**: Emitted when a remediation transform or binary patch is executed.
7. **`PolicyReloaded`**: Emitted when scan policy/rules are updated.
8. **`CbomAggregated`**: Emitted when CycloneDX CBOM inventories are merged across mediums.
9. **`DirectCommand`**: Targeted fleet synchronization or remediation coordination event.

---

## 4. Finding Deduplication and Event Buffering

`FleetMeshState` maintains:
- `unified_findings`: a deduplicated `HashMap<String, ComprehensiveFinding>` keyed by finding identity so repeated scans across CLI, IDE, CI/CD, and DaemonSet nodes converge without duplicating inventory entries.
- `events`: a bounded `VecDeque<MeshEvent>` plus a `tokio::sync::broadcast` channel (`broadcast_tx`) for streaming updates.

---

## 5. Security and Access Control

1. **Bearer Authentication & Multi-Tenant RBAC**: When `PQCANARY_API_TOKEN` or `PQCANARY_TENANT_TOKENS` (`tenant_id=secret,...`) is set on the head node, `/mesh/*` endpoints enforce SHA-256 constant-time Bearer token verification via `auth_middleware`, scoping tenant tokens strictly to their own `X-PQCanary-Tenant` partition and blocking access to `/mesh/tenants` and host/probe endpoints.
2. **Durable Fleet State (`PQCANARY_FLEET_STATE_DIR`)**: Optional disk persistence serializes tenant mesh snapshots atomically to JSON on state updates.
3. **Webhook Forwarding**: Outbound webhook notifications (`PQCANARY_WEBHOOK_URL`) respect SSRF URL validation controls and timeout bounds.
4. **Standalone Local Mode**: When running without an external head node, CLI and desktop workflows inspect local state directly in-process without transmitting findings externally.
