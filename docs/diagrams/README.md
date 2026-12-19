# Aegis Architecture Diagrams

This directory contains the public, high-level architecture views for **Aegis**. Each diagram focuses on a distinct architectural perspective while staying consistent with the core system boundaries.

> **Tip:** Static `.svg` previews render directly in Markdown viewers. For dark/light theme toggling, guided focus views, zoom/pan, and PNG/SVG export, open the corresponding interactive `.html` file locally in a browser.

---

## 1. System Architecture Overview

One-page view of entry points, segmented Docker networks (`aegis-edge` vs `aegis-internal`), Runtime IAM, hardened Redis (AOF + ACLs), durable PostgreSQL, and sandboxed demo incidents.

![Aegis — System Architecture Overview](system-overview.svg)

- **Interactive HTML:** [`system-overview.html`](system-overview.html)

---

## 2. Application & Backend Architecture

Zooms into the application and backend layer—showing the Postgres Runtime IAM perimeter (custom roles, SHA-256 keys, JIT grants), demo sandbox isolation, per-service Redis ACL workers, and policy-mediated tool execution.

![Aegis — Application & Backend Architecture](application-backend.svg)

- **Interactive HTML:** [`application-backend.html`](application-backend.html)

---

## 3. Data & Integration Architecture

Shows how alerts, operator actions, telemetry, vectors, and durable artifacts move across hardened Redis AOF/ACLs, durable PostgreSQL (IAM & `audit_interactions`), Qdrant, and WORM archives.

![Aegis — Data & Integration Architecture](data-integration.svg)

- **Interactive HTML:** [`data-integration.html`](data-integration.html)

---

## 4. Business Capabilities & System Interactions

Maps Viewer, Operator, and Platform Admin roles—plus default-deny custom roles and JIT TTL grants—to role-gated capabilities, demo rehearsals, internal subsystems, and external integrations.

![Aegis — Business Capabilities & System Interactions](capabilities-interactions.svg)

- **Interactive HTML:** [`capabilities-interactions.html`](capabilities-interactions.html)

