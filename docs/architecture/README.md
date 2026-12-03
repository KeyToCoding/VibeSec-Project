# VibeSec AI architecture diagrams

These diagrams document the current repository implementation. Mermaid source is kept beside each static SVG preview so the flows can be reviewed and updated without editing the application.

The SVGs use only standard vector shapes and text; they contain no scripts, trackers or embedded application data. GitHub renders these images as static diagrams. The primary layered architecture and the AI Fix & Verify sequence are also included directly in the root README.

## Layered system architecture

[![Layered VibeSec AI system architecture](system-architecture.svg)](system-architecture.svg)

Editable source: [system-architecture.mmd](system-architecture.mmd)

## Code scanning workflow

[![Code scanning workflow](code-scanning.svg)](code-scanning.svg)

Editable source: [code-scanning.mmd](code-scanning.mmd)

## AI Fix & Verify sequence

[![AI Fix and Verify sequence](ai-fix-verify.svg)](ai-fix-verify.svg)

Editable source: [ai-fix-verify.mmd](ai-fix-verify.mmd)

## Package hallucination checks

[![Package hallucination detection workflow](package-hallucination.svg)](package-hallucination.svg)

Editable source: [package-hallucination.mmd](package-hallucination.mmd)

## Session authentication and isolation

[![Session authentication and isolation](session-isolation.svg)](session-isolation.svg)

Editable source: [session-isolation.mmd](session-isolation.mmd)

## Local and optional cloud deployment

[![Local and optional cloud deployment](deployment.svg)](deployment.svg)

Editable source: [deployment.mmd](deployment.mmd)

## Trust and interpretation notes

- The Express gateway and FastAPI backend are internal application services. `FASTAPI_INTERNAL_TOKEN` is enforced by FastAPI when configured.
- The package registries, GitHub endpoints, user-selected target sites and configured model providers are external services.
- MongoDB, Gemini, Groq and cloud deployment services are optional integrations. Local scanning can use the in-memory persistence fallback.
- “Verified” AI remediation means the targeted finding did not match the available checks after the proposal was rechecked. It is not a security guarantee, and the proposed code is not executed.
- Registry checks establish package-name existence only; they do not assess package safety.
