<div align="center">

# VibeSec AI

### AI-Powered Code Security, Software Supply Chain Analysis and Automated Patch Verification

VibeSec AI combines static security analysis, package-registry checks and optional AI assistance in a full-stack application for reviewing code, URLs, uploaded projects and public GitHub repositories.

[![React](https://img.shields.io/badge/React-19.3.1-61DAFB?logo=react&logoColor=111827)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-7.0.2-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Vite](https://img.shields.io/badge/Vite-8.3.5-646CFF?logo=vite&logoColor=white)](https://vite.dev/)
[![Node.js](https://img.shields.io/badge/Node.js-20.19%20%7C%2022.12%2B-339933?logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-4.22.3-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111.0-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Semgrep](https://img.shields.io/badge/SAST-Semgrep%201.77.0-22A67A)](https://semgrep.dev/)
[![Ollama](https://img.shields.io/badge/AI-Ollama%20%7C%20Gemini-6E56CF)](https://ollama.com/)

[Repository](https://github.com/KeyToCoding/VibeSec-Project) ·
[Setup](#local-installation) ·
[Architecture](#system-architecture) ·
[API](#api-reference) ·
[Author](#author-and-maintainer)

</div>

## Project overview

VibeSec AI is a full-stack security review application built with React and TypeScript, an Express API gateway, and a Python FastAPI analysis service. It combines Semgrep and native AST/pattern checks with optional LLM assistance, and verifies proposed remediations by rerunning static checks against the candidate code. Supported inputs include source snippets, URLs, uploaded files or ZIP archives, and public GitHub repositories.

The project was developed during Kartikey Vishwakarma's System and Software Security internship at NIELIT Gorakhpur under the Information Security Education and Awareness (ISEA Phase III) initiative of India's Ministry of Electronics and Information Technology (MeitY).

## Application showcase

The following are the existing application screenshots in this repository. Click any image to inspect its original 1440 × 900 resolution; the images are displayed proportionally without cropping.

### Security Operations Dashboard

<p align="center">
  <a href="docs/screenshots/dashboard.png">
    <img src="docs/screenshots/dashboard.png" width="100%" alt="VibeSec AI Security Operations Dashboard">
  </a>
  <br><em>Dashboard — summarizes scan activity, severity trends and the multi-input audit entry point. The overview brings findings and scan launch controls into one review surface.</em>
</p>

### Code Scanner and Vulnerability Scan Results

<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/code-scanner.png">
        <img src="docs/screenshots/code-scanner.png" width="100%" alt="VibeSec AI code scanner">
      </a>
      <br><em>Code scanner — accepts source snippets and exposes code, URL, file and GitHub scan modes. The gateway and backend validate and route the selected input to the matching analysis path.</em>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/scan-results.png">
        <img src="docs/screenshots/scan-results.png" width="100%" alt="VibeSec AI vulnerability scan results">
      </a>
      <br><em>Scan results — presents findings with severity, risk context and remediation evidence. The view helps reviewers prioritize issues while keeping each finding inspectable.</em>
    </td>
  </tr>
</table>

### AI Fix & Verify

<p align="center">
  <a href="docs/screenshots/ai-fix-verify.png">
    <img src="docs/screenshots/ai-fix-verify.png" width="100%" alt="VibeSec AI Fix and Verify review">
  </a>
  <br><em>AI Fix &amp; Verify — shows a proposed remediation and its diff before review. Verification reruns deterministic syntax and static-scanner checks against the proposed code; it does not execute the code or guarantee that the code is secure.</em>
</p>

### AI Security Assistant and Scan History

<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/ai-assistant.png">
        <img src="docs/screenshots/ai-assistant.png" width="100%" alt="VibeSec contextual AI Security Assistant">
      </a>
      <br><em>AI Security Assistant — carries selected finding context into a follow-up security conversation. Responses depend on the configured model provider and should be reviewed.</em>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/scan-history.png">
        <img src="docs/screenshots/scan-history.png" width="100%" alt="VibeSec scan history">
      </a>
      <br><em>Scan history — lists prior reports with scan type, finding counts and risk score. Browser-local history is supplemented by session-scoped API history when the backend is available.</em>
    </td>
  </tr>
</table>

## Problem and motivation

AI-assisted coding can introduce insecure patterns and plausible but nonexistent dependency names. Security review tools also need to keep reports scoped to the session that created them and avoid treating an AI-generated patch as proof of a fix. VibeSec brings these concerns into one review flow: static checks identify candidate issues, registry lookups check package existence, and an optional AI provider can explain findings or propose a change for deterministic rechecking.

## Key features

| Capability | Implemented behavior |
| --- | --- |
| Multi-input scanning | Source snippets, public URLs, uploaded files/ZIPs and public GitHub repositories. |
| Static analysis | Semgrep with native AST/pattern-based fallback when Semgrep is unavailable. Static findings can be analyzed further by the configured LLM provider. |
| Package existence checks | Extracts imports and scans `package.json` dependencies against the public npm registry or PyPI, depending on ecosystem. |
| AI Fix & Verify | Generates a proposed patch, checks its syntax and reruns the available scanner rules; displays verification state and a diff for developer review. |
| Contextual assistant | Sends a user question with optional finding context to the configured AI provider. |
| Session-aware history | Validates HMAC-signed session credentials for API history and report access; also maintains a browser-local history fallback. |
| URL inspection | Checks selected response headers and scripts after URL validation, including checks intended to restrict requests to private and metadata addresses. |
| Reporting | Provides severity summaries, finding details, scan history and JSON export. |

## System architecture

The diagram distinguishes the user-facing layers, internal services, external registries and optional integrations. The gateway-to-backend boundary uses an internal token when configured; external package registries and AI providers are not part of the application trust boundary.

```mermaid
flowchart TB
  subgraph U["USER LAYER"]
    Dev["Developer"]
    Analyst["Security analyst"]
    Auditor["Software auditor"]
  end

  subgraph FE["FRONTEND · React + TypeScript + Vite"]
    UI["Security dashboard · scanner · findings"]
    FixUI["AI Fix & Verify"]
    ChatUI["Contextual security assistant"]
    HistUI["Scan history"]
    UI --> FixUI
    UI --> ChatUI
    UI --> HistUI
  end

  subgraph GW["API GATEWAY · Node.js + Express"]
    Gateway["REST routes · request validation · rate limits"]
    SessionGW["HMAC session validation"]
    Upload["Upload controls · URL checks"]
    InternalAuth["Optional internal-token header"]
    Gateway --> SessionGW
    Gateway --> Upload
    Gateway --> InternalAuth
  end

  subgraph BE["ANALYSIS SERVICE · Python + FastAPI"]
    API["Async scan and API orchestration"]
    SAST["Semgrep · AST · native patterns"]
    Pkg["Package/import detection"]
    URL["URL and script inspection"]
    Repo["Public repository inspection"]
    Verify["Patch syntax and scanner recheck"]
    API --> SAST
    API --> Pkg
    API --> URL
    API --> Repo
    API --> Verify
  end

  subgraph AI["AI INTELLIGENCE · OPTIONAL PROVIDERS"]
    LLM["Finding analysis · patch proposal · assistant"]
    Ollama["Ollama · local or configured endpoint"]
    Gemini["Google Gemini · optional"]
    Groq["Groq · optional fallback when configured"]
    LLM --> Ollama
    LLM -. configured .-> Gemini
    LLM -. configured .-> Groq
  end

  subgraph DATA["PERSISTENCE"]
    Mongo["MongoDB · optional"]
    Memory["In-memory fallback"]
    Browser["Browser localStorage fallback"]
  end

  subgraph EXT["EXTERNAL SERVICES · OUTSIDE APPLICATION TRUST BOUNDARY"]
    Registries["npm registry · PyPI"]
    GitHub["GitHub public API / archives"]
    Targets["User-selected public URL targets"]
  end

  Dev --> FE
  Analyst --> FE
  Auditor --> FE
  FE -->|"REST / JSON / multipart"| Gateway
  Gateway -->|"Internal REST request"| API
  API --> LLM
  Pkg --> Registries
  Repo --> GitHub
  URL --> Targets
  API --> Mongo
  Mongo -. unavailable / unconfigured .-> Memory
  HistUI -. local fallback .-> Browser

  classDef users fill:#334155,stroke:#94a3b8,color:#f8fafc
  classDef frontend fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
  classDef gateway fill:#78350f,stroke:#f59e0b,color:#fffbeb
  classDef backend fill:#134e4a,stroke:#2dd4bf,color:#f0fdfa
  classDef ai fill:#4c1d95,stroke:#a78bfa,color:#f5f3ff
  classDef data fill:#14532d,stroke:#4ade80,color:#f0fdf4
  classDef external fill:#374151,stroke:#9ca3af,color:#f9fafb
  class Dev,Analyst,Auditor users
  class UI,FixUI,ChatUI,HistUI frontend
  class Gateway,SessionGW,Upload,InternalAuth gateway
  class API,SAST,Pkg,URL,Repo,Verify backend
  class LLM,Ollama,Gemini,Groq ai
  class Mongo,Memory,Browser data
  class Registries,GitHub,Targets external
```

Editable Mermaid source and rendered diagrams are in [`docs/architecture/`](docs/architecture/README.md).

## Code scanning workflow

1. The developer chooses code, URL, file/archive or public GitHub input in the React interface.
2. The Express gateway validates the request and applies route-level controls; file uploads are bounded.
3. FastAPI dispatches to the relevant scanner. Code scanning runs Semgrep or native AST/pattern checks.
4. Candidate findings can be sent to the configured LLM for analysis while imported-package checks query the matching public registry.
5. The API returns a report for review and may persist it by session. Registry existence is not a safety verdict.

See the rendered [code scanning sequence](docs/architecture/code-scanning.svg) and [Mermaid source](docs/architecture/code-scanning.mmd).

## AI Fix & Verify workflow

AI output is a proposal, not an automatic edit. The static checks below are deterministic with respect to the configured scanner rules, but they cover only patterns the scanners recognize.

```mermaid
sequenceDiagram
  autonumber
  actor Developer
  participant UI as React interface
  participant Gateway as Express gateway
  participant API as FastAPI
  participant Model as Configured AI provider
  participant Scanner as Syntax and static checks

  Developer->>UI: Select a finding and request a patch
  UI->>Gateway: Finding context and selected code
  Gateway->>API: Authenticated remediation request
  API->>Model: Ask for a scoped remediation proposal
  Model-->>API: Proposed code and explanation
  API-->>UI: Candidate patch and diff
  UI-->>Developer: Review proposal and diff
  Developer->>UI: Explicitly approve verification
  UI->>Gateway: Original code, candidate code, approval
  Gateway->>API: Verify patch request
  API->>Scanner: Syntax check and rerun available rules
  Scanner-->>API: Before/after findings
  API-->>UI: Verification state, remaining findings and diff
  UI-->>Developer: Review results and decide whether to use the patch
```

The verification route requires explicit approval, checks syntax, reruns the available Semgrep/native rules against original and patched code, and reports whether the targeted finding remains. It does not execute generated code, modify repository files, or establish that a patch is completely secure. Inspect the [AI Fix & Verify sequence diagram](docs/architecture/ai-fix-verify.svg) and [Mermaid source](docs/architecture/ai-fix-verify.mmd).

## Package hallucination detection

The backend extracts imports from supported Python and JavaScript/TypeScript code and checks declared `package.json` dependencies. Python package names are checked against PyPI; JavaScript/TypeScript names are checked against npm. A missing result can be reported as a suspicious or hallucinated dependency. Network errors are treated conservatively by the current import checker, so an unavailable registry does not become a positive “nonexistent” result.

Registry lookup verifies that a name resolves in that public registry. It does **not** assess package ownership, malicious behavior, vulnerabilities, typosquatting risk, version integrity or whether a package is approved for a project. Private registries and other ecosystems are not comprehensively covered.

See the [package verification workflow](docs/architecture/package-hallucination.svg) and [Mermaid source](docs/architecture/package-hallucination.mmd).

## Security and session isolation

- The gateway and FastAPI service use HMAC-SHA-256 signatures to validate session identifiers for session-scoped history and report retrieval.
- When `FASTAPI_INTERNAL_TOKEN` is configured, FastAPI checks the internal token on protected API routes; health, documentation and preflight requests are excluded.
- The gateway applies route-level rate limits and upload limits. URL scanning includes checks intended to block private, loopback and metadata destinations.
- The application has a browser-local history fallback. Backend history uses MongoDB when configured and available, otherwise an in-memory store; in-memory records do not survive a service restart.
- Session tokens are bearer credentials, not user accounts or an identity-provider integration. Protect them as credentials; HMAC validation does not make an exposed token safe.

The [session authentication and isolation diagram](docs/architecture/session-isolation.svg) and [Mermaid source](docs/architecture/session-isolation.mmd) show the request boundaries.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS |
| API gateway | Node.js, Express, TypeScript |
| Analysis API | Python, FastAPI, Pydantic, HTTPX |
| Static analysis | Semgrep, Python AST and native pattern checks |
| AI integrations | Ollama by default; optional Google Gemini and Groq integrations when configured |
| Persistence | MongoDB when configured and reachable; in-memory backend fallback; browser-local history fallback |
| Dependency checks | Public npm and PyPI registry lookups |

Badge versions reflect the checked-in dependency declarations and lockfile: the frontend lock resolves React 19.3.1, TypeScript 7.0.2, Vite 8.3.5 and Express 4.22.3; FastAPI is pinned to 0.111.0 and Semgrep to 1.77.0 in the backend requirements.

## Repository structure

```text
.
├── docs/
│   ├── architecture/       # Mermaid sources and rendered SVG diagrams
│   └── screenshots/        # Existing application screenshots
├── scripts/                # Local startup, maintenance and Ollama proxy scripts
├── src/                    # React application and shared UI
├── server.ts               # Express gateway and Vite development serving
├── vibesec/
│   ├── backend/            # FastAPI API, scanners, models and unittest suite
│   └── frontend/           # Shared frontend components
├── DEPLOYMENT.md           # Optional deployment reference
├── package.json
└── README.md
```

## API reference

FastAPI provides interactive OpenAPI documentation at `/docs` when the backend is running locally. The gateway exposes the scan, history and remediation routes for the application.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Backend health and configured AI-provider status |
| `GET` | `/healthz` | Lightweight service health probe |
| `GET` | `/api/session` | Issue or validate session credentials |
| `POST` | `/api/scan/code` | Scan a source-code snippet |
| `POST` | `/api/scan/url` | Inspect a URL |
| `POST` | `/api/scan/upload` | Scan a file or ZIP archive |
| `POST` | `/api/scan/github` | Scan a public GitHub repository |
| `GET` | `/api/history` | Retrieve history for a valid session |
| `GET` | `/api/scan/{scan_id}` | Retrieve a session-owned report |
| `POST` | `/api/remediate/propose-patch` | Request a proposed remediation |
| `POST` | `/api/remediate/verify-patch` | Recheck a proposed patch after approval |
| `POST` | `/api/chat` | Send a contextual assistant request |
| `POST` | `/api/chat/stream` | Stream assistant output |

## Local installation

### Requirements

- Node.js `^20.19.0` or `>=22.12.0` (the Vite lockfile requirement) and npm.
- Python 3.10 or later, pip and `venv`.
- Git on `PATH`.
- Ollama is optional for basic scanning; it is needed for local AI features unless another provider is configured.

### Linux or WSL

From the repository root, install the Python backend dependencies and start FastAPI:

```bash
cd vibesec/backend
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

In another terminal, from the repository root:

```bash
npm ci
npm start
```

### Windows PowerShell

The checked-in startup script expects the backend virtual environment and Node dependencies to be installed first. For native Windows, use WSL if the pinned Semgrep package cannot be installed in the native Python environment.

```powershell
python -m venv vibesec\backend\.venv
.\vibesec\backend\.venv\Scripts\python.exe -m pip install -r vibesec\backend\requirements.txt
npm ci
.\scripts\Start-VibeSec.ps1
```

Use PowerShell 7 for the management scripts. Stop services with `.\scripts\Stop-VibeSec.ps1`.

### Local endpoints and optional AI

- Application and Express gateway: `http://localhost:3000`
- FastAPI health: `http://127.0.0.1:8000/api/health`
- FastAPI OpenAPI documentation: `http://127.0.0.1:8000/docs`

For local Ollama inference, start Ollama and pull `qwen2.5-coder:7b`. The project also includes a secured Ollama proxy and tunnel scripts for users who choose to configure the optional remote pattern; these are not required for local scanning.

## Environment configuration

Copy the provided templates as needed; do not commit real `.env` files. Production deployments should configure fresh high-entropy values for shared secrets and keep provider credentials on the server side.

| Variable | Component | Purpose |
| --- | --- | --- |
| `PORT` | Express | Gateway port; local default is 3000 |
| `FASTAPI_URL` | Express | FastAPI service URL; local default is `http://127.0.0.1:8000` |
| `FASTAPI_INTERNAL_TOKEN` | Express and FastAPI | Optional shared credential for internal API requests |
| `SESSION_SECRET` | Express and FastAPI | Shared HMAC signing secret for session credentials |
| `AI_PROVIDER` | FastAPI | Selects the configured provider path; Ollama is the default |
| `OLLAMA_URL`, `OLLAMA_MODEL` | FastAPI | Ollama endpoint and model; default model is `qwen2.5-coder:7b` |
| `OLLAMA_PROXY_TOKEN` | FastAPI and optional proxy | Authenticates requests to the optional Ollama proxy |
| `GEMINI_API_KEY`, `GEMINI_MODEL` | FastAPI | Optional Gemini integration configuration |
| `GROQ_API_KEY` | FastAPI | Optional Groq fallback configuration |
| `MONGODB_URI` | FastAPI | Optional MongoDB persistence; in-memory fallback otherwise |
| `GITHUB_TOKEN` | FastAPI | Optional token for GitHub API rate-limit headroom |
| `VITE_API_BASE_URL`, `ALLOWED_ORIGINS` | Frontend/gateway | Optional API origin and allowed frontend origins |

See [`.env.example`](.env.example), [`vibesec/backend/.env.example`](vibesec/backend/.env.example) and [the deployment reference](DEPLOYMENT.md) for additional configuration context.

## Testing and reliability

The backend suite uses Python's built-in `unittest`: eight test modules define 97 test methods. The tests cover API validation and health responses, internal-token and session/HMAC access checks, scan-history ownership, upload constraints, URL validation, GitHub scanner behavior, environment-file detection, remediation proposal/verification, and mocked Ollama/provider and proxy behavior.

Run the backend suite from `vibesec\backend` after installing its requirements:

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

The frontend scripts are `npm run lint` (TypeScript no-emit check) and `npm run build` (Vite production build). These commands were not run as part of this documentation-only update; no new test-pass or coverage claim is made here.

## Deployment architecture

The repository includes an optional reference pattern for a static frontend, Express gateway and FastAPI backend, with optional MongoDB and AI-provider services. It is configuration guidance, not evidence that these services have been provisioned or that a public VibeSec deployment is live.

```mermaid
flowchart LR
  subgraph LOCAL["LOCAL DEVELOPMENT"]
    Browser["Browser"]
    App["Express + Vite<br/>localhost:3000"]
    API["FastAPI<br/>localhost:8000"]
    Ollama["Optional local Ollama"]
    Browser --> App --> API
    API -. optional inference .-> Ollama
  end

  subgraph OPTIONAL["OPTIONAL, USER-PROVISIONED CLOUD PATTERN"]
    Static["Static frontend<br/>e.g. Netlify"]
    Gateway["Express gateway<br/>e.g. Render"]
    Backend["FastAPI service<br/>e.g. Render"]
    Store["Optional MongoDB"]
    Provider["Optional AI provider"]
    Static --> Gateway --> Backend
    Backend -. optional persistence .-> Store
    Backend -. optional inference .-> Provider
  end
```

No public deployment URL is advertised. Review the [deployment reference](DEPLOYMENT.md) and each provider's current limits and security guidance before creating services. The rendered [deployment diagram](docs/architecture/deployment.svg) and [Mermaid source](docs/architecture/deployment.mmd) describe the optional pattern.

## Limitations

- Static checks are rule- and pattern-based; they can miss vulnerabilities and produce false positives. A clean result is not proof of security.
- AI-generated explanations and patches may be incorrect. Review findings and proposed code; verification only reports the result of available checks.
- Public registry existence checks do not determine package safety and do not comprehensively cover private registries or ecosystems beyond npm and PyPI.
- Registry, GitHub, model-provider and target-site availability can affect scan results or response time.
- Browser history is local to the browser profile. Backend in-memory history is ephemeral unless MongoDB is configured.
- Session HMAC is not account authentication. Protect session tokens and configure deployment secrets securely.

## Roadmap

- IDE integrations for in-editor feedback.
- CI integration for pull-request scanning.
- Broader dependency ecosystems and package-risk signals beyond registry existence.
- Additional dynamic and container-image analysis, with explicit execution isolation and clear coverage boundaries.

These are prospective items, not currently documented as implemented features.

## Research and internship background

VibeSec AI was developed during a System and Software Security internship at **NIELIT Gorakhpur**, under the **Information Security Education and Awareness (ISEA Phase III)** initiative of the **Ministry of Electronics and Information Technology (MeitY)**. Acknowledgement to mentors **Satyam Singh** and **Prashant Tripathi** for their guidance. This acknowledgement does not imply institutional endorsement, government certification or production adoption.

## Author and maintainer

**Kartikey Vishwakarma** — original project author and maintainer<br>
GitHub: [@KeyToCoding](https://github.com/KeyToCoding)<br>
LinkedIn: [kartikey28](https://www.linkedin.com/in/kartikey28/)<br>
Verified Git identity email: 145832147+KeyToCoding@users.noreply.github.com
