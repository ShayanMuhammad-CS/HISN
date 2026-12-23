# HISN

HISN is a web application foundation built with **Python**, **FastAPI**, **MySQL**, and **Bootstrap**.

> **Status:** Initial repository foundation (no application code, database schema, or packages installed yet).

## Purpose

This repository provides a clean, minimal baseline for developing the HISN web application with a clear separation between backend API logic, data models, database migrations, server-rendered frontend assets, and automated tests.

> **Note:** The full product scope, domain description, and expansion of the name **HISN** are pending final specification and will be documented here as requirements are confirmed.

## Planned Features

- **Backend API & Routing**: Modular FastAPI endpoints under `app/api/` with request/response validation schemas (`app/schemas/`).
- **Business Logic Layer**: Isolated service modules under `app/services/`.
- **Data Persistence**: MySQL integration with ORM/data models (`app/models/`) and versioned schema migrations (`migrations/`).
- **Responsive UI**: Server-rendered HTML templates (`app/templates/`) styled with Bootstrap and local assets (`app/static/`).
- **Configuration & Security**: Environment-based settings and shared core utilities (`app/core/`), with secrets excluded from version control.
- **Automated Testing**: Unit and integration test suite structure (`tests/`).
- **Documentation & Tooling**: Project docs (`docs/`) and maintenance scripts (`scripts/`).

## Technology Stack

| Layer | Technology |
| --- | --- |
| Language | Python |
| Backend Framework | FastAPI |
| Database | MySQL |
| Frontend UI | Bootstrap |
| Version Control | Git (`main` stable, `develop` active integration) |

## Project Structure

```text
HISN/
├── app/
│   ├── api/          # FastAPI route handlers / routers
│   ├── core/         # Configuration, security, and shared utilities
│   ├── models/       # Database models (MySQL)
│   ├── schemas/      # Request/response validation schemas
│   ├── services/     # Domain and business logic
│   ├── static/
│   │   ├── css/      # Custom stylesheets and Bootstrap assets
│   │   └── js/       # Client-side scripts
│   └── templates/    # HTML templates (Bootstrap UI)
├── docs/             # Architecture and project documentation
├── migrations/       # Database schema migration files
├── scripts/          # Development and maintenance scripts
├── tests/            # Automated test suites
├── .gitignore        # Python, secrets, caches, and generated files
└── README.md         # Project overview and repository guide
```

## Branching Strategy

- `main`: Stable branch intended for verified releases.
- `develop`: Active integration branch for ongoing feature work.

## Getting Started

Development setup instructions (virtual environment creation, dependency installation, environment variables, and database configuration) will be added once the initial application scaffold and dependency manifest are introduced.
