# LLM Security Audit Gateway - Project Status

## Current Version

v0.3.0

## Project Goal

A FastAPI-based LLM Security Audit Gateway with API key authentication, prompt scanning, security alert logging, rate limiting, chat logging, and basic auditability for LLM requests.

## Completed Features

* API key authentication implemented in auth.py
* Prompt scanner implemented in prompt_scanner.py
* Security alert logging implemented in security_alerts.py
* Rate limiter added in rate_limiter.py
* Basic environment variable loading added
* README.md created
* `/health` endpoint implemented in main.py
* Pytest configuration added in pytest.ini
* Development dependency file added in requirements-dev.txt
* Automated pytest tests added for API key authentication
* Automated pytest tests added for rate limiting
* Automated pytest tests added for chat_logs database logging
* Automated pytest tests added for security_alerts database logging
* Standardized API error response format added in errors.py
* Auth error responses standardized
* Rate limit error responses standardized
* Chat endpoint error responses standardized
* Pytest tests added for standardized error response format
* Structured security alert logs added
* README setup instructions improved
* Deployment instructions added in DEPLOYMENT.md
* Structured chat log fields added
* Admin chat log query endpoint added
* Admin API key verification added
* Admin security alert query endpoint added
* Security test samples organized
* Security test report added
* SQLite log export script added
* Demo security log generator added
* Pandas log cleaning and statistics analysis added
* Explainable rule-based anomaly user detection added in detect_anomalies.py
* Local Streamlit security analytics dashboard added in dashboard/
* Simulated-data analytics report added in ANALYSIS_REPORT.md
* Local-only Dockerfile and Compose configuration added
* Docker Desktop/WSL 2 local runtime verified: Compose builds and starts the gateway and dashboard on loopback; health checks and the simulated analytics pipeline pass
* Architecture diagram and SQLite ERD added in ARCHITECTURE.md
* GitHub and resume portfolio copy added in PORTFOLIO.md

## Recent Fixes

* 2026-06-15: Initialized project structure, set up virtual environment, and created initial README.md
* 2026-06-16: Implemented basic FastAPI application skeleton and /health check endpoint
* 2026-06-17: Configured environment variable loading and created .env.example
* 2026-06-18: Integrated DeepSeek LLM API and established synchronous /chat endpoint communication
* 2026-06-19: Set up local SQLite database connection, models, and basic CRUD operations
* 2026-06-21: Implemented API key authentication logic and dependency in auth.py
* 2026-06-22: Developed initial prompt scanner module (prompt_scanner.py) for risk keyword filtering
* 2026-06-23: Implemented security_alerts.py to persist blocked prompts and malicious IPs into SQLite
* 2026-06-24: Refactored core routing logic, separated database operations, and prepared for rate limiting integration
* 2026-06-25: Replaced exposed API key and updated .env.example
* 2026-06-25: Added rate limiting middleware / dependency
* 2026-06-25: Verified rate limit returns 429 after exceeding limit
* 2026-06-27: Added pytest tests for auth.py using a temporary SQLite database and monkeypatching
* 2026-06-27: Added pytest tests for rate_limiter.py covering allowed requests, exceeded limits, separate users, and expired windows
* 2026-06-27: Removed FastAPI TestClient usage from auth tests to avoid Starlette deprecation warning
* 2026-06-27: Verified pytest result: 8 passed with no warning
* 2026-06-28: Added pytest tests for chat_logs and security_alerts database logging
* 2026-06-28: Verified database logging tests pass with pytest
* 2026-06-28: Added errors.py for standardized API error responses
* 2026-06-28: Standardized error responses in auth.py, rate_limiter.py, and main.py
* 2026-06-28: Updated auth and rate limiter tests for the new error response format
* 2026-06-28: Added pytest tests for error response helper functions
* 2026-06-29: Added structured fields to security alert logging
* 2026-06-29: Updated blocked prompt logging to include event_type, severity, risk_score, action, endpoint, and details
* 2026-06-29: Updated database logging tests for structured security alerts
* 2026-06-29: Improved README setup instructions, API usage documentation, test instructions, and project structure.
* 2026-06-29: Added DEPLOYMENT.md with local deployment, cloud deployment preparation, environment variable setup, smoke tests, and deployment safety checklist.
* 2026-06-29: Added README deployment reference section.
* 2026-06-30: Added request_status, risk_score, risk_level, risk_category, risk_action, and model fields to chat_logs.
* 2026-06-30: Updated chat logging to persist prompt risk metadata for successful requests.
* 2026-06-30: Updated database logging tests for structured chat logs.
* 2026-06-30: Added admin-only /admin/logs endpoint for querying structured chat logs.
* 2026-06-30: Added admin API key verification for protected admin endpoints.
* 2026-06-30: Added tests for admin log query access control and filtering.
* 2026-07-01: Added admin-only /admin/alerts endpoint for querying structured security alerts.
* 2026-07-01: Added security alert query filters for user_id, attack_type, severity, action, and event_type.
* 2026-07-01: Added tests for admin security alert query access control and filtering.
* 2026-07-01: Added SECURITY_TEST_SAMPLES.md with authentication, prompt scanning, rate limiting, admin access control, and logging test scenarios.
* 2026-07-01: Added SECURITY_TEST_REPORT.md summarizing authentication, prompt scanning, rate limiting, admin access control, and logging test results.
* 2026-07-02: Added export_logs.py to export chat_logs and security_alerts from SQLite to CSV files.
* 2026-07-10: Added generate_demo_logs.py to create inactive simulated demo users, chat logs, and security alerts for analytics.
* 2026-07-10: Restricted demo data cleanup to exact demo_user_* usernames.
* 2026-07-10: Added analyze_logs.py to validate, clean, and summarize exported chat and security alert logs with Pandas.
* 2026-07-10: Added automated tests for CSV validation, cleaning, blocked-rate calculation, and high-risk user ranking.
* 2026-09-26: Added user anomaly rules with explicit thresholds, reasons, and metrics-only CSV output.
* 2026-09-26: Added a local Streamlit dashboard for aggregate trends and flagged users, plus isolated UI and date-filter tests.
* 2026-09-26: Added an isolated synthetic database-to-CSV-to-analytics integration test; full suite: 52 passed.
* 2026-09-26: Added ANALYSIS_REPORT.md, ARCHITECTURE.md with ERD, and PORTFOLIO.md; synchronized README and deployment guidance.
* 2026-09-26: Added a loopback-only Dockerfile/Compose demo with persistent named volumes and configurable SQLite path. YAML syntax was checked; Docker runtime was unavailable on the development host.
* 2026-09-26: Installed Docker Desktop and WSL 2 on the development host; built and started both Compose services. Gateway health and dashboard HTTP checks passed. A container-only smoke test generated 20 simulated chats and 5 simulated alerts, exported them to CSV, calculated 25 logged events with a 20% blocked rate, and ran anomaly detection. The full local pytest suite passed: 52 tests.

## Known Issues

* API key is still stored and compared as plaintext in the current local prototype; should be upgraded to hashed API key storage later
* Rate limiter is currently in-memory and suitable for local/single-process development only
* Prompt scanner is keyword-based; anomaly rules use demo thresholds and are not validated against labeled real-world incidents
* Dashboard has no authentication and must not be exposed publicly
* CSV analytics does not count authentication failures, rate-limit rejections, or provider failures
* The local demo uses a predictable seeded admin credential; keep it on loopback only and do not use it with real users or expose it publicly

## Next Tasks

1. Prepare a repeatable local portfolio walkthrough and sanitized screenshots showing gateway decisions, audit logs, Pandas metrics, anomaly explanations, and the dashboard; clearly label all simulated data.
2. Synchronize README/DEPLOYMENT instructions with the verified Docker Compose workflow and document how to start, inspect, and stop the local demo without deleting its named volumes.
3. Replace plaintext API keys and the predictable seeded admin credential before using real user data or sharing the service beyond localhost.
4. If extending the prototype, expand audit event coverage and validate anomaly thresholds against reviewed data; add dashboard authentication and shared rate limiting before any multi-user or multi-instance use.

## Important Decisions

* Do not upload real .env files to GitHub or ChatGPT Project Sources
* Use .env.example only for environment variable examples
* Do not commit secure_gateway.db or other local database files
* Use FastAPI dependency-based API key verification
* Keep commit messages concise and conventional-style
* Treat PROJECT_STATUS.md as the source of truth for project progress
* Trust latest uploaded source files and PROJECT_STATUS.md over older chat history
* The intended delivery is a localhost-only portfolio demonstration, not a public Internet deployment; keep Compose port bindings on 127.0.0.1 and identify generated logs as simulated
