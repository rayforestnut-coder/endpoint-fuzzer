# endpoint-fuzzer

DAST (Dynamic Application Security Testing) fuzzer for REST APIs. Sends attack payloads to running HTTP endpoints and detects vulnerabilities from response analysis.

## What It Does

endpoint-fuzzer sends real HTTP requests with malicious payloads to your running API, then analyzes responses for signs of successful exploitation:

1. **Gets a baseline** — Normal request for comparison
2. **Injects payloads** — Attack strings/objects into body fields, query params, headers
3. **Analyzes responses** — Checks for reflected content, error messages, timing anomalies, status changes
4. **Checks security headers** — Missing HSTS, CSP, X-Frame-Options, etc.

## Attack Categories

| Category | CWE | Description |
|----------|-----|-------------|
| `nosql` | CWE-943 | MongoDB operator injection ($gt, $ne, $where, $regex) |
| `xss` | CWE-79 | Reflected XSS via script tags, event handlers, template injection |
| `sql` | CWE-89 | SQL injection via UNION, OR bypass, time-based blind |
| `command` | CWE-78 | OS command injection via semicolons, pipes, backticks, $() |
| `path_traversal` | CWE-22 | Directory traversal via ../, encoded dots, absolute paths |
| `ssrf` | CWE-918 | Server-side request forgery via internal IPs and metadata endpoints |
| `header_injection` | CWE-113 | CRLF injection in response headers |
| `prototype_pollution` | CWE-1321 | __proto__ and constructor.prototype injection |
| `auth_bypass` | CWE-287 | Missing auth, invalid tokens, JWT alg:none |
| `overflow` | CWE-400 | Oversized strings (10KB, 1MB) and large arrays |
| `redos` | CWE-1333 | Regex denial of service via backtracking patterns |

## Install

```bash
npm install -g endpoint-fuzzer
# or
npx endpoint-fuzzer --url http://localhost:3000 --endpoint "POST /api/login"
```

## Usage

```bash
# Fuzz a single endpoint
endpoint-fuzzer --url http://localhost:3000 --endpoint "POST /api/auth/login"

# Fuzz multiple endpoints
endpoint-fuzzer -u http://localhost:3000 \
  --endpoint "POST /api/auth/login" \
  --endpoint "GET /api/users" \
  --endpoint "PUT /api/users/me"

# Use endpoints file
endpoint-fuzzer -u http://localhost:3000 -e endpoints.json

# With auth token
endpoint-fuzzer -u http://localhost:3000 -e endpoints.json -t "eyJhbG..."

# Only specific attack categories
endpoint-fuzzer -u http://localhost:3000 -e endpoints.json -c nosql,xss,command

# JSON output for CI/CD
endpoint-fuzzer -u http://localhost:3000 -e endpoints.json -f json

# Verbose mode (show per-request progress)
endpoint-fuzzer -u http://localhost:3000 -e endpoints.json -v
```

## Endpoints File Format

```json
[
  { "method": "POST", "path": "/api/auth/login", "fields": ["email", "password"] },
  { "method": "GET",  "path": "/api/users", "params": ["search", "page", "limit"] },
  { "method": "PUT",  "path": "/api/users/me", "fields": ["name", "email", "bio"] }
]
```

## Detection Methods

| Method | What It Detects |
|--------|----------------|
| **Reflected** | Attack string appears unchanged in response body (XSS) |
| **Canary** | Known file content appears (path traversal, command injection) |
| **Timing** | Response 5x slower than baseline (ReDoS, blind SQLi) |
| **Status Change** | Different HTTP status with attack payload vs baseline |
| **Error Pattern** | SQL/MongoDB/stack trace errors leaked in response |
| **Data Inflation** | Response 2x larger with operator payload (NoSQL injection) |
| **Header** | Injected headers appear in response (CRLF injection) |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No HIGH or CRITICAL findings |
| 1 | HIGH findings detected |
| 2 | CRITICAL findings detected |
| 3 | Tool error |

## Programmatic API

```javascript
const { fuzzAll, formatJSON } = require('endpoint-fuzzer');

const result = await fuzzAll([
    { method: 'POST', path: '/api/login', fields: ['email', 'password'] },
], {
    baseUrl: 'http://localhost:3000',
    authToken: 'eyJ...',
    categories: ['nosql', 'xss'],
    delay: 100,
});

console.log(`Found ${result.findings.length} vulnerabilities`);
```

## Important Notes

- **Only use on applications you own or have explicit authorization to test**
- No destructive payloads are sent (no DROP TABLE, no file writes, no rm commands)
- Timing-based tests use harmless sleep commands
- Rate limiting (configurable --delay) prevents accidental DoS

## License

MIT
