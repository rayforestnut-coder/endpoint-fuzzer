'use strict';

// ============================================================================
// ENDPOINT FUZZER ENGINE
// ============================================================================
// Sends attack payloads to running HTTP endpoints and analyzes responses
// for signs of vulnerability exploitation.
// ============================================================================

const { PAYLOAD_CATEGORIES } = require('./payloads');

const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };

/**
 * Send an HTTP request with timeout and timing measurement.
 */
async function sendRequest(url, options = {}) {
    const controller = new AbortController();
    const timeout = options.timeout || 10000;
    const timer = setTimeout(() => controller.abort(), timeout);

    const start = Date.now();
    try {
        const res = await fetch(url, {
            ...options,
            signal: controller.signal,
            redirect: 'manual',
        });
        clearTimeout(timer);
        const elapsed = Date.now() - start;

        let body = '';
        try {
            body = await res.text();
        } catch { /* empty body */ }

        return {
            status: res.status,
            headers: Object.fromEntries(res.headers.entries()),
            body,
            elapsed,
            error: null,
        };
    } catch (err) {
        clearTimeout(timer);
        return {
            status: 0,
            headers: {},
            body: '',
            elapsed: Date.now() - start,
            error: err.name === 'AbortError' ? 'timeout' : err.message,
        };
    }
}

/**
 * Get a baseline response for an endpoint (normal request for comparison).
 */
async function getBaseline(url, method, headers) {
    const options = { method, headers: { ...headers } };
    if (['POST', 'PUT', 'PATCH'].includes(method)) {
        options.headers['Content-Type'] = 'application/json';
        options.body = JSON.stringify({});
    }
    return sendRequest(url, options);
}

/**
 * Analyze a fuzz response vs baseline to detect vulnerabilities.
 */
function analyzeResponse(response, baseline, payload, category) {
    const findings = [];

    if (response.error === 'timeout' && baseline.elapsed < 3000) {
        // Response timed out but baseline was fast — possible timing attack
        if (payload.detect === 'timing') {
            findings.push({
                type: category.name,
                severity: category.severity,
                cwe: category.cwe,
                payload: payload.label,
                evidence: `Response timed out (${response.elapsed}ms) vs baseline (${baseline.elapsed}ms)`,
            });
        }
        return findings;
    }

    if (response.error) return findings;

    const body = response.body || '';
    const bodyLower = body.toLowerCase();

    switch (payload.detect) {
        case 'reflected': {
            // Check if attack string appears in response
            const searchVal = typeof payload.value === 'string' ? payload.value : '';
            if (searchVal && body.includes(searchVal)) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Payload reflected in response body (${response.status})`,
                });
            }
            break;
        }

        case 'canary': {
            if (payload.canary && bodyLower.includes(payload.canary.toLowerCase())) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Canary "${payload.canary}" found in response`,
                });
            }
            break;
        }

        case 'data_returned': {
            // For NoSQL injection: if we got data back with an operator payload
            // but the baseline returned 400/401/403, that's suspicious
            if (response.status >= 200 && response.status < 300 &&
                baseline.status >= 400) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Got ${response.status} with operator payload vs ${baseline.status} baseline`,
                });
            }
            // Also check if more data returned than baseline
            if (response.status >= 200 && response.status < 300 &&
                body.length > baseline.body.length * 2 && body.length > 100) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Response ${body.length} bytes vs baseline ${baseline.body.length} bytes (${response.status})`,
                });
            }
            break;
        }

        case 'error_message': {
            // Check for error messages that leak internal info
            const errorPatterns = [
                /sql.*syntax/i, /mysql/i, /postgres/i, /sqlite/i,
                /mongodb/i, /mongoose/i, /sequelize/i,
                /ENOENT/i, /EACCES/i, /EISDIR/i,
                /stack.*trace/i, /at\s+\w+\s+\(/i,
                /internal server error.*detail/i,
            ];
            for (const pattern of errorPatterns) {
                if (pattern.test(body)) {
                    findings.push({
                        type: 'Information Disclosure',
                        severity: 'MEDIUM',
                        cwe: 'CWE-209',
                        payload: payload.label,
                        evidence: `Error message pattern matched: ${pattern.source}`,
                    });
                    break;
                }
            }
            break;
        }

        case 'error_or_data': {
            // SQL injection: check both error leakage and unexpected success
            const sqlErrors = [/sql.*syntax/i, /mysql/i, /postgres/i, /sequelize/i, /sqlite/i];
            for (const pattern of sqlErrors) {
                if (pattern.test(body)) {
                    findings.push({
                        type: category.name,
                        severity: category.severity,
                        cwe: category.cwe,
                        payload: payload.label,
                        evidence: `SQL error pattern matched: ${pattern.source}`,
                    });
                    break;
                }
            }
            break;
        }

        case 'timing': {
            // Response was significantly slower than baseline
            const threshold = Math.max(3000, baseline.elapsed * 5);
            if (response.elapsed > threshold) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Slow response: ${response.elapsed}ms vs baseline ${baseline.elapsed}ms`,
                });
            }
            break;
        }

        case 'error_500': {
            if (response.status === 500) {
                findings.push({
                    type: category.name,
                    severity: 'MEDIUM',
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Server returned 500 with overflow payload`,
                });
            }
            break;
        }

        case 'no_auth_check': {
            // Auth bypass: if we got 200 without a valid token, that's a problem
            if (response.status >= 200 && response.status < 300) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Endpoint returned ${response.status} without authentication`,
                });
            }
            break;
        }

        case 'header': {
            if (payload.header && response.headers[payload.header]) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Injected header "${payload.header}" appeared in response`,
                });
            }
            break;
        }

        case 'status_change': {
            // SSRF: different status than baseline when using internal URLs
            if (response.status !== baseline.status &&
                response.status >= 200 && response.status < 500) {
                findings.push({
                    type: category.name,
                    severity: category.severity,
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Status ${response.status} vs baseline ${baseline.status}`,
                });
            }
            break;
        }

        case 'no_error': {
            // Prototype pollution: if server didn't reject __proto__ key
            if (response.status >= 200 && response.status < 300) {
                // This is informational — not definitely exploitable
                findings.push({
                    type: category.name,
                    severity: 'LOW',
                    cwe: category.cwe,
                    payload: payload.label,
                    evidence: `Server accepted ${payload.label} without error (${response.status})`,
                });
            }
            break;
        }
    }

    return findings;
}

/**
 * Check security headers on a response.
 */
function checkSecurityHeaders(response, url) {
    const findings = [];
    const h = response.headers;

    const requiredHeaders = [
        { name: 'x-content-type-options', expected: 'nosniff', severity: 'LOW', cwe: 'CWE-693' },
        { name: 'x-frame-options', expected: null, severity: 'LOW', cwe: 'CWE-1021' },
        { name: 'strict-transport-security', expected: null, severity: 'MEDIUM', cwe: 'CWE-319' },
        { name: 'content-security-policy', expected: null, severity: 'LOW', cwe: 'CWE-693' },
    ];

    for (const hdr of requiredHeaders) {
        if (!h[hdr.name]) {
            findings.push({
                type: 'Missing Security Header',
                severity: hdr.severity,
                cwe: hdr.cwe,
                payload: `Missing ${hdr.name}`,
                evidence: `Header "${hdr.name}" not present in response`,
                endpoint: url,
            });
        }
    }

    // Check for information disclosure in headers
    const badHeaders = ['x-powered-by', 'server'];
    for (const name of badHeaders) {
        if (h[name]) {
            findings.push({
                type: 'Information Disclosure',
                severity: 'LOW',
                cwe: 'CWE-200',
                payload: `${name}: ${h[name]}`,
                evidence: `Server technology disclosed via ${name} header`,
                endpoint: url,
            });
        }
    }

    return findings;
}

/**
 * Fuzz a single endpoint with all relevant payload categories.
 */
async function fuzzEndpoint(endpoint, options = {}) {
    const {
        baseUrl = 'http://localhost:3000',
        authToken = null,
        categories = null,
        delay = 100,
        timeout = 10000,
        verbose = false,
    } = options;

    const url = `${baseUrl}${endpoint.path}`;
    const method = (endpoint.method || 'GET').toUpperCase();
    const findings = [];

    const headers = {};
    if (authToken) {
        headers['Authorization'] = `Bearer ${authToken}`;
    }

    // Get baseline
    if (verbose) process.stderr.write(`  Baseline: ${method} ${endpoint.path}... `);
    const baseline = await getBaseline(url, method, headers);
    if (verbose) process.stderr.write(`${baseline.status} (${baseline.elapsed}ms)\n`);

    // Check security headers on baseline
    const headerFindings = checkSecurityHeaders(baseline, endpoint.path);
    findings.push(...headerFindings.map(f => ({ ...f, endpoint: `${method} ${endpoint.path}` })));

    // Select relevant categories based on method
    const activeCats = categories ?
        Object.entries(PAYLOAD_CATEGORIES).filter(([k]) => categories.includes(k)) :
        Object.entries(PAYLOAD_CATEGORIES);

    for (const [catKey, category] of activeCats) {
        // Skip auth_bypass if we have no token (that IS the test)
        if (catKey === 'auth_bypass') {
            // Special handling: test without auth token
            for (const payload of category.payloads) {
                const authHeaders = {};
                if (payload.value === 'invalid-token' || payload.value?.startsWith('ey')) {
                    authHeaders['Authorization'] = `Bearer ${payload.value}`;
                }
                // No auth header for null payload

                const reqOpts = { method, headers: { ...authHeaders }, timeout };
                if (['POST', 'PUT', 'PATCH'].includes(method)) {
                    reqOpts.headers['Content-Type'] = 'application/json';
                    reqOpts.body = JSON.stringify({});
                }

                const response = await sendRequest(url, reqOpts);
                const fuzzFindings = analyzeResponse(response, baseline, payload, category);
                findings.push(...fuzzFindings.map(f => ({ ...f, endpoint: `${method} ${endpoint.path}` })));

                if (delay) await sleep(delay);
            }
            continue;
        }

        for (const payload of category.payloads) {
            const reqOpts = { method, headers: { ...headers }, timeout };

            if (['POST', 'PUT', 'PATCH'].includes(method)) {
                reqOpts.headers['Content-Type'] = 'application/json';

                // Inject payload into body
                if (typeof payload.value === 'object' && payload.value !== null) {
                    // For NoSQL/prototype pollution: send object payloads directly
                    if (catKey === 'nosql') {
                        // Wrap in a field
                        reqOpts.body = JSON.stringify({ email: payload.value, username: payload.value });
                    } else {
                        reqOpts.body = JSON.stringify(payload.value);
                    }
                } else {
                    // For string payloads: inject into common field names
                    const body = {};
                    for (const field of (endpoint.fields || ['name', 'email', 'search', 'query', 'input', 'data'])) {
                        body[field] = payload.value;
                    }
                    reqOpts.body = JSON.stringify(body);
                }
            } else {
                // GET: inject payload as query params
                const paramUrl = new URL(url);
                const paramVal = typeof payload.value === 'string' ? payload.value : JSON.stringify(payload.value);
                for (const param of (endpoint.params || ['search', 'q', 'query', 'name', 'id', 'filter'])) {
                    paramUrl.searchParams.set(param, paramVal);
                }
                reqOpts.url = paramUrl.toString();
            }

            const targetUrl = reqOpts.url || url;
            delete reqOpts.url;

            if (verbose) process.stderr.write(`  ${catKey}/${payload.label}: ${method} ${endpoint.path}... `);
            const response = await sendRequest(targetUrl, reqOpts);
            if (verbose) process.stderr.write(`${response.status} (${response.elapsed}ms)\n`);

            const fuzzFindings = analyzeResponse(response, baseline, payload, category);
            findings.push(...fuzzFindings.map(f => ({ ...f, endpoint: `${method} ${endpoint.path}` })));

            if (delay) await sleep(delay);
        }
    }

    return findings;
}

/**
 * Fuzz all provided endpoints.
 */
async function fuzzAll(endpoints, options = {}) {
    const allFindings = [];
    const stats = {
        endpointsTested: 0,
        requestsSent: 0,
        findingsBySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
    };

    for (const endpoint of endpoints) {
        if (options.verbose) {
            process.stderr.write(`\n${endpoint.method} ${endpoint.path}\n`);
        }
        const findings = await fuzzEndpoint(endpoint, options);
        allFindings.push(...findings);
        stats.endpointsTested++;
    }

    // Deduplicate findings
    const seen = new Set();
    const deduped = [];
    for (const f of allFindings) {
        const key = `${f.type}:${f.cwe}:${f.endpoint}:${f.payload}`;
        if (!seen.has(key)) {
            seen.add(key);
            deduped.push(f);
            const sev = f.severity || 'INFO';
            stats.findingsBySeverity[sev] = (stats.findingsBySeverity[sev] || 0) + 1;
        }
    }

    deduped.sort((a, b) => (SEVERITY_ORDER[a.severity] || 4) - (SEVERITY_ORDER[b.severity] || 4));

    return { findings: deduped, stats };
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

module.exports = { fuzzEndpoint, fuzzAll, sendRequest, checkSecurityHeaders };
