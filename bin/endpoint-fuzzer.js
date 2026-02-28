#!/usr/bin/env node
'use strict';

// ============================================================================
// endpoint-fuzzer CLI
// ============================================================================
// Usage:
//   endpoint-fuzzer --url http://localhost:3000 --endpoints endpoints.json
//   endpoint-fuzzer --url http://localhost:3000 --auto-discover
//   endpoint-fuzzer --url http://localhost:3000 --endpoint "GET /api/health"
// ============================================================================

const fs = require('fs');
const { fuzzAll } = require('../lib/fuzzer');
const { formatConsole, formatJSON } = require('../lib/reporter');

function parseArgs(argv) {
    const args = {
        baseUrl: 'http://localhost:3000',
        endpointsFile: null,
        endpoints: [],
        authToken: null,
        categories: null,
        format: 'console',
        delay: 100,
        timeout: 10000,
        verbose: false,
    };

    let i = 2;
    while (i < argv.length) {
        const arg = argv[i];
        switch (arg) {
            case '--url': case '-u': args.baseUrl = argv[++i]; break;
            case '--endpoints': case '-e': args.endpointsFile = argv[++i]; break;
            case '--endpoint': {
                const parts = (argv[++i] || '').split(' ');
                args.endpoints.push({ method: parts[0], path: parts.slice(1).join(' ') });
                break;
            }
            case '--token': case '-t': args.authToken = argv[++i]; break;
            case '--categories': case '-c': args.categories = (argv[++i] || '').split(','); break;
            case '--format': case '-f': args.format = argv[++i]; break;
            case '--delay': args.delay = parseInt(argv[++i]) || 100; break;
            case '--timeout': args.timeout = parseInt(argv[++i]) || 10000; break;
            case '--verbose': case '-v': args.verbose = true; break;
            case '--help': case '-h': printHelp(); process.exit(0);
        }
        i++;
    }

    // Load endpoints from file
    if (args.endpointsFile) {
        const data = JSON.parse(fs.readFileSync(args.endpointsFile, 'utf-8'));
        args.endpoints = [...args.endpoints, ...(Array.isArray(data) ? data : data.endpoints || [])];
    }

    if (args.endpoints.length === 0) {
        console.error('Error: No endpoints specified. Use --endpoint or --endpoints file.');
        console.error('Run with --help for usage information.');
        process.exit(1);
    }

    return args;
}

function printHelp() {
    console.log(`
endpoint-fuzzer — DAST security fuzzer for REST APIs

USAGE:
  endpoint-fuzzer --url <baseUrl> --endpoint "<METHOD> <path>" [options]
  endpoint-fuzzer --url <baseUrl> --endpoints <file.json> [options]

OPTIONS:
  --url, -u <url>             Base URL (default: http://localhost:3000)
  --endpoint "<METHOD> <path>" Add a single endpoint (repeatable)
  --endpoints, -e <file>      JSON file with endpoint definitions
  --token, -t <jwt>           Auth token for Bearer header
  --categories, -c <list>     Comma-separated: nosql,xss,sql,command,path_traversal,ssrf,auth_bypass,overflow,redos
  --format, -f <format>       Output: console (default), json
  --delay <ms>                Delay between requests (default: 100)
  --timeout <ms>              Request timeout (default: 10000)
  --verbose, -v               Show per-request progress
  --help, -h                  Show this help

ENDPOINTS FILE FORMAT:
  [
    { "method": "GET",  "path": "/api/users", "params": ["search", "page"] },
    { "method": "POST", "path": "/api/login", "fields": ["email", "password"] }
  ]

EXAMPLES:
  # Fuzz a single endpoint
  endpoint-fuzzer --url http://localhost:3000 --endpoint "POST /api/auth/login"

  # Fuzz with auth token and specific categories
  endpoint-fuzzer -u http://localhost:3000 -e endpoints.json -t "eyJ..." -c nosql,xss,command

  # JSON output for CI
  endpoint-fuzzer -u http://localhost:3000 -e endpoints.json -f json
`);
}

async function main() {
    const args = parseArgs(process.argv);

    if (args.verbose) {
        process.stderr.write(`\nFuzzing ${args.endpoints.length} endpoints at ${args.baseUrl}...\n`);
    }

    const result = await fuzzAll(args.endpoints, {
        baseUrl: args.baseUrl,
        authToken: args.authToken,
        categories: args.categories,
        delay: args.delay,
        timeout: args.timeout,
        verbose: args.verbose,
    });

    switch (args.format) {
        case 'json':
            console.log(formatJSON(result.findings, result.stats));
            break;
        default:
            console.log(formatConsole(result.findings, result.stats, { baseUrl: args.baseUrl }));
    }

    const exit = result.stats.findingsBySeverity.CRITICAL > 0 ? 2 :
                 result.stats.findingsBySeverity.HIGH > 0 ? 1 : 0;
    process.exit(exit);
}

main().catch(e => {
    console.error(`Error: ${e.message}`);
    process.exit(3);
});
