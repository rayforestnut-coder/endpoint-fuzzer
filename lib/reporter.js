'use strict';

const SEVERITY_COLORS = {
    CRITICAL: '\x1b[41m\x1b[37m', HIGH: '\x1b[31m',
    MEDIUM: '\x1b[33m', LOW: '\x1b[36m', INFO: '\x1b[90m',
};
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';

function formatConsole(findings, stats, options = {}) {
    const lines = [];
    lines.push('');
    lines.push(`${BOLD}endpoint-fuzzer${RESET} — DAST security fuzzer for REST APIs`);
    lines.push('─'.repeat(60));
    lines.push(`${DIM}Base URL:${RESET} ${options.baseUrl || 'N/A'}`);
    lines.push(`${DIM}Endpoints tested:${RESET} ${stats.endpointsTested}`);
    lines.push('─'.repeat(60));

    if (findings.length === 0) {
        lines.push('');
        lines.push(`  ${BOLD}\x1b[32m✓ No vulnerabilities detected from fuzzing${RESET}`);
        lines.push('');
    } else {
        lines.push('');
        const counts = Object.entries(stats.findingsBySeverity)
            .filter(([, v]) => v > 0)
            .map(([k, v]) => `${SEVERITY_COLORS[k] || ''}${k}: ${v}${RESET}`)
            .join('  ');
        lines.push(`  ${BOLD}${findings.length} finding${findings.length !== 1 ? 's' : ''}:${RESET}  ${counts}`);
        lines.push('');

        for (let i = 0; i < findings.length; i++) {
            const f = findings[i];
            const color = SEVERITY_COLORS[f.severity] || '';
            lines.push(`  ${BOLD}${i + 1}.${RESET} ${color}${f.severity}${RESET}  ${f.type} (${f.cwe})`);
            lines.push(`     ${DIM}Endpoint:${RESET} ${f.endpoint}`);
            lines.push(`     ${DIM}Payload:${RESET}  ${f.payload}`);
            lines.push(`     ${DIM}Evidence:${RESET} ${f.evidence}`);
            lines.push('');
        }
    }

    lines.push('─'.repeat(60));
    return lines.join('\n');
}

function formatJSON(findings, stats) {
    return JSON.stringify({ tool: 'endpoint-fuzzer', version: '1.0.0', stats, findings }, null, 2);
}

module.exports = { formatConsole, formatJSON };
