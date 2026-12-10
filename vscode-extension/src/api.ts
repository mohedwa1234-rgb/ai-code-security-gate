import * as http from 'http';
import * as https from 'https';

/**
 * Minimal client for the AI Code Security Gate REST API.
 * No third-party dependencies: plain Node http/https only.
 * The API key is supplied by the caller (from the user's own VS Code
 * settings) and is sent only to the configured gate API base URL.
 */

export interface ScanFileInput {
    path: string;
    content: string;
}

export interface ScanFinding {
    rule_id: string;
    severity: string;
    title: string;
    file: string;
    line: number;
    snippet?: string;
    engine?: string;
}

export interface ScanCounts {
    critical: number;
    high: number;
    medium: number;
    low: number;
}

export interface ScanResult {
    verdict: 'PASS' | 'WARN' | 'FAIL' | string;
    counts: ScanCounts;
    secrets: number;
    reasons: string[];
    findings: ScanFinding[];
    files_scanned: number;
}

export class ApiError extends Error {
    constructor(
        message: string,
        public readonly statusCode?: number,
        public readonly detail?: string
    ) {
        super(message);
        this.name = 'ApiError';
    }
}

function postJson(
    url: string,
    apiKey: string,
    body: unknown,
    timeoutMs: number
): Promise<unknown> {
    return new Promise((resolve, reject) => {
        let parsed: URL;
        try {
            parsed = new URL(url);
        } catch {
            reject(new ApiError(`Invalid API URL: ${url}`));
            return;
        }
        const payload = JSON.stringify(body);
        const isHttps = parsed.protocol === 'https:';
        const transport = isHttps ? https : http;
        const req = transport.request(
            {
                protocol: parsed.protocol,
                hostname: parsed.hostname,
                port: parsed.port || (isHttps ? 443 : 80),
                path: `${parsed.pathname}${parsed.search}`,
                method: 'POST',
                timeout: timeoutMs,
                headers: {
                    'Content-Type': 'application/json',
                    'Content-Length': Buffer.byteLength(payload),
                    'X-API-Key': apiKey,
                },
            },
            (res) => {
                const chunks: Buffer[] = [];
                res.on('data', (chunk: Buffer | string) => {
                    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                });
                res.on('end', () => {
                    const text = Buffer.concat(chunks).toString('utf8');
                    let data: unknown = text;
                    try {
                        data = text ? JSON.parse(text) : {};
                    } catch {
                        // Keep the raw text for the error message below.
                    }
                    const status = res.statusCode ?? 0;
                    if (status >= 200 && status < 300) {
                        resolve(data);
                        return;
                    }
                    const detail =
                        typeof data === 'object' && data !== null && 'detail' in data
                            ? String((data as { detail: unknown }).detail)
                            : text.slice(0, 300);
                    if (status === 401) {
                        reject(
                            new ApiError(
                                'Invalid API key. Check aiCodeSecurityGate.apiKey in settings.',
                                status,
                                detail
                            )
                        );
                    } else if (status === 402) {
                        reject(
                            new ApiError(
                                'Out of credit (free scans and balance used up). Top up with USDC on Base from the gate site.',
                                status,
                                detail
                            )
                        );
                    } else if (status === 429) {
                        reject(
                            new ApiError(
                                'Rate limited by the gate API. Wait a moment and try again.',
                                status,
                                detail
                            )
                        );
                    } else {
                        reject(
                            new ApiError(
                                `Gate API returned HTTP ${status}: ${detail || 'no details'}`,
                                status,
                                detail
                            )
                        );
                    }
                });
            }
        );
        req.on('timeout', () => {
            req.destroy(new Error('Request timed out'));
        });
        req.on('error', (err: Error) => {
            reject(new ApiError(`Could not reach the gate API: ${err.message}`));
        });
        req.write(payload);
        req.end();
    });
}

/**
 * Scan files with the live gate API: POST {apiUrl}/scan with an
 * X-API-Key header and a { files: [{ path, content }] } body.
 * Returns the live verdict, counts and findings. Nothing is mocked.
 */
export async function scanFiles(
    apiUrl: string,
    apiKey: string,
    files: ScanFileInput[]
): Promise<ScanResult> {
    const base = apiUrl.replace(/\/+$/, '');
    const data = (await postJson(`${base}/scan`, apiKey, { files }, 120000)) as Partial<ScanResult>;
    return {
        verdict: typeof data.verdict === 'string' ? data.verdict : 'PASS',
        counts: {
            critical: data.counts?.critical ?? 0,
            high: data.counts?.high ?? 0,
            medium: data.counts?.medium ?? 0,
            low: data.counts?.low ?? 0,
        },
        secrets: data.secrets ?? 0,
        reasons: Array.isArray(data.reasons) ? data.reasons.map(String) : [],
        findings: Array.isArray(data.findings) ? (data.findings as ScanFinding[]) : [],
        files_scanned: data.files_scanned ?? files.length,
    };
}
