import * as path from 'path';
import * as vscode from 'vscode';
import { execFile } from 'child_process';
import { ApiError, ScanFileInput, ScanResult, scanFiles } from './api';

const GATE_SITE = 'https://ai-code-security-gate.onrender.com';
const MAX_FILE_BYTES = 200 * 1024; // 200 KB per file, same cap the gate uses
const MAX_WORKSPACE_FILES = 50;

/** File types the gate understands, matching the server-side scanner. */
const SCANNABLE_GLOB =
    '**/*.{py,js,ts,jsx,tsx,java,go,rb,php,yaml,yml,json,env,sh,tf}';
const EXCLUDE_GLOB =
    '**/{.git,node_modules,__pycache__,.venv,venv,.tox,dist,build,out}/**';

let output: vscode.OutputChannel;
let diagnostics: vscode.DiagnosticCollection;

export function activate(context: vscode.ExtensionContext): void {
    output = vscode.window.createOutputChannel('AI Code Security Gate');
    diagnostics = vscode.languages.createDiagnosticCollection('ai-code-security-gate');
    context.subscriptions.push(output, diagnostics);

    context.subscriptions.push(
        vscode.commands.registerCommand('aiCodeSecurityGate.scanFile', scanCurrentFile),
        vscode.commands.registerCommand('aiCodeSecurityGate.scanWorkspace', scanWorkspace)
    );
}

export function deactivate(): void {
    diagnostics?.clear();
}

interface GateConfig {
    apiKey: string;
    apiUrl: string;
}

function getConfig(): GateConfig {
    const config = vscode.workspace.getConfiguration('aiCodeSecurityGate');
    const apiKey = (config.get<string>('apiKey') ?? '').trim();
    const apiUrl = (config.get<string>('apiUrl') ?? GATE_SITE).trim() || GATE_SITE;
    return { apiKey, apiUrl };
}

async function requireApiKey(): Promise<GateConfig | undefined> {
    const cfg = getConfig();
    if (cfg.apiKey) {
        return cfg;
    }
    const action = await vscode.window.showErrorMessage(
        'AI Code Security Gate: no API key set. Get a free key from the gate site, then paste it into settings.',
        'Open Settings',
        'Open Gate Site'
    );
    if (action === 'Open Settings') {
        await vscode.commands.executeCommand(
            'workbench.action.openSettings',
            'aiCodeSecurityGate.apiKey'
        );
    } else if (action === 'Open Gate Site') {
        await vscode.env.openExternal(vscode.Uri.parse(GATE_SITE));
    }
    return undefined;
}

function severityToDiagnostic(severity: string): vscode.DiagnosticSeverity {
    switch ((severity || '').toLowerCase()) {
        case 'critical':
        case 'high':
            return vscode.DiagnosticSeverity.Error;
        case 'medium':
            return vscode.DiagnosticSeverity.Warning;
        default:
            return vscode.DiagnosticSeverity.Information;
    }
}

function findingRange(
    doc: vscode.TextDocument | undefined,
    line: number
): vscode.Range {
    const zeroBased = Math.max(0, (line || 1) - 1);
    if (doc && zeroBased < doc.lineCount) {
        const text = doc.lineAt(zeroBased).text;
        return new vscode.Range(zeroBased, 0, zeroBased, Math.max(text.length, 1));
    }
    return new vscode.Range(zeroBased, 0, zeroBased, 1);
}

function reportResult(result: ScanResult, label: string): void {
    const c = result.counts;
    output.clear();
    output.appendLine(`AI Code Security Gate — ${label}`);
    output.appendLine(`Verdict: ${result.verdict}`);
    output.appendLine(
        `Files scanned: ${result.files_scanned} | Critical: ${c.critical} | High: ${c.high} | Medium: ${c.medium} | Low: ${c.low} | Secrets: ${result.secrets}`
    );
    for (const reason of result.reasons) {
        output.appendLine(`Reason: ${reason}`);
    }
    if (result.findings.length === 0) {
        output.appendLine('No findings.');
    } else {
        for (const f of result.findings) {
            output.appendLine(
                `[${(f.severity || 'low').toUpperCase()}] ${f.file}:${f.line || 0} ${f.rule_id} — ${f.title}`
            );
            if (f.snippet) {
                output.appendLine(`    ${f.snippet.replace(/\s+/g, ' ').slice(0, 200)}`);
            }
        }
    }
    output.show(true);

    // Publish findings as editor diagnostics, grouped per file.
    const byFile = new Map<string, vscode.Diagnostic[]>();
    const docs = new Map<string, vscode.TextDocument>();
    for (const doc of vscode.workspace.textDocuments) {
        docs.set(doc.uri.fsPath, doc);
    }
    for (const f of result.findings) {
        const filePath = path.isAbsolute(f.file)
            ? f.file
            : workspaceFilePath(f.file);
        if (!filePath) {
            continue;
        }
        const doc = docs.get(filePath);
        const diag = new vscode.Diagnostic(
            findingRange(doc, f.line),
            `${f.title} [${f.rule_id}]`,
            severityToDiagnostic(f.severity)
        );
        diag.source = 'AI Code Security Gate';
        diag.code = f.rule_id;
        const list = byFile.get(filePath) ?? [];
        list.push(diag);
        byFile.set(filePath, list);
    }
    diagnostics.clear();
    for (const [filePath, diags] of byFile) {
        diagnostics.set(vscode.Uri.file(filePath), diags);
    }

    const summary =
        `${result.verdict} — ${result.findings.length} finding(s), ` +
        `${result.secrets} secret(s) ` +
        `(Critical ${c.critical}, High ${c.high}, Medium ${c.medium}, Low ${c.low})`;
    if (result.verdict === 'FAIL') {
        void vscode.window.showErrorMessage(
            `AI Code Security Gate: FAIL — do not merge yet. ${summary}`
        );
    } else if (result.verdict === 'WARN') {
        void vscode.window.showWarningMessage(
            `AI Code Security Gate: WARN — safe to merge with warnings. ${summary}`
        );
    } else {
        void vscode.window.showInformationMessage(
            `AI Code Security Gate: PASS — code is clean. ${summary}`
        );
    }
}

function workspaceFilePath(relativePath: string): string | undefined {
    const folder = vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
        return undefined;
    }
    return path.join(folder.uri.fsPath, relativePath);
}

function relativePath(uri: vscode.Uri): string {
    return vscode.workspace.asRelativePath(uri, false);
}

async function handleApiError(err: unknown): Promise<void> {
    output.appendLine(`Scan failed: ${err instanceof Error ? err.message : String(err)}`);
    output.show(true);
    if (err instanceof ApiError && err.statusCode === 402) {
        const action = await vscode.window.showErrorMessage(
            'AI Code Security Gate: out of credit. Top up with USDC on Base from the gate site.',
            'Open Gate Site'
        );
        if (action === 'Open Gate Site') {
            await vscode.env.openExternal(vscode.Uri.parse(GATE_SITE));
        }
        return;
    }
    if (err instanceof ApiError && err.statusCode === 401) {
        const action = await vscode.window.showErrorMessage(
            'AI Code Security Gate: invalid API key. Check aiCodeSecurityGate.apiKey in settings.',
            'Open Settings'
        );
        if (action === 'Open Settings') {
            await vscode.commands.executeCommand(
                'workbench.action.openSettings',
                'aiCodeSecurityGate.apiKey'
            );
        }
        return;
    }
    await vscode.window.showErrorMessage(
        `AI Code Security Gate: scan failed — ${err instanceof Error ? err.message : String(err)}`
    );
}

async function scanCurrentFile(): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        await vscode.window.showWarningMessage(
            'AI Code Security Gate: open a file first, then scan it.'
        );
        return;
    }
    const cfg = await requireApiKey();
    if (!cfg) {
        return;
    }
    const doc = editor.document;
    const content = doc.getText();
    if (!content.trim()) {
        await vscode.window.showWarningMessage(
            'AI Code Security Gate: the current file is empty — nothing to scan.'
        );
        return;
    }
    if (Buffer.byteLength(content, 'utf8') > MAX_FILE_BYTES) {
        await vscode.window.showWarningMessage(
            'AI Code Security Gate: file is larger than 200 KB and cannot be scanned.'
        );
        return;
    }
    await vscode.window.withProgress(
        {
            location: vscode.ProgressLocation.Notification,
            title: 'AI Code Security Gate: scanning current file…',
            cancellable: false,
        },
        async () => {
            try {
                const result = await scanFiles(cfg.apiUrl, cfg.apiKey, [
                    { path: relativePath(doc.uri), content },
                ]);
                reportResult(result, relativePath(doc.uri));
            } catch (err) {
                await handleApiError(err);
            }
        }
    );
}

function gitChangedFiles(root: string): Promise<string[]> {
    return new Promise((resolve) => {
        execFile(
            'git',
            ['status', '--porcelain', '--', '.'],
            { cwd: root, timeout: 15000 },
            (err, stdout) => {
                if (err || !stdout.trim()) {
                    resolve([]);
                    return;
                }
                const files: string[] = [];
                for (const line of stdout.split('\n')) {
                    if (line.length < 4) {
                        continue;
                    }
                    let filePath = line.slice(3).trim();
                    // Renames look like "old -> new": scan the new path.
                    const arrow = filePath.indexOf(' -> ');
                    if (arrow >= 0) {
                        filePath = filePath.slice(arrow + 4);
                    }
                    // Git quotes paths with special characters.
                    if (filePath.startsWith('"') && filePath.endsWith('"')) {
                        filePath = filePath.slice(1, -1);
                    }
                    if (filePath) {
                        files.push(filePath);
                    }
                }
                resolve(files);
            }
        );
    });
}

async function collectWorkspaceFiles(root: vscode.Uri): Promise<ScanFileInput[]> {
    const changed = await gitChangedFiles(root.fsPath);
    let uris: vscode.Uri[];
    if (changed.length > 0) {
        uris = changed.map((rel) => vscode.Uri.joinPath(root, rel));
    } else {
        const found = await vscode.workspace.findFiles(SCANNABLE_GLOB, EXCLUDE_GLOB, MAX_WORKSPACE_FILES);
        const dockerfiles = await vscode.workspace.findFiles('**/Dockerfile', EXCLUDE_GLOB, 10);
        uris = [...found, ...dockerfiles];
    }

    const files: ScanFileInput[] = [];
    for (const uri of uris) {
        if (files.length >= MAX_WORKSPACE_FILES) {
            break;
        }
        try {
            const bytes = await vscode.workspace.fs.readFile(uri);
            if (bytes.length === 0 || bytes.length > MAX_FILE_BYTES) {
                continue;
            }
            files.push({
                path: relativePath(uri),
                content: Buffer.from(bytes).toString('utf8'),
            });
        } catch {
            // Unreadable or binary file: skip it, keep scanning the rest.
            continue;
        }
    }
    return files;
}

async function scanWorkspace(): Promise<void> {
    const folder = vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
        await vscode.window.showWarningMessage(
            'AI Code Security Gate: open a folder first, then scan the workspace.'
        );
        return;
    }
    const cfg = await requireApiKey();
    if (!cfg) {
        return;
    }
    await vscode.window.withProgress(
        {
            location: vscode.ProgressLocation.Notification,
            title: 'AI Code Security Gate: scanning workspace…',
            cancellable: false,
        },
        async () => {
            try {
                const files = await collectWorkspaceFiles(folder.uri);
                if (files.length === 0) {
                    await vscode.window.showInformationMessage(
                        'AI Code Security Gate: no scannable files found in the workspace.'
                    );
                    return;
                }
                const result = await scanFiles(cfg.apiUrl, cfg.apiKey, files);
                reportResult(result, `workspace (${folder.name}) — ${files.length} file(s) sent`);
            } catch (err) {
                await handleApiError(err);
            }
        }
    );
}
