// The checks are the ones the website runs (docs/*.js, copied to lib/ by build.sh). Nothing leaves the editor.
const vscode = require("vscode"), fs = require("fs"), path = require("path"), vm = require("vm");
const box = vm.createContext({ jsyaml: require("./lib/js-yaml.min.js") });
for (const f of ["clients.js", "qryptex.js", "lint.js"]) vm.runInContext(fs.readFileSync(path.join(__dirname, "lib", f), "utf8"), box, f);
const Q = box.Qryptex;

function rows(doc) {
  const text = doc.getText().replace(/\r\n/g, "\n");
  if (text.length > 2e6 || !Q.isConfig(doc.fileName, text)) return null;
  return { text, kind: Q.kindOf(text, path.basename(doc.fileName)) };
}

exports.activate = function (ctx) {
  const marks = vscode.languages.createDiagnosticCollection("qryptex"), bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left), timers = new Map();
  bar.command = "qryptex.fixAll"; ctx.subscriptions.push(marks, bar);
  const show = () => {
    const d = vscode.window.activeTextEditor?.document, m = d && marks.get(d.uri);
    if (!d || !marks.has(d.uri)) return bar.hide();
    bar.text = m.length ? `$(unlock) Qryptex: ${m.length} risky ${m.length > 1 ? "lines" : "line"}` : "$(lock) Qryptex: quantum-safe";
    bar.tooltip = m.length ? "Repair every risky line in this file" : "No risky line found in this file"; bar.show();
  };
  const check = doc => {
    const r = rows(doc); if (!r) { marks.delete(doc.uri); return show(); }
    marks.set(doc.uri, Q.check(r.text, r.kind).map(x => {
      const l = doc.lineAt(x.line - 1), d = new vscode.Diagnostic(new vscode.Range(l.lineNumber, l.firstNonWhitespaceCharacterIndex, l.lineNumber, l.text.trimEnd().length), x.problem, x.level === "error" ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning);
      d.source = "Qryptex"; d.fixed = x.fixed; return d;
    })); show();
  };
  const later = doc => { clearTimeout(timers.get(doc)); timers.set(doc, setTimeout(() => { timers.delete(doc); if (!doc.isClosed) check(doc); }, 250)); };
  const swap = (edit, doc, n, fixed) => edit.replace(doc.uri, doc.lineAt(n).range, fixed.replace(/\n/g, doc.eol === vscode.EndOfLine.CRLF ? "\r\n" : "\n"));
  ctx.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(check), vscode.workspace.onDidChangeTextDocument(e => later(e.document)), vscode.workspace.onDidCloseTextDocument(d => marks.delete(d.uri)), vscode.window.onDidChangeActiveTextEditor(show),
    vscode.languages.registerCodeActionsProvider({ pattern: "**" }, { provideCodeActions: (doc, range, c) => c.diagnostics.filter(d => d.source === "Qryptex").flatMap(d => {
      const f = Q.check(doc.getText().replace(/\r\n/g, "\n"), rows(doc)?.kind || "nginx").find(x => x.line - 1 === d.range.start.line && x.fixed !== null); if (!f) return [];
      const a = new vscode.CodeAction("Make this line quantum-safe", vscode.CodeActionKind.QuickFix); a.diagnostics = [d]; a.isPreferred = true; a.edit = new vscode.WorkspaceEdit(); swap(a.edit, doc, f.line - 1, f.fixed); return [a];
    }) }, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
    vscode.commands.registerCommand("qryptex.fixAll", async () => {
      const doc = vscode.window.activeTextEditor?.document, r = doc && rows(doc); if (!r) return vscode.window.showInformationMessage("Qryptex: this is not a web server settings file.");
      const t = Q.fix(r.text, r.kind); if (t === r.text) return vscode.window.showInformationMessage("Qryptex: nothing to repair here.");
      const e = new vscode.WorkspaceEdit(); e.replace(doc.uri, new vscode.Range(0, 0, doc.lineCount, 0), t); await vscode.workspace.applyEdit(e);
    }));
  vscode.workspace.textDocuments.forEach(check);
};
exports.deactivate = () => {};
