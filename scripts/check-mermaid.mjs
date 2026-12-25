import { JSDOM } from 'jsdom'; import fs from 'fs';
const d = new JSDOM('<!DOCTYPE html><body></body>'); globalThis.window = d.window; globalThis.document = d.window.document;
const mermaid = (await import('mermaid')).default; mermaid.initialize({ maxTextSize: 1e9, maxEdges: 1e6 });
let bad = 0;
for (const f of process.argv.slice(2)) { try { const r = await mermaid.parse(fs.readFileSync(f, 'utf8')); console.log('ok', r.diagramType, f.split(/[\\/]/).pop()); } catch (e) { bad++; console.log('BAD', f, String(e.message).slice(0, 400)); } }
process.exit(bad ? 1 : 0);
