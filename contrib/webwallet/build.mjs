// Builds dist/aura-web-wallet.html: one self-contained file (no external scripts).
import { build } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
const VERSION = '0.1.0';
const logoPath = process.argv[2];
const r = await build({ entryPoints: ['src/app.js'], bundle: true, minify: true, format: 'iife', write: false, target: ['es2022'], legalComments: 'none' });
const js = r.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
const hash = createHash('sha256').update(js).digest('base64');
const logo = 'data:image/svg+xml;base64,' + readFileSync(logoPath).toString('base64');
let page = readFileSync('src/page.html', 'utf8');
page = page.replace('/*CSP_HASH*/', `'sha256-${hash}'`).replace('/*LOGO*/', logo).replace('/*VERSION*/', VERSION);
const [a, b] = page.split('/*APP*/');
page = a + js + b;
mkdirSync('dist', { recursive: true });
writeFileSync('dist/aura-web-wallet.html', page);
const sum = createHash('sha256').update(page).digest('hex');
writeFileSync('dist/aura-web-wallet.html.sha256', `${sum}  aura-web-wallet.html\n`);
console.log(`dist/aura-web-wallet.html ${page.length} bytes sha256 ${sum}`);
