// Run with node tests/process-status.mjs. Set CHROME_BIN for a non-default browser path.
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';

function exercise() {
  const el = id => document.getElementById(id);
  const checks = [];
  const check = (name, actual, expected) => {
    checks.push(actual === expected ? 'PASS ' + name : 'FAIL ' + name + ' got ' + actual);
  };
  const target = {id:'shell', name:'pwsh', path:'pwsh.exe', autoTree:false,
    runningPids:[42, 43], injectedPids:[42]};
  const proc = {pid:42, name:'pwsh.exe', createdMs:100};
  const state = {targets:[target], injectedProcesses:[proc], logs:[],
    settings:{language:'zh-CN'}, activeUpstream:{name:'test',addr:'localhost'}};
  const tick = () => window.receive({data:{type:'event', event:'tick', data:state}});
  const badge = () => el('detailInstList').querySelector('.badge').textContent;
  const log = (msg, pid=42) => {
    state.logs.push({receivedMs:110, time:'10:01:02', text:'[000.125] [' + pid + ':9] ' + msg});
    tick();
  };
  try {
    tick();
    check('no selection', el('homeTreePill').offsetWidth, 0);
    document.querySelector('[data-target-id="shell"]').click();
    check('root only', el('homeTreePill').textContent, '仅主进程');
    check('configured upstream', el('topPillStatus').textContent, '已选节点');
    check('injection alone', badge(), '已注入');
    check('second PID', el('detailInstList').querySelectorAll('.badge')[1].textContent, '未注入');
    target.autoTree = true;
    log('[Proxy] Handshake OK: test:80', 43);
    check('other PID', badge(), '已注入');
    check('tracking enabled', el('homeTreePill').textContent, '子进程自动追踪');
    log('[Init] stable core initialized.');
    check('init', badge(), '内核已初始化');
    log('[Proxy] Handshake OK: test:80');
    check('success', badge(), '最近握手成功');
    log('[Proxy] Handshake FAILED: test:80');
    check('failure', badge(), '最近握手失败');
    log('[Proxy] Blocked socket 7 in send');
    check('blocked', badge(), '最近连接被阻断');
    proc.createdMs = 120;
    tick();
    check('reused PID', badge(), '已注入');
    delete proc.createdMs;
    tick();
    check('legacy host', badge(), '已注入');
    proc.createdMs = 100;
    state.logs = [];
    tick();
    check('cleared history', badge(), '已注入');
    log('[DNS] Handshake OK: test:80');
    check('unrelated tag', badge(), '已注入');
    state.settings.language = 'en';
    tick();
    check('English', badge(), 'Injected');
    state.terminals = [{name:'powershell.exe',pid:42,injected:true}];
    log('[Proxy] Handshake OK: test:80');
    check('active list', el('activeProcsList').querySelector('.badge').textContent, 'Last handshake succeeded');
    document.querySelector('[data-terminal-card]').click();
    check('terminal', el('detailTree').textContent, 'Root Only');
    check('tracking hidden', el('homeTreePill').offsetWidth, 0);
    check('terminal event', badge(), 'Last handshake succeeded');
    const row = el('detailInstList').querySelector('.inst-item');
    check('terminal fits', row.scrollWidth <= row.clientWidth, true);
  } catch (e) { checks.push('FAIL ' + e.stack); }
  document.body.textContent = checks.join('\n');
}

const base = new URL('../ui/', import.meta.url);
const html = readFileSync(new URL('index.html', base), 'utf8')
  .replace('<head>', '<head><base href="' + base.href + '"><script>window.chrome ??= {}; window.chrome.webview = {addEventListener(_,fn){ window.receive=fn },postMessage(){}};</script>')
  .replace('</body>', () => '<script>(' + exercise + ')()</script></body>');
const file = join(tmpdir(), 'ghost-ui-' + randomUUID() + '.html');
writeFileSync(file, html);
try {
  const chrome = process.env.CHROME_BIN || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
  const dom = execFileSync(chrome, ['--headless','--user-data-dir=' + join(tmpdir(), 'ghost-ui-test-profile'),
    '--disable-background-networking','--no-first-run','--window-size=1280,900',
    '--dump-dom', pathToFileURL(file).href], {encoding:'utf8', timeout:20000, windowsHide:true});
  const report = dom.match(/<body>([^<]+)<\/body>/)?.[1];
  if (!report) throw new Error('Missing browser test report');
  console.log(report);
  if (report.includes('FAIL')) process.exitCode = 1;
} finally {
  unlinkSync(file);
}
