// Панель ServerSecurityGo.
//
// Безопасность: имена процессов, командные строки и пути контролирует
// потенциальный злоумышленник, поэтому весь вывод идёт через
// textContent (функция h ниже). innerHTML не используется нигде.
'use strict';

// ---------------------------------------------------------------------
// Утилиты
// ---------------------------------------------------------------------

// Невидимые символы форматирования (см. model.InvisibleRune): «справа
// налево» U+202E и символы нулевой ширины позволили бы процессу показать в
// панели не ту команду, что он выполняет. Заменяются видимым «�».
const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u061C]/g;
const vis = (s) => String(s).replace(INVISIBLE, '\uFFFD');

/** Создаёт DOM-элемент. attrs: class, title, data-*, обработчики on*. */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'class') el.className = v;
      else el.setAttribute(k, v === true ? '' : vis(v));
    }
  }
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(vis(c)));
  }
  return el;
}

const $ = (id) => document.getElementById(id);
const RISKS = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const riskNum = (r) => RISKS.indexOf(r);
const riskBadge = (r) => h('span', { class: 'risk risk-' + r }, r);

// Названия типов событий и категорий признаков — из общего каталога
// (event.<тип>, cat.<категория>), неизвестное значение выводится как есть.
const EVENT_TYPES = ['baseline', 'started', 'exited', 'changed', 'risk_up', 'risk_down', 'finding', 'listen', 'system', 'audit'];
const CATEGORIES = ['location', 'integrity', 'masquerade', 'chain', 'network', 'content', 'behavior', 'environment', 'privilege', 'persistence', 'exposure', 'rootkit', 'info'];
const eventName = (t) => (EVENT_TYPES.includes(t) ? tr('event.' + t) : t);

// Подписи доступности порта, состояния ufw и межсетевого экрана для порта.
// Явные вызовы tr('…'), а не склейка ключа: keys_test сверяет их с каталогом.
const SCOPE_NAMES = {
  public: () => tr('tui.scope.public'), private: () => tr('tui.scope.private'),
  loopback: () => tr('tui.scope.loopback'), netns: () => tr('tui.scope.netns'),
};
const FW_NAMES = {
  open: () => tr('tui.fw.open'), filtered: () => tr('tui.fw.filtered'), bypassed: () => tr('tui.fw.bypassed'),
};
const UFW_NAMES = {
  absent: () => tr('tui.ufw.absent'), inactive: () => tr('tui.ufw.inactive'), active: () => tr('tui.ufw.active'),
};
const STATUS_NAMES = {
  pass: () => tr('audit.status.pass'), fail: () => tr('audit.status.fail'), warn: () => tr('audit.status.warn'),
  info: () => tr('audit.status.info'), 'n/a': () => tr('audit.status.na'), unknown: () => tr('audit.status.unknown'),
};
const GROUP_NAMES = { ssh: () => tr('audit.group.ssh'), accounts: () => tr('audit.group.accounts'), sudo: () => tr('audit.group.sudo'), kernel: () => tr('audit.group.kernel'), filesystem: () => tr('audit.group.filesystem'), updates: () => tr('audit.group.updates'), firewall: () => tr('audit.group.firewall') };
const STATUS_CLASS = { pass: 'st-pass', fail: 'st-fail', warn: 'st-warn', info: 'st-info', 'n/a': 'st-na', unknown: 'st-unknown' };
const STATUS_RANK = { fail: 0, warn: 1, unknown: 2, info: 3, pass: 4, 'n/a': 5 };
const F2B_ACTIONS = {
  ban: () => tr('web.f2b.act.ban'), unban: () => tr('web.f2b.act.unban'), restore: () => tr('web.f2b.act.restore'),
  increase: () => tr('web.f2b.act.increase'), start: () => tr('web.f2b.act.start'), stop: () => tr('web.f2b.act.stop'),
  jail_start: () => tr('web.f2b.act.jail_start'), jail_stop: () => tr('web.f2b.act.jail_stop'),
};
const label = (names, v) => (names[v] ? names[v]() : (v || '—'));
const endpoint = (addr, port) => (addr.includes(':') ? `[${addr}]:${port}` : `${addr}:${port}`);
const categoryName = (c) => (CATEGORIES.includes(c) ? tr('cat.' + c) : c);

function fmtBytes(n) {
  if (!n) return '0';
  const u = tr('web.units').split(',');
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i];
}
function fmtTime(t) {
  if (!t || t.startsWith('0001')) return '—';
  return new Date(t).toLocaleString(dateLocale());
}
function fmtAgo(t) {
  if (!t || t.startsWith('0001')) return '—';
  let s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
  const d = Math.floor(s / 86400); s -= d * 86400;
  const hh = Math.floor(s / 3600); s -= hh * 3600;
  const m = Math.floor(s / 60);
  if (d > 0) return tr('tui.ago.days', d, hh);
  if (hh > 0) return tr('tui.ago.hours', hh, m);
  if (m > 0) return tr('tui.ago.minutes', m);
  return tr('tui.ago.seconds', Math.floor(s));
}
function fmtPct(v) { return (v || 0).toFixed(1); }

function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add('hidden'), 1800);
}

/** Копирует текст в буфер обмена (с запасным вариантом для старых браузеров). */
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const ta = h('textarea', { class: 'offscreen' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast(tr('web.copied'));
}

// ---------------------------------------------------------------------
// API
// ---------------------------------------------------------------------

const state = {
  csrf: '', status: null, processes: [], sockets: [], events: [], system: null, tree: null, exposure: null, audit: null, fail2ban: null, ufw: null,
  metrics: null, mrange: '1h', netload: null,
  refreshError: '', tab: 'overview', mode: 1, profile: 0, filters: {}, selected: '', sort: {}, showAll: {}, collapsed: new Set(), treeExpandedAll: false,
};

const sections = [
  ['overview'], ['suspicious','all','tree'], ['net','ports','netload','ufw'],
  ['system','audit','logins','fail2ban','learning'], ['metrics'], ['history','changes','timeline'], ['scanner'],
];

const reportCache = new Map();
const cachedPaths = new Set(['/api/system?summary=1', '/api/audit', '/api/ufw', '/api/changes']);

async function api(path, opts = {}) {
  const headers = { 'Accept': 'application/json', 'X-SSG-Lang': I18N.lang };
  const get = !opts.method || opts.method === 'GET';
  if (!get) { headers['X-CSRF-Token'] = state.csrf; reportCache.clear(); }
  const cached = get && cachedPaths.has(path) ? reportCache.get(path) : null;
  if (cached) headers['If-None-Match'] = cached.etag;
  try {
    const r = await fetch(path, { credentials: 'same-origin', ...opts, headers });
    if (r.status === 401) { location.href = '/login'; throw new Error('unauthorized'); }
    if (r.status === 304) {
      if (!cached) throw new Error(tr('web.err.report'));
      return cached.data;
    }
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
    const etag = r.headers.get('ETag');
    if (get && cachedPaths.has(path)) {
      if (etag) reportCache.set(path, { etag, data }); else reportCache.delete(path);
    }
    return data;
  } catch (e) { reportCache.clear(); throw e; }
}

// ---------------------------------------------------------------------
// Таблицы
// ---------------------------------------------------------------------

const PAGE = 400; // строк до кнопки «показать все»

/**
 * Рисует таблицу. cols: [{t: заголовок, v: (row)=>значение для сортировки,
 * r: (row)=>содержимое ячейки, c: класс ячейки}]. Сортировка по клику.
 */
function renderTable(id, cols, rows, onClick, emptyText) {
  const table = $(id);
  const process = id === 't-all' || id === 't-suspicious';
  const restore = process && table.contains(document.activeElement);
  const sort = state.sort[id] || { col: -1, dir: 1 };
  if (sort.col >= 0 && cols[sort.col]) {
    const v = cols[sort.col].v;
    rows = rows.slice().sort((a, b) => {
      const x = v(a), y = v(b);
      return (x < y ? -1 : x > y ? 1 : 0) * sort.dir;
    });
  }
  const head = h('tr', null, cols.map((c, i) => h('th', {
    class: i === sort.col ? 'sorted' : '',
    title: tr('web.sort'),
    onclick: () => {
      state.sort[id] = { col: i, dir: sort.col === i ? -sort.dir : (c.desc ? -1 : 1) };
      renderAll();
    },
  }, c.t, i === sort.col ? (sort.dir > 0 ? ' ▲' : ' ▼') : '')));
  const limit = state.showAll[id] ? rows.length : PAGE;
  const body = h('tbody');
  for (const row of rows.slice(0, limit)) {
    const select = () => {
      if (process) { state.selected = row.key; $('process-exit').textContent = ''; }
      onClick(row);
    };
    body.append(h('tr', { onclick: onClick ? select : null, tabindex: process ? 0 : null,
      class: process && state.selected === row.key ? 'selected' : '',
      onkeydown: process ? e => { if (e.key === 'Enter') select(); } : null,
      onfocus: process ? () => { state.selected = row.key; } : null,
    }, cols.map((c) => h('td', { class: c.c || '' }, c.r(row)))));
  }
  table.replaceChildren(h('thead', null, head), body);
  if (restore) body.querySelector('.selected')?.focus({preventScroll:true});
  const wrap = table.parentElement;
  wrap.querySelectorAll('.empty,.more').forEach((e) => e.remove());
  if (rows.length === 0) wrap.append(h('div', { class: 'empty' }, emptyText || tr('web.no_data')));
  if (rows.length > limit) {
    wrap.append(h('div', { class: 'more' }, tr('web.shown', limit, rows.length) + ' ',
      h('button', { class: 'small secondary', type: 'button', onclick: () => { state.showAll[id] = true; renderAll(); } }, tr('web.show_all'))));
  }
}

function findingTags(p) {
  return h('div', null, p.findings.map((f) => h('span', {
    class: 'tag' + (f.strong ? ' strong' : '') + (f.suppressed ? ' supp' : ''),
    title: tr('web.tag_title', categoryName(f.category), f.weight) + (f.suppressed ? ', ' + tr('tui.suppressed') : ''),
  }, tx(f.title))));
}

// Значения фильтров процессов.
function procFilter() {
  const q = $('f-q').value.trim().toLowerCase();
  const pid = $('f-pid').value.trim();
  const user = $('f-user').value.trim().toLowerCase();
  const name = $('f-name').value.trim().toLowerCase();
  const path = $('f-path').value.trim().toLowerCase();
  const risk = $('f-risk').value;
  const kernel = $('f-kernel').checked;
  return (p) => {
    if (!kernel && p.kernel) return false;
    if (pid && String(p.pid) !== pid && String(p.ppid) !== pid) return false;
    if (user && !p.user.toLowerCase().includes(user)) return false;
    if (name && !p.name.toLowerCase().includes(name)) return false;
    if (path && !(p.exe || '').toLowerCase().includes(path)) return false;
    if (risk && riskNum(p.risk) < riskNum(risk)) return false;
    if (q) {
      const hay = [p.pid, p.name, p.user, p.exe, p.cmdline, p.container, ...(p.ports || []), ...p.findings.flatMap((f) => [f.id, tx(f.title)])].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  };
}

// Колонки таблиц процессов. Заголовки — функции: язык можно переключить на лету.
const colPID = () => ({ t: 'PID', v: (p) => p.pid, r: (p) => p.pid, c: 'num' });
const colName = () => ({ t: tr('tui.k.name'), v: (p) => p.name.toLowerCase(), r: (p) => h('span', null, p.name, p.container ? h('span', { class: 'tag', title: tr('web.container') }, '⧉ ' + p.container) : '') });
const colUser = () => ({ t: tr('tui.k.user'), v: (p) => p.user, r: (p) => p.user, c: 'nowrap' });
const colRisk = () => ({ t: tr('web.col.risk'), v: (p) => riskNum(p.risk) * 1000 + p.score, r: (p) => riskBadge(p.risk), desc: true });
const colPath = () => ({ t: tr('tui.k.path'), v: (p) => p.exe || '', r: (p) => h('span', { title: p.exe }, p.exe ? p.exe + (p.exeDeleted ? ' ' + tr('tui.deleted') : '') : (p.kernel ? tr('web.kernel_short') : '—')), c: 'path' });
const colCmd = () => ({ t: tr('web.col.cmdline'), v: (p) => p.cmdline, r: (p) => h('span', { title: p.cmdline, class: 'mono' }, p.cmdline || '—'), c: 'cmd' });

function renderSuspicious() {
  const f = procFilter();
  const rows = state.processes.filter((p) => p.risk !== 'INFO' && f(p));
  if (!state.sort['t-suspicious']) state.sort['t-suspicious'] = { col: 0, dir: -1 };
  renderTable('t-suspicious', [
    colRisk(), colPID(), colName(), colUser(),
    { t: tr('web.col.path_cmd'), v: (p) => p.exe, r: (p) => h('div', null, h('div', { class: 'mono', title: p.exe }, p.exe || '—'), h('div', { class: 'mono muted', title: p.cmdline }, p.cmdline.length > 140 ? p.cmdline.slice(0, 140) + '…' : p.cmdline)), c: 'wrap' },
    { t: tr('tui.h.findings'), v: (p) => p.findings.length, r: findingTags, c: 'wrap', desc: true },
    { t: tr('web.col.score'), v: (p) => p.score, r: (p) => p.score, c: 'num', desc: true },
    { t: tr('tui.k.first'), v: (p) => p.firstSeen, r: (p) => fmtTime(p.firstSeen), c: 'nowrap' },
    { t: tr('tui.k.last'), v: (p) => p.lastSeen, r: (p) => fmtTime(p.lastSeen), c: 'nowrap' },
    { t: tr('tui.h.recommendation'), v: () => 0, r: (p) => tx(p.recommendations && p.recommendations[0]), c: 'wrap' },
  ], rows, (p) => openCard(p.key), tr('web.empty.suspicious'));
}

function renderAllProcs() {
  const rows = state.processes.filter(procFilter());
  renderTable('t-all', [
    colPID(),
    { t: 'PPID', v: (p) => p.ppid, r: (p) => p.ppid, c: 'num' },
    colName(), colUser(),
    { t: 'CPU %', v: (p) => p.cpuPercent, r: (p) => fmtPct(p.cpuPercent) + (p.cpuAverage ? '*' : ''), c: 'num', desc: true },
    { t: 'RAM', v: (p) => p.rssBytes, r: (p) => fmtBytes(p.rssBytes), c: 'num', desc: true },
    { t: tr('web.col.uptime'), v: (p) => p.startTime, r: (p) => fmtAgo(p.startTime), c: 'nowrap' },
    colPath(), colCmd(), colRisk(),
  ], rows, (p) => openCard(p.key));
}

function renderNet() {
  const q = $('n-q').value.trim().toLowerCase();
  const proto = $('n-proto').value;
  const st = $('n-state').value;
  const ext = $('n-external').checked;
  const isLocal = (a) => !a || a === '0.0.0.0' || a === '::' || a.startsWith('127.') || a === '::1';
  const rows = state.sockets.filter((s) => {
    if (proto && s.proto !== proto) return false;
    if (st && s.state !== st) return false;
    if (ext && isLocal(s.remoteAddr)) return false;
    if (q) {
      const hay = [s.localAddr, s.localPort, s.remoteAddr, s.remotePort, s.procName, s.pid, s.user].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  renderTable('t-net', [
    { t: tr('tui.k.proto'), v: (s) => s.proto, r: (s) => s.proto },
    { t: tr('tui.k.local'), v: (s) => s.localPort, r: (s) => `${s.localAddr}:${s.localPort}`, c: 'mono' },
    { t: tr('tui.k.remote'), v: (s) => s.remoteAddr, r: (s) => (s.remotePort ? `${s.remoteAddr}:${s.remotePort}` : '—'), c: 'mono' },
    { t: tr('tui.k.state'), v: (s) => s.state, r: (s) => s.state },
    { t: 'PID', v: (s) => s.pid || 0, r: (s) => s.pid || '—', c: 'num' },
    { t: tr('tui.title.process'), v: (s) => s.procName || '', r: (s) => s.procName || h('span', { class: 'muted', title: tr('tui.no_owner') }, tr('tui.unknown')) },
    { t: tr('tui.k.user'), v: (s) => s.user || '', r: (s) => s.user || '' },
    { t: 'Netns', v: (s) => s.netns || '', r: (s) => s.netns || '', c: 'mono' },
  ], rows, (s) => s.procKey && openCard(s.procKey));
}

function renderPorts() {
  const x = state.exposure;
  if (!x) return;
  const addrs = (x.addrs || []).filter((a) => a.scope !== 'loopback');
  $('ports-addrs').replaceChildren(...(addrs.length ? addrs.map((a) => h('li', { class: 'mono' }, a.addr + (a.iface ? ` (${a.iface})` : '') + ' — ' + label(SCOPE_NAMES, a.scope)))
    : [h('li', { class: 'muted' }, tr('web.ports.no_addrs'))]));
  const fw = x.firewall || {};
  $('ports-fw').replaceChildren(
    ...kv('ufw', label(UFW_NAMES, fw.ufw) + (fw.ufw === 'active' ? ' · ' + tr('tui.ufw.policy', fw.defaultInput, fw.rules) : '')),
    ...kv('Docker', (x.bindings || []).length ? tr('tui.ports.bindings', x.bindings.length) : tr('tui.ports.no_bindings')),
  );

  const q = $('p-q').value.trim().toLowerCase();
  const scope = $('p-scope').value;
  const risky = $('p-risky').checked;
  const rows = (x.entries || []).filter((e) => {
    if (scope && e.scope !== scope) return false;
    if (risky && (riskNum(e.risk) < 1 || e.suppressed)) return false;
    if (q) {
      const hay = [e.proto, e.addr, e.port, e.service && e.service.name, e.procName, e.pid, e.user, e.exe, e.container,
        e.docker && e.docker.image].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  if (!state.sort['t-ports']) state.sort['t-ports'] = { col: 0, dir: -1 };
  renderTable('t-ports', [
    { t: tr('web.col.risk'), v: (e) => riskNum(e.risk) * 10 + (e.scope === 'public' ? 1 : 0), r: (e) => h('span', null, riskBadge(e.risk), e.suppressed ? h('span', { class: 'tag' }, tr('tui.suppressed')) : ''), desc: true },
    { t: tr('tui.k.proto'), v: (e) => e.proto, r: (e) => e.proto },
    { t: tr('tui.k.address'), v: (e) => e.port, r: (e) => endpoint(e.addr, e.port), c: 'mono' },
    { t: tr('tui.k.reach'), v: (e) => e.scope, r: (e) => h('span', null, label(SCOPE_NAMES, e.scope),
      e.allInterfaces ? h('span', { class: 'tag', title: tr('tui.all_ifaces_title') }, tr('tui.all_ifaces')) : '',
      e.firewall ? h('span', { class: 'tag' + (e.firewall === 'bypassed' ? ' strong' : '') }, label(FW_NAMES, e.firewall)) : '') },
    { t: tr('tui.k.service'), v: (e) => (e.service ? e.service.name : ''), r: (e) => (e.service ? e.service.name : '—') },
    { t: tr('tui.title.process'), v: (e) => e.procName || '', r: (e) => (e.pid ? `${e.procName} (${e.pid}, ${e.user})` : h('span', { class: 'muted' }, e.docker ? 'docker' : tr('tui.unknown'))) },
    { t: tr('tui.k.container'), v: (e) => e.container || '', r: (e) => (e.docker ? `${e.container} (${e.docker.image || '?'}) → ${e.docker.containerPort}` : (e.container || '')), c: 'wrap' },
    { t: tr('tui.h.facts'), v: () => 0, r: (e) => h('ul', { class: 'findings' }, (e.evidence || []).slice(1).map((m) => h('li', null, tx(m)))), c: 'wrap' },
    { t: tr('tui.h.recommendation'), v: () => 0, r: (e) => tx(e.recommendation), c: 'wrap' },
  ], rows, (e) => e.procKey && openCard(e.procKey), tr('web.ports.empty'));
}

function auditAttention(c) {
  return c.change || !['pass', 'info', 'n/a'].includes(c.status);
}

function renderAudit() {
  const a = state.audit;
  if (!a) return;
  const btn = $('btn-audit-run');
  btn.disabled = !a.enabled || a.running;
  if (!a.enabled) {
    $('audit-when').textContent = tr('web.audit.disabled');
    $('audit-score').textContent = '';
  } else if (!a.ready || a.running) {
    $('audit-when').textContent = tr('web.audit.running');
    $('audit-score').textContent = '';
  } else {
    const next = new Date(new Date(a.time).getTime() + a.interval * 1000).toISOString();
    $('audit-when').textContent = tr('web.audit.when', fmtTime(a.time), a.durationMs, fmtTime(next));
    const s = a.summary;
    $('audit-score').textContent = tr('web.audit.score', a.passed, a.total, s.fail, s.warn, s.info, s.na, s.unknown);
  }
  if (a.enabled && a.ready && a.inventorySource) {
    const src = a.inventorySource;
    $('audit-when').textContent += ' · ' + (!src.ready ? tr('web.audit.inventory_pending') : src.incomplete ? tr('web.audit.inventory_incomplete', fmtTime(src.time)) : tr('web.audit.inventory_complete', fmtTime(src.time)));
  }
  const q = $('a-q').value.trim().toLowerCase();
  const st = $('a-status').value;
  const grp = $('a-group').value;
  const rows = (a.checks || []).filter((c) => {
    if (st === 'attention' && !q && !auditAttention(c)) return false;
    if (st === 'problems' && c.status !== 'fail' && c.status !== 'warn') return false;
    if (st && st !== 'attention' && st !== 'problems' && c.status !== st) return false;
    if (grp && c.group !== grp) return false;
    if (q && ![c.id, tx(c.title), ...(c.evidence || []).map(tx)].join(' ').toLowerCase().includes(q)) return false;
    return true;
  });
  renderTable('t-audit', [
    { t: tr('web.col.status'), v: (c) => STATUS_RANK[c.status] ?? 9, r: (c) => h('span', { class: 'st ' + (STATUS_CLASS[c.status] || 'st-na') }, label(STATUS_NAMES, c.status)) },
    { t: tr('web.col.group'), v: (c) => c.group, r: (c) => label(GROUP_NAMES, c.group), c: 'nowrap' },
    { t: tr('tui.title.check'), v: (c) => tx(c.title), r: (c) => h('span', { title: c.id }, tx(c.title)), c: 'wrap' },
    // Важность показывается только у проблем: у пройденных проверок и советов она сбивала бы с толку.
    { t: tr('web.col.severity'), v: (c) => riskNum(c.severity), r: (c) => (c.status === 'fail' || c.status === 'warn' ? riskBadge(c.severity) : ''), desc: true },
    { t: tr('tui.h.facts'), v: () => 0, r: (c) => h('ul', { class: 'findings' }, (c.evidence || []).map((m) => h('li', { class: 'mono' }, tx(m)))), c: 'wrap' },
    { t: tr('tui.h.recommendation'), v: () => 0, r: (c) => h('div', null, tx(c.recommendation), findingContext(c),
      c.fixCommand ? h('div', { class: 'fix' }, h('pre', null, c.fixCommand),
        h('button', { class: 'small secondary', type: 'button', onclick: (e) => { e.stopPropagation(); copyText(c.fixCommand); } }, tr('tui.hint.copy'))) : '',
      c.references && c.references.length ? h('div', { class: 'muted' }, 'MITRE ATT&CK: ' + c.references.join(', ')) : ''), c: 'wrap' },
  ], rows, null, a.enabled ? tr('web.audit.empty') : tr('web.audit.disabled'));
}

// ---------------------------------------------------------------------
function renderUFW() {
  const u = state.ufw;
  const opened = new Set([...$('ufw-files').querySelectorAll('details[open]')].map(el => el.dataset.path));
  $('ufw-state').textContent = !u ? tr('web.ufw.unavailable') : u.state === 'absent' ? tr('web.ufw.absent') : '';
  $('ufw-settings').replaceChildren(...(u && u.state !== 'absent' ? u.settings || [] : []).flatMap(s => [h('dt', null, tx(s.label)), h('dd', null, tx(s.value))]));
  $('ufw-warn').replaceChildren(...(u ? u.warnings || [] : []).map(w => h('li', null, tx(w))));
  $('ufw-files').replaceChildren(...(u && u.state !== 'absent' ? u.files || [] : []).map(f => {
    const d = h('details', { class: 'card' }, h('summary', null, f.path),
      f.status === 'ok' ? h('pre', null, f.content || tr('web.ufw.empty')) : h('p', { class: 'warn-list' }, tx(f.error)));
    d.dataset.path = f.path;
    d.open = opened.has(f.path);
    return d;
  }));
}

// fail2ban
// ---------------------------------------------------------------------

/** Время fail2ban (секунды) коротко: 10m, 1h, 1w; отрицательное — навсегда. */
function fmtDur(sec) {
  if (sec < 0) return tr('web.f2b.forever');
  for (const [n, u] of [[604800, 'w'], [86400, 'd'], [3600, 'h'], [60, 'm']]) {
    if (sec >= n && sec % n === 0) return (sec / n) + u;
  }
  return sec + 's';
}

const SVGNS = 'http://www.w3.org/2000/svg';
/** Элемент SVG. Атрибуты — только числа и имена классов, текста нет. */
function svg(tag, attrs) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  return el;
}

/** Подпись интервала графика: день или час. */
function bucketLabel(t, mode) {
  const d = new Date(t);
  return mode === 'hours'
    ? d.toLocaleString(dateLocale(), { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString(dateLocale(), { day: '2-digit', month: '2-digit' });
}

/** Подсказка графика: значения обеих серий для интервала, значение — крупно. */
function showTip(e, b, mode) {
  const tip = $('chart-tip');
  tip.replaceChildren(h('div', { class: 'muted' }, bucketLabel(b.time, mode)),
    h('div', null, h('b', null, b.found), ' ', tr('web.f2b.tip_found')),
    h('div', null, h('b', null, b.bans), ' ', tr('web.f2b.tip_bans')));
  tip.classList.remove('hidden');
  // Позиция — через CSSOM: CSP запрещает только inline-стили в разметке.
  let x = e.clientX, y = e.clientY;
  if (x === undefined) { const r = e.target.getBoundingClientRect(); x = r.right; y = r.top; }
  tip.style.left = Math.min(x + 12, window.innerWidth - tip.offsetWidth - 8) + 'px';
  tip.style.top = Math.max(y - tip.offsetHeight - 8, 8) + 'px';
}
function hideTip() { $('chart-tip').classList.add('hidden'); }

/**
 * Столбчатый график одной серии (found или bans). У каждого графика своя
 * шкала: попытки и баны отличаются на порядки, и общая ось сплющила бы
 * баны. Ось времени у обоих графиков общая. Зона наведения — весь столбец
 * по высоте, не только закрашенная часть.
 */
function barChart(boxId, buckets, key, title, mode) {
  const box = $(boxId);
  const w = Math.max(box.clientWidth || 600, 120), ht = 84;
  const maxV = Math.max(1, ...buckets.map((b) => b[key]));
  const n = Math.max(buckets.length, 1);
  const step = w / n;
  const gap = step >= 6 ? 2 : step >= 3 ? 1 : 0;
  const bw = Math.max(1, step - gap);
  const root = svg('svg', { viewBox: `0 0 ${w} ${ht}`, width: w, height: ht });
  root.setAttribute('aria-label', title + ': ' + tr('web.f2b.max', maxV));
  buckets.forEach((b, i) => {
    const g = svg('g');
    const x = i * step;
    const v = b[key];
    if (v > 0) {
      const bh = Math.max(2, (ht - 4) * v / maxV);
      const x0 = x + gap / 2, y0 = ht - bh, r = Math.min(4, bw / 2, bh);
      // Скруглён только верх: низ столбца стоит на базовой линии.
      g.append(svg('path', { class: 'bar', d: `M${x0},${ht}V${y0 + r}Q${x0},${y0} ${x0 + r},${y0}H${x0 + bw - r}Q${x0 + bw},${y0} ${x0 + bw},${y0 + r}V${ht}Z` }));
    }
    const hit = svg('rect', { class: 'hit', x, y: 0, width: step, height: ht, tabindex: 0 });
    const show = (e) => showTip(e, b, mode);
    hit.addEventListener('pointermove', show);
    hit.addEventListener('focus', show);
    hit.addEventListener('pointerleave', hideTip);
    hit.addEventListener('blur', hideTip);
    g.append(hit);
    root.append(g);
  });
  root.append(svg('line', { class: 'base', x1: 0, y1: ht - 0.5, x2: w, y2: ht - 0.5 }));
  box.replaceChildren(root);
}

function renderFail2ban() {
  const f = state.fail2ban;
  if (!f || !f.installed) return;
  $('f2b-state').replaceChildren(
    f.running ? h('span', { class: 'st st-pass' }, tr('web.f2b.running')) : h('span', { class: 'st st-fail' }, tr('web.f2b.stopped')),
    f.version ? ' fail2ban ' + f.version : '');
  $('f2b-log').textContent = f.logAvailable ? tr('web.f2b.log', (f.logFiles || []).join(', '), f.days) : tr('web.f2b.no_log', f.logTarget || '—');
  $('f2b-warn').replaceChildren(...(f.warnings || []).map((w) => h('li', null, '⚠ ' + tx(w))));

  const mode = $('f2b-range').value;
  const buckets = mode === 'hours' ? (f.hourly || []).slice(-48) : (f.daily || []);
  barChart('f2b-chart-found', buckets, 'found', tr('web.f2b.chart_found'), mode);
  barChart('f2b-chart-bans', buckets, 'bans', tr('web.f2b.chart_bans'), mode);
  $('f2b-axis').replaceChildren(...(buckets.length ? [h('span', null, bucketLabel(buckets[0].time, mode)), h('span', null, bucketLabel(buckets[buckets.length - 1].time, mode))] : []));
  $('f2b-totals').replaceChildren(
    ...kv(tr('web.f2b.k.found', f.days), f.found), ...kv(tr('web.f2b.k.found24'), f.found24h),
    ...kv(tr('web.f2b.k.bans', f.days), f.banCount), ...kv(tr('web.f2b.k.bans24'), f.bans24h),
    ...kv(tr('web.f2b.k.peak'), f.peak && f.peak.found ? tr('web.f2b.peak', f.peak.found, bucketLabel(f.peak.time, 'hours')) : '—'),
    ...kv(tr('web.f2b.k.banned'), (f.bans || []).length),
  );

  renderTable('t-f2b-jails', [
    { t: 'jail', v: (j) => j.name, r: (j) => h('span', null, j.name, j.ssh ? h('span', { class: 'tag' }, 'SSH') : '', j.source ? '' : h('span', { class: 'tag', title: tr('web.f2b.not_enabled_title') }, tr('web.f2b.not_enabled'))) },
    { t: 'maxretry', v: (j) => j.maxRetry, r: (j) => (j.source ? j.maxRetry : '—'), c: 'num' },
    { t: 'findtime', v: (j) => j.findTime, r: (j) => (j.source ? fmtDur(j.findTime) : '—'), c: 'num' },
    { t: 'bantime', v: (j) => j.banTime, r: (j) => (j.source ? h('span', null, fmtDur(j.banTime), j.banTimeIncrement ? h('span', { class: 'tag', title: 'bantime.increment' }, '↑') : '') : '—'), c: 'num' },
    { t: tr('web.f2b.col.found'), v: (j) => j.found, r: (j) => j.found, c: 'num', desc: true },
    { t: tr('web.f2b.col.bans'), v: (j) => j.bans, r: (j) => j.bans, c: 'num', desc: true },
    { t: tr('web.f2b.col.banned'), v: (j) => j.banned, r: (j) => j.banned, c: 'num', desc: true },
    { t: tr('tui.k.file'), v: (j) => j.source || '', r: (j) => j.source || '', c: 'mono' },
  ], f.jails || [], null, tr('web.f2b.no_jails'));

  const q = $('b-q').value.trim().toLowerCase();
  const has = (...xs) => !q || xs.join(' ').toLowerCase().includes(q);
  renderTable('t-f2b-bans', [
    { t: 'IP', v: (b) => b.ip, r: (b) => b.ip, c: 'mono' },
    { t: 'jail', v: (b) => b.jail, r: (b) => b.jail },
    { t: tr('web.f2b.col.since'), v: (b) => b.since, r: (b) => h('span', null, fmtTime(b.since), b.restored ? h('span', { class: 'tag', title: tr('web.f2b.restored_title') }, tr('web.f2b.restored')) : ''), c: 'nowrap', desc: true },
    { t: tr('web.f2b.col.until'), v: (b) => (b.permanent ? '9' : b.until || ''), r: (b) => (b.permanent ? tr('web.f2b.forever') : fmtTime(b.until)), c: 'nowrap' },
    { t: tr('web.f2b.col.count'), v: (b) => b.count, r: (b) => h('span', null, b.count, b.count > 1 ? h('span', { class: 'tag strong' }, tr('web.f2b.repeat')) : ''), c: 'num', desc: true },
    { t: tr('web.f2b.col.unban'), v: () => 0, r: (b) => (b.unbanCommand ? h('div', { class: 'fix' }, h('pre', null, b.unbanCommand),
      h('button', { class: 'small secondary', type: 'button', onclick: (e) => { e.stopPropagation(); copyText(b.unbanCommand); } }, tr('tui.hint.copy'))) : '—'), c: 'wrap' },
  ], (f.bans || []).filter((b) => has(b.ip, b.jail)), null, f.running ? tr('web.f2b.no_bans') : tr('web.f2b.no_bans_stopped'));

  renderTable('t-f2b-top', [
    { t: 'IP', v: (s) => s.addr, r: (s) => h('span', { class: 'mono' }, s.addr, s.ignored ? h('span', { class: 'tag', title: tr('web.f2b.ignored_title') }, 'ignoreip') : '') },
    { t: tr('web.f2b.col.found'), v: (s) => s.found, r: (s) => s.found, c: 'num', desc: true },
    { t: tr('web.f2b.col.bans'), v: (s) => s.bans, r: (s) => s.bans, c: 'num', desc: true },
    { t: 'jail', v: (s) => (s.jails || []).join(','), r: (s) => (s.jails || []).join(', ') },
  ], (f.top || []).filter((s) => has(s.addr, ...(s.jails || []))), null, tr('web.f2b.no_attempts'));
  renderTable('t-f2b-nets', [
    { t: tr('web.f2b.col.net'), v: (s) => s.addr, r: (s) => s.addr, c: 'mono' },
    { t: tr('web.f2b.col.ips'), v: (s) => s.ips, r: (s) => s.ips, c: 'num', desc: true },
    { t: tr('web.f2b.col.found'), v: (s) => s.found, r: (s) => s.found, c: 'num', desc: true },
    { t: tr('web.f2b.col.bans'), v: (s) => s.bans, r: (s) => s.bans, c: 'num', desc: true },
  ], (f.topNets || []).filter((s) => has(s.addr)), null, tr('web.f2b.no_nets'));
  renderTable('t-f2b-recent', [
    { t: tr('web.col.time'), v: (e) => e.time, r: (e) => fmtTime(e.time), c: 'nowrap' },
    { t: tr('tui.title.event'), v: (e) => e.action, r: (e) => label(F2B_ACTIONS, e.action) },
    { t: 'jail', v: (e) => e.jail || '', r: (e) => e.jail || '' },
    { t: 'IP', v: (e) => e.ip || '', r: (e) => e.ip || '', c: 'mono' },
  ], (f.recent || []).filter((e) => has(e.ip, e.jail, e.action)), null, tr('web.f2b.no_events'));
}

// ---------------------------------------------------------------------
// Метрики сервера
// ---------------------------------------------------------------------

// METRIC_NAMES — подписи рядов. Ключи каталога записаны литералом:
// keys_test ищет в скриптах именно tr('...').
const METRIC_NAMES = {
  cpu: () => tr('tui.m.cpu'), cpu_user: () => tr('tui.m.cpu_user'), cpu_system: () => tr('tui.m.cpu_system'),
  cpu_iowait: () => tr('tui.m.cpu_iowait'), steal: () => tr('tui.m.steal'), load1: () => tr('tui.m.load1'),
  mem: () => tr('tui.m.mem'), swap: () => tr('tui.m.swap'), swap_used: () => tr('tui.m.swap_used'),
  disk_read: () => tr('tui.m.disk_read'), disk_write: () => tr('tui.m.disk_write'), disk_busy: () => tr('tui.m.disk_busy'),
  disk_full: () => tr('tui.m.disk_full'), net_rx: () => tr('tui.m.net_rx'), net_tx: () => tr('tui.m.net_tx'),
  pps_in: () => tr('tui.m.pps_in'), pps_out: () => tr('tui.m.pps_out'),
  psi_cpu: () => tr('tui.m.psi_cpu'), psi_mem: () => tr('tui.m.psi_mem'), psi_io: () => tr('tui.m.psi_io'),
  net_syn_rate: () => tr('tui.m.net_syn_rate'), net_cookies_fail: () => tr('tui.m.net_cookies_fail'),
  net_listen_drops: () => tr('tui.m.net_listen_drops'), net_conntrack: () => tr('tui.m.net_conntrack'),
  net_rx_drops: () => tr('tui.m.net_rx_drops'), net_udp_errors: () => tr('tui.m.net_udp_errors'),
  net_estab: () => tr('tui.m.net_estab'), net_orphan: () => tr('tui.m.net_orphan'),
  net_retrans: () => tr('tui.m.net_retrans'),
};
const METRIC_ORDER = ['cpu', 'cpu_user', 'cpu_system', 'cpu_iowait', 'steal', 'load1', 'psi_cpu', 'mem', 'swap',
  'psi_mem', 'disk_read', 'disk_write', 'disk_busy', 'disk_full', 'psi_io', 'net_rx', 'net_tx', 'pps_in', 'pps_out',
  'net_syn_rate', 'net_cookies_fail', 'net_listen_drops', 'net_conntrack', 'net_rx_drops', 'net_udp_errors',
  'net_estab', 'net_orphan', 'net_retrans'];

/** Значение метрики для таблицы: маленькие значения не должны выглядеть нулём. */
function fmtMetric(v) {
  if (!v) return '0';
  if (v >= 100) return v.toFixed(0);
  if (v >= 1) return v.toFixed(1);
  return v.toFixed(2);
}

const RANGE_NAMES = { '1h': () => tr('tui.range.1h'), '24h': () => tr('tui.range.24h'), '30d': () => tr('tui.range.30d') };

/** Подпись точки графика: в окне «час» — время, иначе дата и время. */
function pointLabel(t, range) {
  const d = new Date(t);
  return range === '1h'
    ? d.toLocaleTimeString(dateLocale(), { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : d.toLocaleString(dateLocale(), { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
}

/**
 * Линейный график нескольких рядов по общей шкале. series:
 * [{key, points}]. Для каждой точки ряда хранятся среднее и максимум:
 * линия рисуется по среднему, бледная заливка — до максимума, иначе
 * короткие всплески были бы не видны в окнах с агрегацией.
 */
function lineChart(boxId, series, title) {
  const box = $(boxId);
  const w = Math.max(box.clientWidth || 600, 120), ht = 96, pad = 2;
  const sets = series.filter((s) => s.points && s.points.length);
  if (!sets.length) {
    box.replaceChildren(h('p', { class: 'muted' }, tr('web.metrics.empty')));
    return;
  }
  const times = new Set();
  let maxV = 1e-9;
  for (const s of sets) {
    s.byTime = new Map();
    for (const p of s.points) {
      const t = Date.parse(p.t);
      times.add(t);
      s.byTime.set(t, p);
      maxV = Math.max(maxV, p.max);
    }
  }
  const ts = [...times].sort((a,b) => a-b), last = ts.length - 1;
  const span = ts[last] - ts[0];
  const x = t => span ? (t-ts[0]) * (w-2) / span + 1 : w/2;
  const y = v => (ht - pad - (Math.max(v,0) / maxV) * (ht - 2*pad)).toFixed(1);
  const root = svg('svg', { viewBox: `0 0 `+w+' '+ht, width:w, height:ht, preserveAspectRatio:'none' });
  const step = Math.max(state.metrics.stepSec, state.metrics.intervalSec) * 1000;
  sets.forEach((s, si) => {
    let line = '', area = '', prev, bucket;
    // Ограничиваем число сегментов шириной графика. Подсказка работает по исходным замерам.
    function emit() {
      if (!bucket) return;
      const {px, sum, n, peak, start} = bucket;
      line += (start ? 'M' : 'L') + px + ',' + y(sum/n) + 'h0.1';
      area += 'M' + (px-0.5) + ',' + ht + 'V' + y(peak) + 'h1V' + ht + 'Z';
    }
    for (const [t,p] of s.byTime) {
      const px = Math.round(x(t)), start = prev === undefined || t - prev > 1.5 * step;
      if (start || px !== bucket.px) {
        emit();
        bucket = {px, sum:0, n:0, peak:0, start};
      }
      bucket.sum += p.avg;
      bucket.n++;
      bucket.peak = Math.max(bucket.peak,p.max);
      prev = t;
    }
    emit();
    root.append(svg('path', {class:'area s'+(si+1), d:area}), svg('path', {class:'line s'+(si+1), d:line}));
  });
  const hit = svg('rect', {class:'hit', width:w, height:ht, tabindex:0, role:'slider',
    'aria-label':title, 'aria-valuemin':0, 'aria-valuemax':last, 'aria-valuenow':last});
  let index = last;
  const show = e => {
    const rect = hit.getBoundingClientRect();
    if (e.type === 'pointermove') {
      const px = (e.clientX-rect.left)*w/rect.width;
      let lo = 0, hi = last;
      while (lo < hi) {
        const mid = (lo+hi)>>1;
        if (x(ts[mid]) < px) lo=mid+1; else hi=mid;
      }
      index = lo && px-x(ts[lo-1]) < x(ts[lo])-px ? lo-1 : lo;
      if (span && Math.abs(px-x(ts[index])) > Math.max(2,step*w/span)) return hideTip();
    } else if (e.type === 'keydown') {
      if (e.key === 'Escape') return hideTip();
      const next = {Home:0, End:last, ArrowRight:index+1, ArrowLeft:index-1, ArrowDown:index-1, ArrowUp:index+1}[e.key];
      if (!Number.isInteger(next)) return;
      e.preventDefault();
      index = Math.max(0, Math.min(last,next));
    }
    const t = ts[index], tip = $('chart-tip');
    const parts = [pointLabel(t,state.mrange)];
    for (const s of sets) {
      const p = s.byTime.get(t);
      if (p) parts.push(label(METRIC_NAMES,s.key)+' '+fmtMetric(p.avg)+' · '+tr('web.metrics.max')+' '+fmtMetric(p.max));
    }
    hit.setAttribute('aria-valuenow',index);
    hit.setAttribute('aria-valuetext',parts.join(', '));
    tip.replaceChildren(...parts.map(v=>h('div',null,v)));
    tip.classList.remove('hidden');
    const left = rect.left + x(t)*rect.width/w;
    tip.style.left = Math.max(8,Math.min(left+12,window.innerWidth-tip.offsetWidth-8))+'px';
    tip.style.top = Math.max((e.clientY ?? rect.top)-tip.offsetHeight-8,8)+'px';
  };
  for (const type of ['pointermove','focus','keydown']) hit.addEventListener(type,show);
  hit.addEventListener('pointerleave',hideTip);
  hit.addEventListener('blur',hideTip);
  root.append(hit);
  root.append(svg('line', { class: 'base', x1: 0, y1: ht - 0.5, x2: w, y2: ht - 0.5 }));
  box.replaceChildren(root);
}

function currentMetric(sample, key, value) {
  return !Number.isFinite(value) || !sample || sample.stale || sample.missing?.includes(key) ? '—' : fmtMetric(value);
}

function renderMetrics() {
  const m = state.metrics;
  if (!m) return;
  if (!m.enabled) { $('m-when').textContent = tr('web.metrics.disabled'); return; }
  const now = m.now;
  $('m-when').textContent = now
    ? tr('web.metrics.when', fmtTime(now.time), label(RANGE_NAMES, m.range), m.stepSec, (m.series.cpu || []).length)
    : tr('web.metrics.empty');
  const notes = [m.container ? tr('web.metrics.container') : (m.vm ? tr('web.metrics.vm') : tr('web.metrics.bare'))];
  if (!m.psi) notes.push(tr('web.metrics.no_psi'));
  if (m.stale) notes.push(tr('web.data_stale'));
  if (now?.missing?.length) notes.push(tr('warn.metric_missing', now.missing.join(', ')));
  if (now && !now.missing?.includes('uptime')) notes.push(tr('web.metrics.uptime', fmtDur(Math.round(now.uptimeSec / 60) * 60)));
  $('m-notes').textContent = notes.join(' · ');
  $('m-card-psi').classList.toggle('hidden', !m.psi);

  const ser = (k) => ({ key: k, points: m.series[k] || [] });
  lineChart('m-chart-cpu', [ser('cpu'), ser('steal'), ser('cpu_iowait')], tr('web.metrics.chart_cpu'));
  lineChart('m-chart-load', [ser('load1')], tr('web.metrics.chart_load'));
  lineChart('m-chart-mem', [ser('mem'), ser('swap')], tr('web.metrics.chart_mem'));
  lineChart('m-chart-disk', [ser('disk_read'), ser('disk_write')], tr('web.metrics.chart_disk'));
  lineChart('m-chart-busy', [ser('disk_busy')], tr('tui.m.disk_busy'));
  lineChart('m-chart-net', [ser('net_rx'), ser('net_tx')], tr('web.metrics.chart_net'));
  if (m.psi) lineChart('m-chart-psi', [ser('psi_cpu'), ser('psi_mem'), ser('psi_io')], tr('web.metrics.chart_psi'));

  // Таблица рядов: текущее значение, среднее и максимум за окно.
  const rows = METRIC_ORDER.filter((k) => m.series[k]).map((k) => {
    const pts = m.series[k];
    const sum = pts.reduce((a, p) => a + p.avg, 0);
    return {
      key: k, name: label(METRIC_NAMES, k), points: pts.length,
      now: m.current?.[k],
      avg: pts.length ? sum / pts.length : 0,
      max: pts.reduce((a, p) => Math.max(a, p.max), 0),
    };
  });
  renderTable('t-metrics', [
    { t: tr('web.col.check'), v: (r) => r.name, r: (r) => r.name },
    { t: tr('web.metrics.now'), v: (r) => r.now, r: (r) => currentMetric(m.stale ? null : now, r.key, r.now), c: 'num', desc: true },
    { t: tr('web.metrics.avg'), v: (r) => r.avg, r: (r) => r.points ? fmtMetric(r.avg) : '—', c: 'num', desc: true },
    { t: tr('web.metrics.max'), v: (r) => r.max, r: (r) => r.points ? fmtMetric(r.max) : '—', c: 'num', desc: true },
  ], rows, null, tr('web.metrics.empty'));

  const diskPct = v => h('span', {class: m.diskFullThreshold > 0 && v > m.diskFullThreshold ? 'st st-fail' : ''}, fmtMetric(v) + ' %');
  renderTable('t-m-parts', [
    { t: tr('web.col.point'), v: (p) => p.point, r: (p) => p.point, c: 'path' },
    { t: tr('web.col.device'), v: (p) => p.device, r: (p) => p.device, c: 'path' },
    { t: tr('web.col.used'), v: (p) => p.percent, r: (p) => diskPct(p.percent), c: 'num', desc: true },
    { t: tr('web.col.free'), v: (p) => p.free, r: (p) => fmtBytes(p.free), c: 'num' },
    { t: tr('web.col.inodes'), v: (p) => p.inodePct, r: (p) => diskPct(p.inodePct), c: 'num' },
  ], (now && now.parts) || [], null, tr('web.metrics.empty'));

  renderTable('t-m-cores', [
    { t: tr('web.metrics.cores'), v: (c) => c.i, r: (c) => 'cpu' + c.i },
    { t: tr('tui.m.cpu'), v: (c) => c.busy, r: (c) => fmtMetric(c.busy) + ' %', c: 'num', desc: true },
    { t: tr('tui.m.steal'), v: (c) => c.steal, r: (c) => fmtMetric(c.steal) + ' %', c: 'num', desc: true },
    { t: tr('tui.m.cpu_iowait'), v: (c) => c.iowait, r: (c) => fmtMetric(c.iowait) + ' %', c: 'num', desc: true },
  ], ((now && now.cores) || []).map((c, i) => ({ ...c, i })), null, tr('web.metrics.empty'));

  renderTable('t-m-disks', [
    { t: tr('web.col.device'), v: (d) => d.name, r: (d) => d.name },
    { t: tr('web.col.read'), v: (d) => d.readMBs, r: (d) => fmtMetric(d.readMBs), c: 'num', desc: true },
    { t: tr('web.col.write'), v: (d) => d.writeMBs, r: (d) => fmtMetric(d.writeMBs), c: 'num', desc: true },
    { t: tr('web.col.busy'), v: (d) => d.busyPct, r: (d) => fmtMetric(d.busyPct) + ' %', c: 'num', desc: true },
  ], (now && now.disks) || [], null, tr('web.metrics.empty'));

  renderTable('t-m-nets', [
    { t: tr('web.col.device'), v: (x) => x.name, r: (x) => x.name },
    { t: tr('web.col.rx'), v: (x) => x.rxMBs, r: (x) => fmtMetric(x.rxMBs), c: 'num', desc: true },
    { t: tr('web.col.tx'), v: (x) => x.txMBs, r: (x) => fmtMetric(x.txMBs), c: 'num', desc: true },
    { t: tr('web.col.pps'), v: (x) => x.rxPPS, r: (x) => fmtMetric(x.rxPPS) + ' / ' + fmtMetric(x.txPPS), c: 'num', desc: true },
    { t: tr('web.col.drops'), v: (x) => x.rxDrops, r: (x) => fmtMetric(x.rxDrops), c: 'num', desc: true },
  ], (now && now.nets) || [], null, tr('web.metrics.empty'));
}

// ---------------------------------------------------------------------
// Сетевая нагрузка
// ---------------------------------------------------------------------

// NET_COUNTERS — какие счётчики ядра показывать и под какими подписями
// (ключи те же, что у рядов метрик).
const NET_COUNTERS = [
  ['net_syn_rate', (c) => c.cookiesSent],
  ['net_cookies_fail', (c) => c.cookiesFailed],
  ['net_listen_drops', (c) => c.listenOverflows + c.listenDrops],
  ['net_rx_drops', (c) => c.rxDrops + c.softnetDropped],
  ['net_udp_errors', (c) => c.udpRcvbufErrors + c.udpInErrors],
  ['net_retrans', (c) => c.retransSegs],
  ['pps_in', (c) => c.ppsIn],
  ['pps_out', (c) => c.ppsOut],
  ['net_estab', (c) => c.currEstab],
  ['net_orphan', (c) => c.tcpOrphan],
];

function renderNetload() {
  const n = state.netload;
  if (!n) return;
  const state_ = $('nl-state');
  if (!n.enabled) { state_.textContent = tr('web.netload.disabled'); return; }
  if (!n.ready) { state_.textContent = tr('web.netload.empty'); return; }
  const alerts = n.active || [];
  const suspected = alerts.includes('net_ddos_suspected');
  state_.replaceChildren(alerts.length
    ? h('span', { class: suspected ? 'st st-fail' : 'st st-warn' }, tr('web.netload.alerts', alerts.join(', ')))
    : n.incomplete ? h('span', { class: 'st st-warn' }, tr('web.overview.incomplete'))
    : h('span', { class: 'st st-pass' }, tr('web.netload.ok')));
  const half = (n.listen || []).reduce((a, p) => a + p.halfOpen, 0);
  const conns = (n.listen || []).reduce((a, p) => a + p.established, 0);
  $('nl-when').textContent = tr('web.netload.when', fmtTime(n.time), conns, half);
  const warn = [];
  if (n.truncated) warn.push(tr('web.netload.truncated', n.dropped || 0));
  if (!n.baseline) warn.push(tr('web.netload.no_baseline'));
  if (n.trustedNets && n.trustedNets.length) warn.push(tr('web.netload.trusted', n.trustedNets.join(', ')));
  $('nl-warn').replaceChildren(...warn.map((t) => h('li', null, t)));

  renderTable('t-nl-ports', [
    { t: tr('tui.k.proto'), v: (p) => p.proto, r: (p) => p.proto },
    { t: tr('web.col.port'), v: (p) => p.port, r: (p) => p.port, c: 'num' },
    { t: tr('web.col.halfopen'), v: (p) => p.halfOpen, r: (p) => h('span', { class: p.halfOpen >= 256 ? 'st st-warn' : '' }, p.halfOpen), c: 'num', desc: true },
    { t: tr('web.col.estab'), v: (p) => p.established, r: (p) => p.established, c: 'num', desc: true },
    { t: tr('web.col.queue'), v: (p) => p.acceptQueue, r: (p) => p.acceptQueue, c: 'num', desc: true },
    { t: tr('web.col.backlog'), v: (p) => p.backlog, r: (p) => p.backlog, c: 'num' },
    { t: tr('web.col.sources'), v: (p) => p.sources, r: (p) => p.sources, c: 'num', desc: true },
    { t: tr('tui.title.process'), v: (p) => p.procName || '', r: (p) => (p.pid ? `${p.procName} (${p.pid})` : '—') },
  ], n.listen || [], null, tr('web.netload.empty'));

  renderTable('t-nl-sources', [
    { t: tr('web.col.source'), v: (x) => x.addr, r: (x) => h('span', { class: 'mono' }, x.addr), c: 'path' },
    { t: tr('web.col.estab'), v: (x) => x.conns, r: (x) => x.conns, c: 'num', desc: true },
    { t: tr('web.col.halfopen'), v: (x) => x.halfOpen, r: (x) => x.halfOpen, c: 'num', desc: true },
    { t: tr('web.col.sources'), v: (x) => x.addresses || 0, r: (x) => x.addresses || '—', c: 'num', desc: true },
    { t: tr('web.col.port'), v: (x) => (x.ports || []).join(','), r: (x) => (x.ports || []).join(', ') },
    { t: tr('tui.k.reach'), v: (x) => (x.trusted ? 0 : x.private ? 1 : 2), r: (x) => (x.trusted
      ? h('span', { class: 'st st-pass' }, tr('web.netload.trusted_short'))
      : x.private ? tr('tui.scope.private') : tr('tui.scope.public')) },
  ], n.topSources || [], null, tr('web.netload.empty'));

  const c = n.counters || {};
  renderTable('t-nl-counters', [
    { t: tr('web.col.check'), v: (row) => row.name, r: (row) => row.name },
    { t: tr('web.metrics.now'), v: (row) => row.value, r: (row) => currentMetric(state.status?.metrics?.stale ? null : c, row.key, row.value), c: 'num', desc: true },
  ], NET_COUNTERS.map(([key, get]) => ({ key, name: label(METRIC_NAMES, key), value: get(c) || 0 }))
    .concat(n.conntrack ? [{ name: label(METRIC_NAMES, 'net_conntrack'), value: n.conntrack.percent }] : []),
  null, tr('web.netload.empty'));
}

function renderHistory() {
  const q = $('h-q').value.trim().toLowerCase();
  const type = $('h-type').value;
  const risk = $('h-risk').value;
  const rows = state.events.filter((e) => {
    if (type && e.type !== type) return false;
    if (risk && riskNum(e.risk) < riskNum(risk)) return false;
    if (q && ![e.pid, e.name, e.user, e.exe, tx(e.details)].join(' ').toLowerCase().includes(q)) return false;
    return true;
  });
  renderTable('t-history', [
    { t: tr('web.col.time'), v: (e) => e.time, r: (e) => fmtTime(e.time), c: 'nowrap' },
    { t: tr('tui.title.event'), v: (e) => e.type, r: (e) => eventName(e.type), c: 'nowrap' },
    { t: 'PID', v: (e) => e.pid || 0, r: (e) => e.pid || '', c: 'num' },
    { t: tr('tui.k.name'), v: (e) => e.name || '', r: (e) => e.name || '' },
    { t: tr('tui.k.user'), v: (e) => e.user || '', r: (e) => e.user || '' },
    { t: tr('tui.title.details'), v: (e) => tx(e.details), r: (e) => tx(e.details), c: 'wrap' },
    { t: tr('web.col.risk'), v: (e) => riskNum(e.risk), r: (e) => riskBadge(e.risk), desc: true },
  ], rows, (e) => e.key && openCard(e.key), tr('web.empty.events'));
}

function systemRows(s, groupKey) {
  const findings = s.findings || [];
  const groups = s.groups || [];
  const selected = groups.find(g => g.key === groupKey);
  if (selected) return selected.indices.map(i => findings[i]);
  const heads = new Map(groups.map(g => [g.indices[0], g]));
  const hidden = new Set(groups.flatMap(g => g.indices.slice(1)));
  return findings.flatMap((f, i) => {
    if (hidden.has(i)) return [];
    const g = heads.get(i);
    return [g ? { ...f, group: g, title: tr(g.rule ? 'tui.dashboard.repeat' : 'web.system.group', g.indices.length), path: g.rule || g.directory, modTime: '' } : f];
  });
}

function systemFindingTitle(f) {
  if (!f.group) return f.reviewFirst && !f.suppressed ? h('div', null, h('strong', null, tr('card.review_first')), h('div', null, tx(f.title))) : tx(f.title);
  return h('button', { type: 'button', class: 'secondary', onclick: () => {
    state.systemGroup = f.group.key;
    state.showAll['t-system'] = false;
    renderSystem();
  } }, tx(f.title));
}

function renderSystem() {
  const s = state.system;
  if (!s) return;
  const host = s.host || {};
  $('sys-host').replaceChildren(
    ...kv(tr('tui.k.host'), host.hostname), ...kv(tr('web.k.os'), host.os || '—'), ...kv(tr('web.k.kernel'), host.kernel || '—'),
    ...kv(tr('tui.k.boot'), fmtTime(host.bootTime) + ' (' + tr('tui.ago', fmtAgo(host.bootTime)) + ')'), ...kv(tr('web.k.ram'), fmtBytes(host.memTotal)),
    ...kv(tr('tui.k.root'), yesNo(host.isRoot)), ...kv(tr('tui.k.in_container'), yesNo(host.inContainer)),
    ...kv(tr('web.k.version'), state.status ? state.status.version : ''),
  );
  const warns = s.warnings && s.warnings.length ? s.warnings.map(tx) : [tr('web.no_limits')];
  $('sys-warn').replaceChildren(...warns.map((w) => h('li', null, w)));
  const selected = (s.groups || []).find(g => g.key === state.systemGroup);
  if (!selected) state.systemGroup = '';
  $('sys-group-nav').replaceChildren(...(selected ? [
    h('button', { type: 'button', class: 'secondary', onclick: () => {
      state.systemGroup = '';
      state.showAll['t-system'] = false;
      renderSystem();
    } }, tr('web.system.back')),
    h('p', null, selected.rule || [selected.directory,selected.owner].join(' · '), ' · ', tr(selected.rule ? 'tui.dashboard.repeat' : 'web.system.group', selected.indices.length)),
  ] : []));
  const overview = s.overview;
  $('sys-overview').textContent = overview ? tr('web.overview.system', overview.attention, overview.incomplete, overview.details.length) : '';
  const hidden = new Set((overview?.details || []).map(i => s.findings[i]));
  if (state.mode !== undefined && state.mode < 2 && !selected) {
    for (const f of s.findings || []) if (f.risk === 'LOW' && !f.reviewFirst && !f.incomplete) hidden.add(f);
  }
  const rows = systemRows(s, state.systemGroup).filter(f => $('sys-all').checked || (f.group ? f.group.indices.some(i => !hidden.has(s.findings[i])) : !hidden.has(f)));
  renderTable('t-system', [
    { t: tr('web.col.risk'), v: (f) => riskNum(f.risk), r: (f) => riskBadge(f.risk), desc: true },
    { t: tr('tui.title.check'), v: (f) => tx(f.title), r: systemFindingTitle, c: 'wrap' },
    { t: tr('tui.k.file'), v: (f) => f.path, r: (f) => f.path, c: 'mono' },
    { t: tr('tui.k.modified'), v: (f) => f.modTime || '', r: (f) => fmtTime(f.modTime), c: 'nowrap' },
    ...(s.summary ? [{ t: tr('tui.title.details'), v: () => 0, r: (f) => f.group ? '' : h('button', {type:'button', class:'small secondary', onclick:()=>openSystemDetail(f.index,s.revision)}, tr('tui.title.details')) }] : [
    { t: tr('tui.h.facts'), v: () => 0, r: (f) => h('ul', { class: 'findings' }, (f.evidence || []).map((e) => h('li', { class: 'mono' }, tx(e)))), c: 'wrap' },
    { t: tr('tui.h.recommendation'), v: () => 0, r: (f) => h('div', {}, tx(f.recommendation), findingContext(f)), c: 'wrap' },
    ]),
  ], rows, null, tr('web.overview.empty'));
}

function yesNo(v) { return v ? tr('tui.yes') : tr('tui.no'); }

function kv(k, v) { return [h('dt', null, k), h('dd', null, v === undefined || v === null ? '—' : String(v))]; }

// ---------------------------------------------------------------------
// Дерево процессов
// ---------------------------------------------------------------------

function renderTree() {
  const box = $('tree');
  if (!state.tree) { box.replaceChildren(h('div', { class: 'empty' }, tr('web.loading'))); return; }
  const q = $('tree-q').value.trim().toLowerCase();
  const showKernel = $('tree-kernel').checked;
  const match = (n) => q && [n.pid, n.name, n.exe, n.cmdline].join(' ').toLowerCase().includes(q);
  // Есть ли совпадение в поддереве — такие ветки при поиске раскрываются.
  const hasMatch = (n) => match(n) || n.children.some(hasMatch);
  const build = (nodes) => {
    const ul = h('ul');
    for (const n of nodes) {
      if (!showKernel && n.kernel) continue;
      const kids = n.children.filter((c) => showKernel || !c.kernel);
      const collapsed = state.collapsed.has(n.key) && !(q && kids.some(hasMatch));
      const li = h('li', null,
        h('span', { class: 'toggle', onclick: () => { toggleNode(n.key); } }, kids.length ? (collapsed ? '▸' : '▾') : '·'),
        h('span', { class: 'node' + (match(n) ? ' hl' : ''), title: n.cmdline || n.exe, onclick: () => openCard(n.key) },
          riskBadge(n.risk), h('span', { class: 'pid' }, n.pid), h('b', null, n.name), h('span', { class: 'muted' }, n.user),
          h('span', { class: 'muted mono' }, n.exe || '')),
      );
      if (kids.length && !collapsed) li.append(build(kids));
      ul.append(li);
    }
    return ul;
  };
  box.replaceChildren(build(state.tree.roots));
}

function toggleNode(key) {
  if (state.collapsed.has(key)) state.collapsed.delete(key); else state.collapsed.add(key);
  renderTree();
}

function walkTree(fn) {
  const rec = (nodes) => nodes.forEach((n) => { fn(n); rec(n.children); });
  if (state.tree) rec(state.tree.roots);
}

// ---------------------------------------------------------------------
// Карточка процесса
// ---------------------------------------------------------------------

let cardData = null;

async function openCard(key) {
  try {
    const data = await api('/api/process/' + encodeURIComponent(key));
    cardData = data;
    history.replaceState(null, '', '#p=' + encodeURIComponent(key));
    renderCard(data);
    $('modal').classList.remove('hidden');
  } catch (e) {
    toast(tr('web.card_error', e.message));
  }
}

async function openSystemDetail(index, revision) {
  try {
    const finding = await api('/api/system/detail?index=' + encodeURIComponent(index) + '&revision=' + encodeURIComponent(revision));
    cardData = { systemFinding: finding };
    renderCard(cardData);
    $('modal').classList.remove('hidden');
  } catch (e) { toast(tr('web.card_error', e.message)); }
}

function closeCard() {
  $('modal').classList.add('hidden');
  cardData = null;
  history.replaceState(null, '', location.pathname);
}

function section(title, ...content) { return h('section', null, h('h3', null, title), ...content); }

function renderCard(data) {
  const body = $('m-body');
  if (data.systemFinding) {
    const f = data.systemFinding;
    $('m-title').replaceChildren(riskBadge(f.risk), tx(f.title));
    body.replaceChildren(h('p', {class:'mono'}, f.path),
      section(tr('tui.h.facts'), h('ul', null, (f.evidence || []).map(e=>h('li',{class:'mono'},tx(e))))),
      findingContext(f), section(tr('tui.h.recommendation'), tx(f.recommendation)));
    return;
  }
  if (data.exited) {
    const t = data.track;
    $('m-title').replaceChildren(tr('web.card.exited_title', t.pid, t.name));
    body.replaceChildren(
      h('dl', { class: 'kv' }, ...kv(tr('tui.k.user'), t.user), ...kv(tr('tui.k.path'), t.exe), ...kv(tr('tui.k.command'), t.cmdline),
        ...kv(tr('tui.k.first'), fmtTime(t.firstSeen)), ...kv(tr('tui.k.last'), fmtTime(t.lastSeen)), ...kv(tr('tui.k.last_risk'), t.risk)),
      eventsSection(data.events),
    );
    return;
  }
  const p = data.process;
  $('m-title').replaceChildren(riskBadge(p.risk), ` PID ${p.pid} · ${p.name}`);
  const active = p.findings.filter((f) => f.category !== 'info');
  const info = p.findings.filter((f) => f.category === 'info');

  const chain = h('div', { class: 'chain' });
  const anc = (data.ancestors || []).slice().reverse();
  anc.forEach((a) => chain.append(h('a', { onclick: () => openCard(a.key), title: a.exe }, `${a.name} (${a.pid})`), ' → '));
  chain.append(h('b', null, `${p.name} (${p.pid})`));

  body.replaceChildren(
    section(tr('tui.h.assessment'),
      h('div', { class: 'explain' }, tx(p.explanation)),
      active.length ? active.map(findingBlock) : h('p', { class: 'muted' }, tr('web.card.no_findings')),
      p.recommendations && p.recommendations.length ? h('div', null, h('h3', null, tr('tui.h.recommendations')),
        h('ul', null, p.recommendations.map((r) => h('li', null, tx(r))))) : ''),
    section(tr('web.col.cmdline'),
      h('div', { class: 'cmd-head' }, h('span', { class: 'muted' }, tr('web.card.masked')),
        h('button', { class: 'small secondary', type: 'button', onclick: () => copyText(p.cmdline) }, tr('tui.hint.copy'))),
      h('pre', null, p.cmdline || tr('tui.empty_paren')),
      p.args && p.args.length > 1 ? h('details', null, h('summary', null, tr('web.card.args', p.args.length)),
        h('ol', { start: 0 }, p.args.map((a) => h('li', { class: 'mono' }, a)))) : ''),
    section(tr('tui.h.main'), h('dl', { class: 'kv' },
      ...kv('PID / PPID', `${p.pid} / ${p.ppid}`), ...kv(tr('web.k.comm'), p.name), ...kv(tr('tui.k.state'), p.state),
      ...kv(tr('tui.k.user'), `${p.user} (UID ${p.uid}, EUID ${p.euid}, GID ${p.gid})`),
      ...kv(tr('tui.k.exe'), p.exe ? p.exe + (p.exeDeleted ? ' ' + tr('tui.deleted') : '') : (p.kernel ? tr('tui.kernel_thread') : tr('tui.unavailable'))),
      ...kv(tr('tui.k.file_mode'), p.exeInfo ? tr('web.card.file_mode', p.exeInfo.mode, p.exeInfo.uid, fmtBytes(p.exeInfo.size), fmtTime(p.exeInfo.modTime)) : '—'),
      ...kv(tr('tui.k.cwd'), p.cwd || '—'),
      ...kv(tr('tui.k.started'), fmtTime(p.startTime) + ' (' + fmtAgo(p.startTime) + ')'),
      ...kv(tr('tui.k.first_seen'), fmtTime(p.firstSeen)), ...kv(tr('web.k.last_seen'), fmtTime(p.lastSeen)),
      ...kv('CPU', fmtPct(p.cpuPercent) + '%' + (p.cpuAverage ? ' ' + tr('tui.cpu_average') : '')),
      ...kv(tr('tui.k.memory'), tr('web.card.memory', fmtBytes(p.rssBytes), fmtPct(p.memPercent), fmtBytes(p.vmsBytes))),
      ...kv(tr('web.k.threads'), p.threads), ...kv(tr('web.k.fds'), p.fdCount),
      ...kv(tr('web.k.danger_env'), p.envFlags && p.envFlags.length ? p.envFlags.join(', ') + ' ' + tr('tui.env_values') : tr('tui.no')),
    )),
    section(tr('tui.h.chain'), chain,
      data.children && data.children.length ? h('p', null, tr('web.card.children'), data.children.map((c, i) => [i ? ', ' : '', h('a', { class: 'plink', onclick: () => openCard(c.key) }, `${c.name} (${c.pid})`)])) : h('p', { class: 'muted' }, tr('web.card.no_children'))),
    section(tr('web.card.container_ns'), h('dl', { class: 'kv' },
      ...kv(tr('tui.k.container'), p.containerRuntime ? `${p.containerRuntime} ${p.container || ''}` : tr('tui.no')),
      ...kv(tr('web.k.nspid'), p.nspid ? p.nspid.join(' → ') : '—'),
      ...kv(tr('web.k.foreign_ns'), p.foreignNs && p.foreignNs.length ? p.foreignNs.join(', ') : tr('tui.no')),
      ...['capEff', 'capPrm', 'capBnd', 'capAmb'].filter(k => p.security && p.security[k] != null).flatMap(k => kv(k, p.security[k].join(', ') || '—')),
      ...['tracerPid', 'noNewPrivs', 'seccomp'].filter(k => p.security && p.security[k] != null).flatMap(k => kv(k, String(p.security[k]))),
      ...(p.containerName ? kv('Docker', `${p.containerName} (${p.containerImage || ''})`) : []),
      ...Object.entries(p.namespaces || {}).flatMap(([k, v]) => kv('ns/' + k, v)),
    )),
    (p.bpf || []).length ? section(tr('tui.h.bpf'),h('pre',null,JSON.stringify(p.bpf,null,2))) : '',
 p.executableInspection ? section(tr('tui.h.elf'),h('pre',null,JSON.stringify(p.executableInspection,null,2))) : '',
    section(tr('web.card.connections'), socketsTable(p.sockets || [])),
    section(tr('tui.h.files', (p.files || []).length, p.fdCount), filesTable(p.files || [])),
    info.length ? section(tr('tui.h.info'), info.map(findingBlock)) : '',
    p.access && p.access.length ? section(tr('web.card.access'), h('p', null, tr('web.card.access_text', p.access.join(', ')))) : '',
    eventsSection(data.events),
  );
}

function findingContext(f) {
  return h('details', {open: f.reviewFirst && !f.suppressed}, h('summary', null, tr('card.why')),
    h('p', null, tx(f.why)),
    f.confidence ? h('div', null, h('b', null, tr('card.confidence')), h('p', null, tx(f.confidence))) : '',
    (f.verifyCommands || []).length ? h('div', null, h('b', null, tr('card.verify')), h('pre', null, f.verifyCommands.join('\n'))) : '',
    h('b', null, tr('card.legitimate')), h('p', null, tx(f.legitimate)),
    (f.attack || []).length ? h('div', null, tr('card.attack'), ' ', (f.attack || []).filter(id => /^T[0-9]{4}(\.[0-9]{3})?$/.test(id)).map(id => h('a', {href: 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer'}, id + ' '))) : '',
    (f.relatedEvents || []).length ? h('div', null, tr('card.related'), h('ul', null, f.relatedEvents.map(e => h('li', null, fmtTime(e.time) + ' · ' + tx(e.details))))) : '');
}

function findingBlock(f) {
  return h('div', { class: 'finding' + (f.strong ? ' strong' : '') + (f.suppressed ? ' supp' : '') },
    h('div', null, h('b', null, tx(f.title)), ' ',
      h('span', { class: 'tag' }, categoryName(f.category)),
      f.category !== 'info' ? h('span', { class: 'tag' }, tr('web.card.points', f.weight)) : '',
      f.strong ? h('span', { class: 'tag strong' }, tr('web.card.strong')) : '',
      f.suppressed ? h('span', { class: 'tag' }, tr('tui.suppressed')) : ''),
    h('b', null, tr('tui.h.facts')),
    h('ul', { class: 'ev' }, (f.evidence || []).map((e) => h('li', { class: 'mono' }, tx(e)))),
    findingContext(f), allowlistProposal(f.allowlistProposal),
    tx(f.recommendation) ? h('div', { class: 'rec' }, '→ ' + tx(f.recommendation)) : '');
}

function socketsTable(socks) {
  const inet = socks.filter((s) => s.proto !== 'unix');
  const unix = socks.filter((s) => s.proto === 'unix');
  if (!socks.length) return h('p', { class: 'muted' }, tr('web.card.no_sockets'));
  return h('div', null,
    inet.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, [tr('tui.k.proto'), tr('tui.k.local'), tr('tui.k.remote'), tr('tui.k.state'), 'inode'].map((c) => h('th', null, c)))),
      h('tbody', null, inet.map((s) => h('tr', null, h('td', null, s.proto), h('td', { class: 'mono' }, `${s.localAddr}:${s.localPort}`),
        h('td', { class: 'mono' }, s.remotePort ? `${s.remoteAddr}:${s.remotePort}` : '—'), h('td', null, s.state), h('td', { class: 'num' }, s.inode)))))) : '',
    unix.length ? h('p', { class: 'muted' }, tr('web.card.unix', unix.length) + (unix.some((s) => s.path) ? ' (' + [...new Set(unix.map((s) => s.path).filter(Boolean))].slice(0, 5).join(', ') + ')' : '')) : '');
}

function filesTable(files) {
  if (!files.length) return h('p', { class: 'muted' }, tr('web.no_data'));
  return h('details', null, h('summary', null, tr('web.show')),
    h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'fd'), h('th', null, tr('web.col.type')), h('th', null, tr('web.col.target')))),
      h('tbody', null, files.map((f) => h('tr', null, h('td', { class: 'num' }, f.fd), h('td', null, f.kind), h('td', { class: 'mono' }, f.target)))))));
}

function eventsSection(events) {
  if (!events || !events.length) return section(tr('tui.h.history'), h('p', { class: 'muted' }, tr('web.card.no_events')));
  return section(tr('tui.h.history'), h('ul', null, events.slice().reverse().map((e) =>
    h('li', null, fmtTime(e.time), ' — ', h('b', null, eventName(e.type)), ': ', tx(e.details)))));
}

// ---------------------------------------------------------------------
// Сводка, загрузка данных, обновление
// ---------------------------------------------------------------------

function auditBadge(a) {
  if (!a?.enabled) return tr('web.audit.disabled');
  if (!a.ready || a.running) return tr('web.audit.running');
  return tr('tui.dashboard.audit', a.fail+a.warn, a.unknown, a.na);
}

function showRisk(risk) {
  showTab(risk ? 'suspicious' : 'all');
  $('f-risk').value = risk;
  markFilters();
  renderedReport = null;
  refresh();
}

function dashboard(s) {
  const jump = (tab, text, warn) => h('button', {class:'card' + (warn ? ' problem' : ''), onclick:()=>switchTab(tab)},
    h('span',null,text), h('span',{'aria-hidden':'true'},'→'));
  const alerts = (s.dashboard || []).filter(r=>r.alert && ['suspicious','system','scanner'].includes(r.tab));
  $('attention').replaceChildren(...(state.tab === 'overview' ? [] : alerts.map(r=>jump(r.tab, tx(r.text), true))));
  $('attention').classList.toggle('hidden', state.tab === 'overview' || !alerts.length);
  $('profile-label').classList.toggle('hidden', state.tab !== 'overview' || !s.profiles?.length);
  if (state.tab === 'overview') {
    const rows = (s.dashboard || []).filter(r=>r.level<=state.mode || r.alert);
    $('dashboard').replaceChildren(...rows.map(r=>jump(r.tab,tx(r.text),r.alert)));
    const profiles = s.profiles || [];
    const select = $('profile');
    if (select.options.length !== profiles.length || select.lang !== I18N.lang) {
      select.replaceChildren(...profiles.map((p,i)=>h('option',{value:i},tx(p.name))));
      select.lang = I18N.lang;
      select.value = String(state.profile);
    }
    const p = profiles[state.profile];
    $('typical').replaceChildren(...(!p ? [] : p.rows?.length
      ? [h('p',{class:'muted'},tr('tui.dashboard.range')), ...p.rows.map(r=>jump('metrics',tx(r)))]
      : [h('p',{class:'muted'},tr('tui.dashboard.learning'))]));
    $('summary').classList.toggle('hidden',state.mode!==2 && rows.length>0);
  }
  if (state.tab !== 'scanner') return;
  const d = s.diagnostics, j = s.journal;
  $('scanner-info').replaceChildren(
    h('p',null,tr('tui.dashboard.self',Number.isFinite(d?.cpu)?fmtMetric(d.cpu):'—',d?.rss?fmtBytes(d.rss):'—')),
    h('p',null,j?.enabled ? tr('journal.last')+' · '+fmtTime(j.lastWrite)+' · '+tr('tui.dashboard.log',j.pendingBytes,j.invalid,j.lost) : tr('tui.dashboard.memory')));
  $('task-info').replaceChildren(...(d?.tasks || []).map(t=>h('div',{class:'card'+(t.failed?' problem':'')},
    h('b',null,tx(t.name),' · ',fmtTime(t.started)),
    t.running && h('p',null,tr('tui.dashboard.running')),
    t.pressure && h('p',null,tr('warn.task_pressure',tx(t.name))),
    t.runs>0 && h('p',null,tr('tui.dashboard.times',fmtMetric(t.lastMs),fmtMetric(t.averageMs),fmtMetric(t.maxMs))),
    h('p',null,tr('tui.dashboard.period',t.interval?fmtMetric(t.interval):'—',fmtMetric(t.period))),
    h('p',null,tr('tui.dashboard.runs',t.runs,t.missed,t.errors)))));
  $('source-info').replaceChildren(...(s.sources||[]).map(x=>h('p',{class:x.stale||x.incomplete?'problem':''},tx(x.name),' · ',fmtTime(x.time))));
}

function renderSummary() {
  const s = state.status;
  if (!s || !s.ready) return;
  const {diagnostics,...summary} = s;
  const signature = JSON.stringify([summary,state.tab==='scanner' && diagnostics,state.tab,state.mode,state.profile,I18N.lang,state.refreshError]);
  if (state.summarySignature === signature) return;
  dashboard(s);
  state.summarySignature = signature;
  const host = s.host;
  $('hostline').textContent = tr('web.hostline', host.hostname, host.os || 'Linux', host.kernel || '?') + (s.demo ? ' · ' + tr('web.demo') : '');
  $('scaninfo').textContent = tr('web.scaninfo', fmtTime(s.time), s.durationMs, s.interval);
  if (s.journal?.enabled) $('scaninfo').textContent += ' · ' + tr('journal.last') + ' ' + fmtTime(s.journal.lastWrite);
  $('scaninfo').title = (s.sources || []).map(x => tx(x.name) + ' · ' + fmtTime(x.time)).join('\n');
  const by = s.stats.byRisk;
  const badge = (n, r) => { const b = riskBadge(r); b.textContent = n; return b; };
  $('summary').replaceChildren(
    h('button', { class: 'stat', onclick: () => showRisk('') }, h('div', { class: 'num' }, s.stats.total), h('div', { class: 'lbl' }, tr('web.stat.processes'))),
    ...['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((r) => h('button', { class: 'stat', onclick: () => showRisk(r) },
      h('div', { class: 'num' }, badge(['CRITICAL','HIGH','MEDIUM','LOW'].filter(k=>riskNum(k)>=riskNum(r)).reduce((n,k)=>n+(by[k]||0),0), r)), h('div', { class: 'lbl' }, r === 'CRITICAL' ? r : tr('web.f.'+r.toLowerCase()+'_up')))),
    h('button', { class: 'stat', onclick: () => switchTab('net') }, h('div', { class: 'num' }, s.stats.sockets), h('div', { class: 'lbl' }, tr('web.stat.sockets'))),
    h('button', { class: 'stat', onclick: () => switchTab('ports') }, h('div', { class: 'num' }, s.stats.publicPorts || 0,
      s.stats.dangerousPorts ? h('span', { class: 'risk risk-HIGH', title: tr('web.stat.dangerous_title') }, ' ⚠ ' + s.stats.dangerousPorts) : ''), h('div', { class: 'lbl' }, tr('web.stat.public_ports'))),
    h('button', { class: 'stat', onclick: () => switchTab('audit') }, h('div', { class: 'num' },
      auditBadge(s.audit)),
      h('div', { class: 'lbl' }, tr('web.stat.audit'))),
    // Карточка fail2ban — только при установленном fail2ban.
    s.fail2ban ? h('button', { class: 'stat', onclick: () => switchTab('fail2ban') }, h('div', { class: 'num' },
      s.fail2ban.running ? s.fail2ban.banned : h('span', { class: 'st st-fail', title: tr('web.f2b.stopped') }, '⚠'),
      h('span', { class: 'muted', title: tr('web.stat.found24_title') }, ' · ' + s.fail2ban.found24h)), h('div', { class: 'lbl' }, tr('web.stat.fail2ban'))) : '',
    h('button', { class: 'stat', onclick: () => switchTab('system') }, h('div', { class: 'num' }, s.systemFindings || 0), h('div', { class: 'lbl' }, tr('web.stat.system'))),
    // Карточка сетевой нагрузки: при сводном признаке — красная.
    s.net ? h('button', { class: 'stat', onclick: () => switchTab('netload') }, h('div', { class: 'num' },
      s.net.alerts ? h('span', { class: s.net.suspected ? 'risk risk-HIGH' : 'st st-warn' }, s.net.alerts) : '0'),
      h('div', { class: 'lbl' }, tr('web.stat.netload'))) : '',
    // Карточка метрик — только когда служба их собирает.
    s.metrics && s.metrics.ready ? h('button', { class: 'stat', onclick: () => switchTab('metrics') }, h('div', { class: 'num' },
      currentMetric(s.metrics, 'cpu', s.metrics.cpu) + ' / ' + currentMetric(s.metrics, 'mem', s.metrics.mem),
      s.metrics.vm ? h('span', { class: s.metrics.stealOver ? 'st st-warn' : 'muted' }, ' · ' + currentMetric(s.metrics, 'steal', s.metrics.steal)) : ''),
      h('div', { class: 'lbl' }, tr('web.stat.metrics'))) : '',
  );
  const banner = $('banner');
  const warnings = (s.warnings || []).map(tx);
  const stale = [s.stale && tr('web.data_stale'),state.refreshError].filter(Boolean).join(' · ');
  $('freshness').textContent = stale;
  $('limits').hidden = !warnings.length;
  $('limits-title').textContent = tr('web.limits')+' '+warnings.length;
  $('limits-list').replaceChildren(...warnings.map(w=>h('li',null,w)));
  banner.classList.toggle('hidden',!warnings.length && !stale);
  $('btn-logout').classList.toggle('hidden', !s.auth);
  $('cnt-all').textContent = s.stats.total;
  $('cnt-suspicious').textContent = s.stats.total - (by.INFO || 0);
  $('cnt-net').textContent = s.stats.sockets;
  $('cnt-ports').textContent = s.stats.publicPorts || 0;
  $('cnt-audit').textContent = s.audit?.enabled && s.audit.ready && !s.audit.running ? s.audit.fail+s.audit.warn+s.audit.unknown : '—';
  $('cnt-system').textContent = s.systemFindings || 0;
  $('tabbtn-metrics').classList.toggle('hidden', !s.metrics);
  $('resources').disabled = !s.metrics;
  $('tabbtn-netload').classList.toggle('hidden', !s.net);
  $('cnt-netload').textContent = s.net ? s.net.alerts : 0;
  $('tabbtn-fail2ban').classList.toggle('hidden', !s.fail2ban);
  $('cnt-fail2ban').textContent = s.fail2ban ? s.fail2ban.banned : 0;
}

let renderedReport = null;
function renderAll(skipUnchanged = false) {
  renderSummary();
  const key = {all:'processes',suspicious:'processes',net:'sockets',ports:'exposure',history:'events',logins:'auth'}[state.tab] || state.tab;
  const data = state[key];
  const report = ['system','audit','ufw','changes'].includes(state.tab) ? data : JSON.stringify(data);
  if (skipUnchanged && report && renderedReport && renderedReport.data === report && renderedReport.tab === state.tab && renderedReport.lang === I18N.lang) return;
  renderedReport = {data:report,tab:state.tab,lang:I18N.lang};
  markFilters();
  switch (state.tab) {
    case 'suspicious': renderSuspicious(); break;
    case 'all': renderAllProcs(); break;
    case 'tree': renderTree(); break;
    case 'net': renderNet(); break;
    case 'ports': renderPorts(); break;
    case 'audit': renderAudit(); break;
    case 'fail2ban': renderFail2ban(); break;
    case 'ufw': renderUFW(); break;
    case 'logins': renderLogins(); break;
case 'learning': renderLearning(); break;
case 'changes': renderChanges(); break;
case 'timeline': renderTimeline(); break;
case 'history': renderHistory(); break;
    case 'system': renderSystem(); break;
    case 'metrics': renderMetrics(); break;
    case 'netload': renderNetload(); break;
  }
}

async function loadTabData() {
  switch (state.tab) {
    case 'tree': state.tree = await api('/api/tree'); break;
    case 'net': state.sockets = (await api('/api/connections')).sockets || []; break;
    case 'ports': state.exposure = (await api('/api/exposure')).exposure || null; break;
    case 'audit': state.audit = await api('/api/audit'); break;
    case 'fail2ban': state.fail2ban = await api('/api/fail2ban'); break;
    case 'ufw': state.ufw = await api('/api/ufw'); break;
    case 'logins': state.auth = await api('/api/logins'); break;
case 'learning': state.learning = await api('/api/learning'); break;
case 'changes': state.changes = await api('/api/changes'); break;
case 'timeline': state.timeline = await api('/api/timeline?since=48h'); break;
case 'history': state.events = (await api('/api/events?limit=2000')).events || []; break;
    case 'system': state.system = await api('/api/system?summary=1'); break;
    case 'metrics': state.metrics = await api('/api/metrics?range=' + encodeURIComponent(state.mrange)); break;
    case 'netload': state.netload = await api('/api/netload'); break;
  }
}

let loading = false;
async function refresh() {
  if (loading) { state.pending = true; return; }
  state.pending = false;
  loading = true;
  try {
    state.status = await api('/api/status');
    state.csrf = state.status.csrf;
    if (!state.status.ready) {
      state.summarySignature = null;
      $('banner').classList.remove('hidden');
      $('freshness').textContent = tr('web.data_stale');
      $('hostline').textContent = (state.status.warnings || []).map(tx).join(' · ') || tr('web.first_scan');
      setTimeout(autoRefresh, 1500);
      return;
    }
    // fail2ban удалили (или вкладка запомнилась с другого сервера): раздела
    // больше нет — уходим на вкладку по умолчанию.
    if (state.tab === 'fail2ban' && !state.status.fail2ban) showTab('overview');
    // Сбор метрик выключили — вкладок метрик и сетевой нагрузки нет.
    if (state.tab === 'metrics' && !state.status.metrics) showTab('overview');
    if (state.tab === 'netload' && !state.status.net) showTab('overview');
    if (state.tab === 'suspicious' || state.tab === 'all') {
      state.processes = (await api('/api/processes')).processes || [];
      if (state.selected && !state.processes.some(p=>p.key===state.selected)) {
        $('process-exit').textContent = tr('tui.dashboard.exit',state.selected);
        state.selected = '';
      }
    }
    if (state.pending) return;
    await loadTabData();
    if (state.pending) return;
    state.refreshError = '';
    renderAll(true);
  } catch (e) {
    if (e.message !== 'unauthorized' && !state.pending) {
      state.refreshError = tr('web.refresh_error', e.message);
      renderSummary();
      toast(state.refreshError);
    }
  } finally {
    loading = false;
    if (state.pending) return refresh();
  }
}

function switchTab(tab) {
  showTab(tab);
  refresh();
}

function markFilters() {
  const form = ['suspicious','all'].includes(state.tab) ? $('proc-filters') : $('tab-'+state.tab).querySelector('form');
  const changed = (state.tab === 'tree' && ($('tree-q').value || $('tree-kernel').checked)) ||
    (state.tab === 'system' && $('sys-all').checked) || form && [...form.elements].some(e=>e.type === 'checkbox' ? e.checked !== e.defaultChecked :
    e.tagName === 'SELECT' ? e.selectedIndex>0 : e.value && e.value!==e.defaultValue);
  $('filter-mark').classList.toggle('hidden', !changed);
}

function showTab(tab) {
  const fields = [...$('proc-filters').querySelectorAll('input,select')];
  const prop = f=>f.type==='checkbox'?'checked':'value';
  if (['all','suspicious'].includes(state.tab)) state.filters[state.tab] = fields.map(f=>f[prop(f)]);
  if (['all','suspicious'].includes(tab)) fields.forEach((f,i)=>{f[prop(f)] = state.filters[tab]?.[i] ?? (f.type==='checkbox'?false:'');});
  if (state.tab !== tab) renderedReport = null;
  state.tab = tab;
  const index = sections.findIndex(group=>group.includes(tab));
  document.querySelectorAll('#sections button').forEach((b,i)=>b.setAttribute('aria-pressed',String(i===index)));
  document.querySelectorAll('.tabs button').forEach(b=>{
    b.hidden = !sections[index].includes(b.dataset.tab);
    b.setAttribute('aria-selected',String(b.dataset.tab===tab));
  });
  document.querySelector('.tabs').classList.toggle('hidden',sections[index].length===1);
  document.querySelectorAll('.tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.tab').forEach((s) => s.classList.toggle('active', s.id === 'tab-' + tab));
  $('proc-filters').classList.toggle('hidden', !(tab === 'suspicious' || tab === 'all'));
  markFilters();
  hideTip();
}

let timer = null;
function autoRefresh() {
  if (loading) return;
  if (timer !== null && !document.hidden && $('modal').classList.contains('hidden')) refresh();
}

function setRefresh(sec) {
  clearInterval(timer);
  timer = sec > 0 ? setInterval(autoRefresh, sec * 1000) : null;
  try { localStorage.setItem('ssg.refresh', String(sec)); } catch (_) { /* приватный режим */ }
}

// ---------------------------------------------------------------------
// Инициализация
// ---------------------------------------------------------------------

async function init() {
  // Каталог переводов нужен до первой отрисовки; без него остаются ключи,
  // поэтому при ошибке повторяем загрузку при следующем обновлении.
  try { await loadLang(detectLang()); } catch (_) { /* сервер недоступен — покажет refresh */ }
  $('btn-lang').addEventListener('click', async () => {
    try {
      await switchLang();
      renderAll();
      if (cardData && !$('modal').classList.contains('hidden')) renderCard(cardData);
    } catch (e) { toast(e.message); }
  });

  document.querySelectorAll('#sections button').forEach((b,i)=>b.addEventListener('click',()=>switchTab(sections[i][0])));
  $('density').addEventListener('change', e=>{
    state.mode = Number(e.target.value);
    $('sys-all').checked = state.mode===2;
    $('a-status').value = state.mode===2 ? '' : 'attention';
    renderAll();
  });
  $('profile').addEventListener('change',e=>{state.profile=Number(e.target.value);renderSummary();});
  document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => switchTab(b.dataset.tab)));
  $('m-range').addEventListener('change', (e) => { state.mrange = e.target.value; switchTab('metrics'); });
  $('sys-all').addEventListener('change', () => renderAll());
  for (const id of ['proc-filters', 'net-filters', 'ports-filters', 'audit-filters', 'f2b-filters', 'hist-filters']) {
    const form = $(id);
    form.addEventListener('input', () => { state.showAll = {}; renderAll(); });
    form.addEventListener('submit', (e) => e.preventDefault());
    form.addEventListener('reset', () => setTimeout(renderAll, 0));
  }
  // Графики строятся по ширине карточки — перестраиваем при её изменении.
  let resizeT = null;
  window.addEventListener('resize', () => {
    clearTimeout(resizeT);
    resizeT = setTimeout(() => {
      if (state.tab === 'fail2ban') renderFail2ban();
      if (state.tab === 'metrics') renderMetrics();
    }, 150);
  });
  $('tree-q').addEventListener('input', () => renderAll());
  $('tree-kernel').addEventListener('change', () => renderAll());
  $('tree-expand').addEventListener('click', () => { state.collapsed.clear(); renderTree(); });
  $('tree-collapse').addEventListener('click', () => { walkTree((n) => { if (n.children.length) state.collapsed.add(n.key); }); renderTree(); });

  $('btn-rescan').addEventListener('click', async () => {
    try {
      await api('/api/rescan', { method: 'POST' });
      toast(tr('tui.flash.scan_started'));
      setTimeout(refresh, 1500);
    } catch (e) { toast(e.message); }
  });
  // «Проверить сейчас»: служба запускает аудит в фоне; результат приходит
  // при следующих обновлениях, пока идёт проверка — индикатор.
  $('btn-audit-run').addEventListener('click', async () => {
    try {
      const r = await api('/api/audit/run', { method: 'POST' });
      toast(r.started ? tr('web.audit.started') : tr('web.audit.already'));
      if (state.audit) { state.audit = {...state.audit, running:true}; renderAudit(); }
      setTimeout(refresh, 1000);
    } catch (e) { toast(e.message); }
  });
  $('btn-logout').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST' }).catch(() => {});
    location.href = '/login';
  });
  $('m-close').addEventListener('click', closeCard);
  $('modal').addEventListener('click', (e) => { if (e.target === $('modal')) closeCard(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('modal').classList.contains('hidden')) closeCard(); });
  $('m-copy-json').addEventListener('click', () => { if (cardData) copyText(JSON.stringify(cardData.process || cardData, null, 2)); });

  let sec = 10;
  try { sec = Number(localStorage.getItem('ssg.refresh') ?? 10); } catch (_) { /* приватный режим */ }
  $('refresh').value = String(sec);
  $('refresh').addEventListener('change', (e) => setRefresh(Number(e.target.value)));
  document.addEventListener('visibilitychange', autoRefresh);
  setRefresh(sec);

  // Вкладку можно задать ссылкой: #tab=net
  let tab = 'overview';
  const th = location.hash.match(/^#tab=(\w+)$/);
  if (th && document.querySelector(`.tabs button[data-tab="${th[1]}"]`)) tab = th[1];
  switchTab(tab);

  // Прямая ссылка на карточку: #p=<key>
  const m = location.hash.match(/^#p=(.+)$/);
  if (m) setTimeout(() => openCard(decodeURIComponent(m[1])), 300);
}

init();

function loginRows(events, groups) {
 // Старые службы не присылают группы; исходные события остаются доступны.
 groups = groups || events.map((e, i) => ({indices: [i], first: e.time, last: e.time, risk: e.risk})).reverse();
 return groups.map(g => ({...events[g.indices[0]], time: g.last, risk: g.risk, group: g}));
}

function loginGroupDetails(row, events, opened) {
 const g = row.group;
 const key = JSON.stringify([row.ip, row.source, row.method, row.kind, g.first]);
 const body = h('div');
 const details = h('details', {}, h('summary', {}, tr('web.overview.group', g.indices.length, fmtTime(g.first), fmtTime(g.last)), ' · ', row.source || ''), body);
 details.dataset.group = key;
 let all = opened.get(key) === true;
 details.dataset.all = String(all);
 let loaded = false;
 const load = () => {
  if (!details.open || loaded) return;
  loaded = true;
  const indices = all ? g.indices : g.indices.slice(0, PAGE);
  for (const i of indices) {
   const e = events[i];
   body.append(h('dl', {class: 'kv'}, ...kv(tr('web.col.time'), fmtTime(e.time)), ...kv(tr('tui.title.event'), e.kind),
    ...kv(tr('tui.k.user'), e.user), ...kv('IP', e.ip), ...kv(tr('web.auth.method'), e.method),
    ...kv(tr('web.auth.key'), [e.fingerprint, e.keyComment].filter(Boolean).join(' ')), ...kv('TTY', e.tty), ...kv('PID', e.pid),
    ...kv(tr('tui.k.file'), e.source), ...kv(tr('web.col.risk'), e.risk)),
    h('p', {}, e.detail || '', ' ', (e.findings || []).join(', '), e.end ? ' '+fmtTime(e.end) : ''));
  }
  if (indices.length < g.indices.length) body.append(h('p', {}, tr('web.shown', indices.length, g.indices.length), ' ',
   h('button', {type: 'button', class: 'small secondary', onclick: () => {
    all = true; details.dataset.all = 'true'; loaded = false; body.replaceChildren(); load();
   }}, tr('web.show_all'))));
 };
 details.addEventListener('toggle', load);
 details.open = opened.has(key);
 load();
 return details;
}

function renderLogins() {
 const a = state.auth?.report;
 $('auth-notes').replaceChildren(...(a?.warnings || []).map(w => h('p', {}, tx(w))));
 if (!a) $('auth-notes').textContent = tr('web.auth.disabled');
 else {
  $('auth-notes').prepend(h('p', {}, tr('web.overview.logins', (a.events || []).length, fmtTime(a.since), fmtTime(a.time))), h('p', {}, tr('web.overview.login_groups')));
  if (a.incomplete) $('auth-notes').append(h('p', {}, tr('web.overview.incomplete')));
 }
 const opened = new Map([...$('t-logins').querySelectorAll('details[open]')].map(e => [e.dataset.group, e.dataset.all === 'true']));
 const rows = loginRows(a?.events || [], state.auth?.groups);
 renderTable('t-logins', [
 {t: tr('web.col.time'), v:e=>e.time, r:e=>fmtTime(e.time)},
 {t: tr('tui.title.event'), v:e=>e.kind, r:e=>e.kind},
 {t: tr('tui.k.user'), v:e=>e.user || '', r:e=>e.group.indices.length > 1 ? '—' : e.user || ''},
 {t:'IP',v:e=>e.ip || '',r:e=>e.ip || ''},
 {t:tr('web.auth.method'),v:e=>e.method || '',r:e=>e.method || ''},
 {t:tr('web.auth.key'),v:e=>e.fingerprint || '',r:e=>e.group.indices.length > 1 ? '—' : [e.fingerprint,e.keyComment].filter(Boolean).join(' ')},
 {t:tr('tui.title.details'),v:e=>e.group.indices.length,r:e=>loginGroupDetails(e, a.events, opened)},
 {t:tr('web.col.risk'),v:e=>riskNum(e.risk),r:e=>riskBadge(e.risk)}
 ], rows, null, tr('web.empty.events'));

 for (const [id, rows, label] of [['t-auth-ips',a?.failedIPs,'IP'],['t-auth-users',a?.failedUsers,tr('tui.k.user')],['t-auth-hours',a?.failedHours,'UTC']]) {
 renderTable(id,[{t:label,v:e=>e.name,r:e=>e.name},{t:tr('web.auth.count'),v:e=>e.count,r:e=>e.count}],rows || [],null,tr('web.empty.events'));
 }
 renderTable('t-auth-keys',[
 {t:tr('tui.k.user'),v:e=>e.user,r:e=>e.user},
 {t:tr('web.auth.key'),v:e=>e.fingerprint,r:e=>e.fingerprint+' '+(e.comment || '')},
 {t:tr('web.auth.used'),v:e=>e.usedInWindow?1:0,r:e=>e.usedInWindow?tr('web.auth.yes'):tr('web.auth.no')}
 ],a?.keys || [],null,tr('web.empty.events'));
}
function renderTimeline() {
 const t=state.timeline || {};
 $('timeline-notes').replaceChildren(...(t.warnings || []).map(w=>h('p',{},tx(w))));
 const raw = t.events || [];
 const rows = t.groups ? t.groups.map(g=>({...raw[g.indices[0]], risk:g.risk, group:g})) : raw;
 const content = e=>h('div',{},tx(e.detail),h('pre',{},(e.verifyCommands || []).join('\n')));
 const details = e=>{
   const g=e.group;
   if (!g || g.indices.length===1) return content(e);
   const label = g.confirmed ? tr('tui.dashboard.same')+' · '+e.processKey : tr('tui.dashboard.near');
   const body = h('div');
   const el = h('details',{},h('summary',{},label+' ×'+g.indices.length),body);
   el.addEventListener('toggle',()=>{
     if (el.open && !body.childElementCount) for (const i of g.indices) {
       const r=raw[i];
       body.append(h('b',null,fmtTime(r.time),' · ',r.kind,' · ',r.source,' · ',r.risk),content(r));
     }
   });
   return el;
 };
 renderTable('t-timeline',[
 {t:tr('web.col.time'),v:e=>e.time,r:e=>fmtTime(e.time)},
 {t:tr('tui.title.event'),v:e=>e.kind,r:e=>e.kind},
 {t:tr('tui.k.file'),v:e=>e.source,r:e=>e.source},
 {t:tr('tui.title.details'),v:e=>tx(e.detail),r:details},
 {t:tr('web.col.risk'),v:e=>riskNum(e.risk),r:e=>riskBadge(e.risk)}
 ],rows,null,'');
}

function renderChanges() {
 const report=state.changes;
 const box=$('changes-content');
 box.replaceChildren();
 if (!report) {box.append(h('p',null,tr('warn.baseline_missing')));return;}
 for (const w of report.warnings || []) box.append(h('p',null,tx(w)));
 for (const [key,title] of [['installation',tr('web.changes.installation')],['week',tr('web.changes.week')]]) {
  const d=report[key];box.append(h('h3',null,title));
  if (!d) {box.append(h('p',null,tr('warn.baseline_missing')));continue;}
  box.append(h('p',null,tr('web.changes.period',fmtTime(d.from),fmtTime(d.to))));
  for (const w of d.warnings || []) box.append(h('p',null,tx(w)));
  box.append(h('table',null,h('thead',null,h('tr',null,[tr('web.col.group'),tr('tui.k.file'),tr('web.changes.kind'),tr('web.changes.before'),tr('web.changes.after')].map(x=>h('th',null,x)))),
   h('tbody',null,(d.changes || []).map(c=>h('tr',null,[h('div',null,c.reviewFirst ? h('strong',null,tr('card.review_first')) : '',h('div',null,c.section)),c.key,c.kind,c.before || '',c.after || ''].map(x=>h('td',{class:'mono wrap'},x)))))));
 }
}

function allowlistProposal(json) {
 if (!json) return '';
 return h('details',null,h('summary',null,tr('web.allow.legitimate')),h('p',null,tr('web.allow.review')),
 h('pre',null,json),h('button',{type:'button',class:'small secondary',onclick:()=>copyText(json)},tr('tui.hint.copy')));
}
function renderLearning() {
 const r=state.learning, box=$('learning-content');
 box.replaceChildren(h('p',null,tr('web.allow.review')));
 if (!r) {box.append(h('p',null,tr('web.learning.disabled')));return;}
 box.append(h('p',null,r.enabled ? tr('web.learning.until',fmtTime(r.until)) : tr('web.learning.disabled')));
 for (const w of r.warnings || []) box.append(h('p',null,tx(w)));
 for (const c of r.candidates || []) box.append(h('div',{class:'card'},h('b',null,c.exe+' · '+c.user+' · '+c.rule),h('p',null,tr('web.learning.count',c.count,fmtTime(c.first),fmtTime(c.last))),allowlistProposal(c.proposal)));
 if (r.baselineCommand) box.append(h('p',null,tr('web.learning.baseline')),h('pre',null,r.baselineCommand),h('button',{type:'button',onclick:()=>copyText(r.baselineCommand)},tr('tui.hint.copy')));
}
