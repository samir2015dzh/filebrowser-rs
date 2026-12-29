// 无框架、无构建步骤。所有来自服务器的文字都用 textContent 写入。
const $ = (s) => document.querySelector(s);
const app = $('#app');
const share = location.pathname.match(/^\/s\/([0-9a-f]+)$/)?.[1];
const base = share ? `/api/public/${share}` : '/api';

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== 'list' && k !== 'form') el[k] = v;
    else el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter((k) => k != null && k !== false));
  return el;
}

const ICONS = {
  dir: ['#f0b63a', 'M2 6a2 2 0 0 1 2-2h5l2 2.5h9a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2z'],
  video: ['#b2476b', 'M4 4h16a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zm6 4.5v7l6-3.5z'],
  audio: ['#7a5bb0', 'M9 4l11-2v13.5a3 3 0 1 1-2-2.8V7L11 8.3v9.2a3 3 0 1 1-2-2.8z'],
  image: ['#3d8b5f', 'M4 4h16a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zm1 13h14l-5-7-3.5 4.5L8.5 12z'],
  file: ['#8a9497', 'M6 2h8l5 5v14a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zm7 1.5V8h4.5z'],
};
const KINDS = {
  video: /\.(mkv|mp4|avi|mov|ts|m2ts|wmv|flv|webm|rmvb|iso|mpg|m4v)$/i,
  audio: /\.(mp3|flac|m4a|aac|ogg|opus|wav|ape|wma|dsf|dff)$/i,
  image: /\.(jpe?g|png|gif|webp|heic|avif|bmp|svg|tiff?)$/i,
};
function svg(viewBox, d, attrs) {
  const [el, path] = ['svg', 'path'].map((t) => document.createElementNS('http://www.w3.org/2000/svg', t));
  Object.entries({ viewBox, ...attrs }).forEach(([k, v]) => el.setAttribute(k, v));
  path.setAttribute('d', d);
  el.append(path);
  return el;
}
const icons = {};
function icon(name, dir) {
  const kind = dir ? 'dir' : Object.keys(KINDS).find((k) => KINDS[k].test(name)) ?? 'file';
  icons[kind] ??= svg('0 0 24 24', ICONS[kind][1], { fill: ICONS[kind][0], 'fill-rule': 'evenodd', 'aria-hidden': true });
  return icons[kind].cloneNode(true);
}

const size = (n) => {
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  for (; n >= 1024 && i < 5; i++) n /= 1024;
  return `${i && n < 100 ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
};
const pad = (n) => String(n).padStart(2, '0');
const date = (s) => {
  const d = new Date(s * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
};
const join = (dir, name) => (dir === '/' ? '' : dir) + '/' + name;
const query = (o) => '?' + new URLSearchParams(Object.entries(o).filter(([, v]) => v != null));
const link = (path) => '#' + encodeURI(path).replace(/#/g, '%23').replace(/\?/g, '%3F');

let toastTimer;
function toast(msg) {
  $('#toast').textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($('#toast').textContent = ''), 4000);
}

async function api(method, path, body) {
  let r;
  try {
    r = await fetch(path, {
      method,
      headers: { 'X-Requested-With': 'fb', ...(body && { 'Content-Type': 'application/json' }) },
      body: body && JSON.stringify(body),
    });
  } catch {
    throw Object.assign(new Error('连接不上服务器'), { status: 0 });
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(data.error || `请求失败 (${r.status})`), { status: r.status });
  return data;
}
/** 执行操作；登录过期时回到登录页，其余错误用提示条显示。 */
async function attempt(fn) {
  try {
    return await fn();
  } catch (e) {
    if (e.status === 401) start();
    else toast(e.message);
  }
}

/** 弹窗。buttons 为 [文字, 值, 样式]；返回值 null 表示取消。submit 抛错时弹窗保持打开。 */
function dialog(title, fields, buttons, submit = (v) => v) {
  return new Promise((resolve) => {
    const error = h('p', { className: 'error', role: 'alert' });
    const form = h('form', { className: 'form', onsubmit: async (e) => {
      e.preventDefault();
      const all = [...form.querySelectorAll('button')];
      all.forEach((b) => (b.disabled = true));
      try {
        const r = await submit(e.submitter?.value ?? true, form.elements);
        resolve(r);
        d.close();
      } catch (x) {
        error.textContent = x.message;
      }
      all.forEach((b) => (b.disabled = false));
    } },
      h('h1', {}, title), fields, error,
      h('div', { className: 'actions' },
        h('button', { type: 'button', onclick: () => d.close() }, buttons.length ? '取消' : '关闭'),
        buttons.map(([text, value, cls]) => h('button', { value, className: cls ?? 'main' }, text))));
    const d = h('dialog', { onclose: () => { resolve(null); d.remove(); } }, form);
    document.body.append(d);
    d.showModal();
    const input = form.querySelector('input:not([type=checkbox])');
    input?.focus();
    const dot = input?.dataset.stem !== undefined ? input.value.lastIndexOf('.') : -1;
    if (input?.value) input.setSelectionRange(0, dot > 0 ? dot : input.value.length);
  });
}
const field = (text, props) => h('label', {}, text, h('input', props));
const codeField = (props) => field('验证码', { name: 'code', required: true, inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 7, placeholder: '验证器 App 里的 6 位数字', ...props });
const check = (text, props) => h('label', { className: 'check' }, h('input', { type: 'checkbox', ...props }), text);

// ---- 状态 ----
let user = null;
let view = { path: '/', items: [] };
let picked = new Set();
let clip = null; // { paths, move }
const prefs = { sort: 'name', hidden: false };
// 浏览器可能禁用了存储，里面的内容也可能是坏的。
try { Object.assign(prefs, JSON.parse(localStorage.prefs)); } catch { /* 用默认值 */ }
function setPref(key, value) {
  prefs[key] = value;
  try { localStorage.prefs = JSON.stringify(prefs); } catch { /* 只在这次打开时有效 */ }
  draw();
}

function here() {
  let p = '/';
  try { p = decodeURIComponent(location.hash.slice(1)) || '/'; } catch { /* 手工改坏的地址 */ }
  return p;
}

// ---- 登录 ----
function login(message = '') {
  visit++;
  user = null;
  const error = h('p', { className: 'error', role: 'alert' }, message);
  const submit = async (e) => {
    e.preventDefault();
    const f = e.target.elements;
    error.textContent = '';
    try {
      if (share) await api('POST', base + '/auth', { password: f.password.value });
      else {
        const r = await api('POST', '/api/login', { name: f.username.value, password: f.password.value, code: f.code?.value ?? '' });
        if (r.need_code) {
          if (!f.code) error.before(codeField());
          return f.code.focus();
        }
        user = r;
        resume();
      }
      go();
    } catch (x) {
      error.textContent = x.message;
      f.code?.select();
    }
  };
  app.replaceChildren(h('div', { className: 'center' }, h('form', { className: 'form', onsubmit: submit },
    h('img', { src: '/icon.svg', alt: '' }),
    h('h1', {}, share ? '这个分享需要密码' : '登录'),
    !share && field('用户名', { name: 'username', autocomplete: 'username', required: true, autocapitalize: 'off' }),
    field('密码', { name: 'password', type: 'password', autocomplete: share ? 'off' : 'current-password', required: true }),
    error, h('button', { className: 'main' }, share ? '打开' : '登录'))));
  app.querySelector('input').focus();
}

// ---- 页面框架 ----
function frame(...content) {
  const search = h('form', { role: 'search', onsubmit: (e) => {
    e.preventDefault();
    const q = e.target.elements.q.value.trim();
    if (q) location.hash = '!search/' + encodeURIComponent(q);
  } }, h('input', { name: 'q', type: 'search', placeholder: '搜索全部文件', 'aria-label': '搜索全部文件', enterKeyHint: 'search' }));
  const head = h('header', {},
    h('a', { className: 'home', href: '#/', ariaLabel: '回到根目录' }, h('img', { src: '/icon.svg', alt: '' })),
    !share && search,
    !share && h('nav', {},
      h('button', { className: 'flat', onclick: () => (location.hash = '!shares') }, '分享'),
      h('button', { className: 'flat', onclick: () => (location.hash = '!settings') }, '设置')));
  app.replaceChildren(head, h('main', {}, ...content));
  return search;
}

// ---- 文件列表 ----
const byName = new Intl.Collator('zh-CN', { numeric: true }).compare;
const ORDER = {
  name: (a, b) => byName(a.name, b.name),
  size: (a, b) => b.size - a.size || ORDER.name(a, b),
  mtime: (a, b) => b.mtime - a.mtime,
};
const visible = () => view.items
  .filter((i) => prefs.hidden || !i.name.startsWith('.'))
  .sort((a, b) => b.dir - a.dir || (ORDER[prefs.sort] ?? ORDER.name)(a, b));

async function files() {
  const path = here();
  const data = await api('GET', base + '/list' + query({ path }));
  return () => {
    const names = new Set(data.items.map((i) => i.name));
    picked = new Set(view.path === path ? [...picked].filter((n) => names.has(n)) : []);
    view = { ...data, path };
    data.file ? single(data) : draw();
  };
}

function single(d) {
  document.title = d.name;
  frame(h('div', { className: 'single' }, icon(d.name), h('h1', {}, d.name),
    h('p', { className: 'soft' }, `${size(d.file.size)}，修改于 ${date(d.file.mtime)}`),
    h('button', { className: 'main', onclick: () => download(base + '/file') }, '下载')));
}

function draw() {
  const { path, items } = view;
  const parts = path.split('/').filter(Boolean);
  const root = share ? view.name : '全部文件';
  document.title = parts.at(-1) ?? root;
  const crumbs = h('nav', { className: 'crumbs', ariaLabel: '路径' }, h('a', { href: '#/' }, root),
    parts.flatMap((p, i) => [h('i', {}, '/'), h('a', { href: link('/' + parts.slice(0, i + 1).join('/')) }, p)]));
  const sort = h('select', { ariaLabel: '排序', onchange: (e) => setPref('sort', e.target.value) },
    [['name', '按名称'], ['mtime', '按时间'], ['size', '按大小']].map(([v, t]) => h('option', { value: v, selected: prefs.sort === v }, t)));
  const shown = visible();
  const hiddenCount = items.filter((i) => i.name.startsWith('.')).length;
  const tools = h('div', { className: 'tools' },
    (!share || view.upload) && h('button', { className: 'main', onclick: () => pick(false) }, '上传'),
    !share && h('button', { onclick: () => pick(true) }, '上传文件夹'),
    !share && h('button', { onclick: mkdir }, '新建文件夹'),
    shown.length > 0 && h('button', { id: 'all', onclick: () => pickOnly(allPicked() ? [] : usable()) }),
    sort,
    hiddenCount > 0 && h('button', { className: 'flat', onclick: () => setPref('hidden', !prefs.hidden) },
      prefs.hidden ? '不显示隐藏文件' : `显示 ${hiddenCount} 个隐藏文件`),
    h('span', { className: 'soft' }, `${shown.length} 项` + (view.disk?.[1] ? `，剩余 ${view.disk.map(size).join(' / ')}` : '')));
  const list = h('ul', { className: 'list' });
  // 先画到用户正在看的位置，其余的分批补上：两万项一次画完，页面要卡两秒。
  const fill = (from, to) => {
    list.append(...shown.slice(from, to).map(row));
    if (to < shown.length) setTimeout(() => list.isConnected && fill(to, to + 200));
  };
  fill(0, 100 + Math.ceil(scrollY / 52));
  frame(crumbs, tools, shown.length ? list : h('p', { className: 'empty' }, '这个文件夹是空的'));
  bar();
}

const usable = () => visible().filter((i) => !i.bad).map((i) => i.name);
const allPicked = () => picked.size > 0 && picked.size === usable().length;
/** 改变选择，不重画列表。 */
function pickOnly(names) {
  picked = new Set(names);
  for (const li of $('.list')?.children ?? []) li.mark();
  bar();
}

function row(i) {
  const path = join(view.path, i.name);
  const box = h('input', { type: 'checkbox', disabled: i.bad, ariaLabel: `选择 ${i.name}`, onchange: () => {
    box.checked ? picked.add(i.name) : picked.delete(i.name);
    li.mark();
    bar();
  } });
  const text = h('span', {}, i.name,
    h('small', { className: 'meta' }, i.bad ? '' : i.dir ? date(i.mtime) : `${size(i.size)} · ${date(i.mtime)}`),
    i.bad && h('small', {}, '无法打开：链接失效、指向目录外，或文件名编码不受支持'));
  const open = i.bad ? h('div', { className: 'open' }, icon(i.name, i.dir), text)
    : i.dir ? h('a', { className: 'open', href: link(path) }, icon('', true), text)
      : h('a', { className: 'open', href: base + '/file' + query({ path }), download: i.name }, icon(i.name), text);
  const li = h('li', {},
    h('label', { className: 'tick' }, box), open,
    h('span', { className: 'num' }, i.dir || i.bad ? '' : size(i.size)),
    h('span', { className: 'num' }, date(i.mtime)),
    i.bad ? h('span') : h('button', { className: 'flat', ariaLabel: `${i.name} 的操作`, onclick: () => menu(i) }, '⋯'));
  li.mark = () => li.classList.toggle('on', (box.checked = picked.has(i.name)));
  li.mark();
  return li;
}

function actions(names) {
  const paths = names.map((n) => join(view.path, n));
  const one = names.length === 1 ? view.items.find((i) => i.name === names[0]) : null;
  return [
    ['下载', () => fetchItems(names)],
    !share && one && ['分享', () => newShare(one)],
    !share && one && ['重命名', () => rename(one)],
    !share && ['复制', () => hold(paths, false)],
    !share && ['移动', () => hold(paths, true)],
    !share && ['删除', () => remove(names), 'bad'],
  ].filter(Boolean);
}

function hold(paths, move) {
  clip = { paths, move };
  pickOnly([]);
}

function menu(i) {
  const d = h('dialog', { onclose: () => d.remove(), onclick: (e) => e.target === d && d.close() },
    h('h1', {}, i.name),
    h('div', { className: 'menu' }, actions([i.name]).map(([t, fn, cls]) => h('button', { className: cls ?? '', onclick: () => { d.close(); fn(); } }, t)),
      h('button', { className: 'soft', onclick: () => d.close() }, '取消')));
  document.body.append(d);
  d.showModal();
}

function bar() {
  $('.bar')?.remove();
  if ($('#all')) $('#all').textContent = allPicked() ? '取消全选' : '全选';
  if (clip) {
    const n = clip.paths.length;
    app.append(h('div', { className: 'bar' }, h('b', {}, `${clip.move ? '移动' : '复制'} ${n} 项`),
      h('button', { onclick: paste }, '放到这里'),
      h('button', { onclick: () => { clip = null; bar(); } }, '取消')));
  } else if (picked.size) {
    app.append(h('div', { className: 'bar' }, h('b', {}, `已选 ${picked.size} 项`),
      actions([...picked]).map(([t, fn]) => h('button', { onclick: fn }, t)),
      h('button', { onclick: () => pickOnly([]) }, '取消')));
  }
}

function download(href) {
  const a = h('a', { href, download: '' });
  document.body.append(a);
  a.click();
  a.remove();
}

function fetchItems(names) {
  const one = view.items.find((i) => i.name === names[0]);
  if (names.length === 1 && !one.dir) return download(base + '/file' + query({ path: join(view.path, one.name) }));
  const url = base + '/zip' + query({ path: view.path, names: JSON.stringify(names) });
  // 反向代理常把请求行限制在 8 KB。
  if (url.length > 7500) return toast('选中的项目太多，请分批下载，或到上一级下载整个文件夹');
  download(url);
}

/** 重新读取当前目录；用户已经去了别的页面就算了。 */
const reload = () => location.hash.startsWith('#!') || attempt(show);

async function mkdir() {
  const done = await dialog('新建文件夹', field('名称', { name: 'title', required: true, autocomplete: 'off' }), [['创建', 'ok']],
    (_, f) => api('POST', '/api/mkdir', { path: join(view.path, f.title.value) }));
  if (done) reload();
}

async function rename(i) {
  const props = { name: 'title', required: true, value: i.name, autocomplete: 'off' };
  if (!i.dir) props['data-stem'] = '';
  const done = await dialog('重命名', field('新名称', props), [['保存', 'ok']],
    (_, f) => f.title.value === i.name || api('POST', '/api/rename', { path: join(view.path, i.name), name: f.title.value }));
  if (done) { picked.clear(); reload(); }
}

async function remove(names) {
  const what = names.length === 1 ? `「${names[0]}」` : `选中的 ${names.length} 项`;
  const yes = await dialog(`删除${what}？`, h('p', {}, '会从磁盘上永久删除，无法恢复。'), [['永久删除', 'yes', 'bad']]);
  if (yes) attempt(async () => {
    const job = await api('POST', '/api/delete', { paths: names.map((n) => join(view.path, n)) });
    picked.clear();
    track(job);
  });
}

const CLASH = [['跳过', 'skip', ''], ['覆盖', 'overwrite', 'bad'], ['保留两者', 'rename']];

async function paste() {
  const { paths, move } = clip;
  const to = view.path;
  const send = (conflict) => api('POST', '/api/transfer', { paths, to, move, conflict });
  await attempt(async () => {
    let job;
    try {
      job = await send('fail');
    } catch (e) {
      if (e.status !== 409) throw e;
      const how = await dialog('已有同名项目', h('p', {}, `${e.message}。覆盖只对文件有效，同名文件夹不会合并。`), CLASH.slice(1));
      if (!how) return;
      job = await send(how);
    }
    clip = null;
    bar();
    track(job);
  });
}

// ---- 后台任务 ----
const watching = new Map();
let polling;
function track(job) {
  if (job.finished) {
    if (job.error) toast(`${job.label}：${job.error}`);
    return reload();
  }
  watching.set(job.id, job);
  tasks();
  polling ??= setInterval(poll, 1000);
}
async function poll() {
  const all = await api('GET', '/api/jobs').catch(() => null);
  if (!all) return;
  for (const [id, { label }] of [...watching]) {
    const j = all.find((x) => x.id === id);
    if (j && !j.finished) { watching.set(id, j); continue; }
    watching.delete(id);
    // 任务记录只在内存里，找不到就说明服务器重启过。
    toast(`${label}：${j ? j.error ?? '完成' : '服务器重启过，任务可能没有做完，请检查结果'}`);
    reload();
  }
  if (!watching.size) polling = clearInterval(polling);
  tasks();
}

// ---- 上传 ----
const PART = 8 << 20;
const RETRIES = 30;
const queue = [];
const active = new Set();
const tally = { done: 0, skipped: 0, failed: 0, reason: '' };

function pick(folder) {
  const input = h('input', { type: 'file', multiple: true, onchange: () => input.files.length && enqueue([...input.files].map((f) => [f, f.webkitRelativePath || f.name])) });
  if (folder) input.webkitdirectory = true;
  input.click();
}

async function enqueue(list) {
  const dir = view.path;
  const top = (name) => name.split('/')[0];
  const have = new Set(view.items.map((i) => i.name));
  const clash = [...new Set(list.map(([, name]) => top(name)))].filter((n) => have.has(n));
  let conflict = 'fail';
  if (clash.length && !share) {
    conflict = await dialog(`已有 ${clash.length} 个同名项目`, [
      h('p', {}, clash.slice(0, 5).join('、') + (clash.length > 5 ? ' 等' : '')),
      list.some(([, name]) => name.includes('/')) && h('p', { className: 'soft' }, '同名文件夹会合并，下面的选择只影响里面的同名文件。')], CLASH);
    if (!conflict) return;
  }
  const skip = conflict === 'skip';
  queue.push(...list.map(([file, name]) => ({ file, path: join(dir, name), conflict: skip ? 'fail' : conflict, skip, dir })));
  pump();
}

/** 小文件同时传 4 个，省下来回等待的时间；大文件一次只传一个。 */
function pump() {
  const big = (u) => u.file.size > PART;
  while (queue.length && active.size < 4 && !(active.size && (big(queue[0]) || [...active].some(big)))) run(queue.shift());
  if (!active.size && Object.values(tally).some(Boolean)) {
    toast(`上传完成 ${tally.done} 个` + (tally.skipped ? `，跳过 ${tally.skipped} 个` : '') + (tally.failed ? `，失败 ${tally.failed} 个。${tally.reason}` : ''));
    Object.assign(tally, { done: 0, skipped: 0, failed: 0, reason: '' });
  }
  tasks();
}

async function run(u) {
  active.add(u);
  try {
    await send(u);
    tally.done++;
  } catch (e) {
    if (u.cancelled) {
      if (u.parts) request(u, 'DELETE').catch(() => {});
    } else if (u.skip && e.status === 409) {
      tally.skipped++;
    } else {
      tally.failed++;
      toast(tally.reason = `${u.file.name}：${e.message}`);
    }
  }
  active.delete(u);
  if (u.dir === view.path && (!queue.length && !active.size || tally.done % 50 === 49)) reload();
  pump();
}

const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
const random = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('');
// 分享页的访客没有账号，用这个标记认出是不是同一个人在续传。
const visitor = () => {
  if (!share) return undefined;
  try {
    return (localStorage.uploader ??= random());
  } catch {
    return (visitor.key ??= random());
  }
};

// 大文件分块发送，每块都从服务器已收到的位置接着传；小文件一次发完。连接断了就等一会儿再试。
async function send(u) {
  let failures = 0;
  let best = -1;
  for (;;) {
    while (u.paused && !u.cancelled) await new Promise((ok) => (u.wake = ok));
    if (u.cancelled) throw new Error('已取消');
    try {
      u.parts = u.file.size > PART && !u.whole;
      // 要跳过同名文件时也先问一声，免得白传一遍。
      let r = u.parts || u.skip ? await request(u, 'POST') : {};
      if (r.whole && u.parts) { u.whole = true; continue; }
      if (u.parts) u.from ??= r.offset;
      while (!r.path) {
        const at = (u.parts && r.offset) || 0;
        if (at > best) { best = at; failures = 0; }
        u.sent = at;
        u.waiting = false;
        tasks();
        r = await request(u, 'PUT', at, u.parts ? u.file.slice(at, at + PART) : u.file);
      }
      return;
    } catch (e) {
      if (!e.retry || u.cancelled) throw e;
      if (u.paused) continue;
      if (++failures > RETRIES) throw new Error(u.parts ? '一直连不上服务器。已传的部分会保留 7 天，重新选择这个文件就能接着传' : '一直连不上服务器');
      await u.file.slice(0, 1).arrayBuffer().catch(() => { throw new Error('文件在上传过程中被修改或移走了'); });
      u.waiting = true;
      tasks();
      await Promise.race([wait(Math.min(1000 * 2 ** (failures - 1), 30000)), new Promise((ok) => (u.wake = ok))]);
    }
  }
}

function request(u, method, offset, body) {
  return new Promise((ok, no) => {
    const x = (u.xhr = new XMLHttpRequest());
    x.open(method, base + '/upload' + query({
      path: u.path, conflict: u.conflict, mtime: u.file.lastModified, size: u.file.size, offset, key: visitor(), attempt: (u.attempt ??= random()),
    }));
    x.setRequestHeader('X-Requested-With', 'fb');
    // 网络切换后，旧连接可能一直没有动静也不报错。
    let stall;
    const alive = (ms) => { clearTimeout(stall); stall = setTimeout(() => x.abort(), ms); };
    alive(90000);
    let last = 0;
    x.upload.onprogress = (e) => {
      alive(90000);
      u.sent = offset + e.loaded;
      if (Date.now() - last > 300) { last = Date.now(); tasks(); }
    };
    x.upload.onload = () => alive(300000);
    x.onloadend = () => {
      clearTimeout(stall);
      let r;
      try { r = JSON.parse(x.responseText); } catch { /* 没有响应内容 */ }
      if (x.status === 200 && r) return ok(r);
      const e = new Error(r?.error ?? (x.status === 413 ? '反向代理限制了上传大小' : x.status ? `服务器返回 ${x.status}` : '连接中断'));
      e.status = x.status;
      e.retry = [0, 408, 429, 502, 503, 504].includes(x.status);
      no(e);
    };
    x.send(body);
  });
}

function pause(u, on) {
  u.paused = on;
  u.waiting = false;
  on ? u.xhr?.abort() : u.wake?.();
  tasks();
}
function cancelUploads() {
  queue.length = 0;
  for (const u of active) {
    u.cancelled = true;
    u.xhr?.abort();
    u.wake?.();
  }
}
addEventListener('online', () => active.forEach((u) => u.waiting && u.wake?.()));

function tasks() {
  const bar = (v, max) => h('progress', max ? { value: v, max } : {});
  const out = [];
  const [u] = active;
  if (u) {
    const left = queue.length + active.size - 1;
    const note = u.paused ? '已暂停' : u.waiting ? '连接中断，正在重试' : u.from ? `已从 ${size(u.from)} 处继续` : '';
    out.push(h('div', { className: 'task' },
      h('div', {}, h('span', {}, `上传 ${u.file.name}`), left > 0 && h('small', {}, `还有 ${left} 个`),
        u.parts && h('button', { onclick: () => pause(u, !u.paused) }, u.paused ? '继续' : '暂停'),
        h('button', { onclick: cancelUploads }, '取消')),
      bar(u.sent ?? 0, u.file.size), h('small', { className: 'soft' }, `${size(u.sent ?? 0)} / ${size(u.file.size)}`, note && ` · ${note}`)));
  }
  for (const j of watching.values()) {
    out.push(h('div', { className: 'task' },
      h('div', {}, h('span', {}, j.label), h('button', { onclick: () => attempt(() => api('POST', '/api/jobs/cancel', { id: j.id })) }, '取消')),
      bar(j.done, j.total), j.total > 0 && h('small', { className: 'soft' }, `${size(j.done)} / ${size(j.total)}`)));
  }
  $('#tasks').replaceChildren(...out);
}
window.addEventListener('beforeunload', (e) => active.size && e.preventDefault());

const droppable = () => $('.crumbs') && (!share || view.upload);
addEventListener('dragover', (e) => { if (droppable()) { e.preventDefault(); document.body.classList.add('drop'); } });
addEventListener('dragleave', (e) => !e.relatedTarget && document.body.classList.remove('drop'));
addEventListener('drop', async (e) => {
  document.body.classList.remove('drop');
  if (!droppable()) return;
  e.preventDefault();
  const list = [];
  const empty = [];
  const walk = async (entry, prefix) => {
    if (entry.isFile) return list.push([await new Promise((ok, no) => entry.file(ok, no)), prefix + entry.name]);
    const reader = entry.createReader();
    for (let n = 0; ; n++) {
      const batch = await new Promise((ok, no) => reader.readEntries(ok, no));
      if (!batch.length) return n || empty.push(prefix + entry.name);
      for (const c of batch) await walk(c, `${prefix}${entry.name}/`);
    }
  };
  const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry()).filter(Boolean);
  await attempt(async () => { for (const x of entries) await walk(x, ''); });
  if (list.length) enqueue(list);
  if (!empty.length || share) return;
  // 空文件夹里没有文件可传，单独建。已经有了就不用管。
  const dirs = new Set(empty.flatMap((e) => e.split('/').map((_, i, all) => all.slice(0, i + 1).join('/'))));
  const root = view.path;
  await attempt(async () => {
    for (const d of dirs) await api('POST', '/api/mkdir', { path: join(root, d) }).catch((e) => { if (e.status !== 409) throw e; });
  });
  reload();
});

// ---- 搜索 ----
async function search(q) {
  const { items, more } = await api('GET', '/api/search' + query({ q }));
  const rows = items.map((i) => {
    const path = join(i.dir, i.name);
    return h('li', {}, h('span'),
      h('a', { className: 'open', href: link(i.is_dir ? path : i.dir) }, icon(i.name, i.is_dir), h('span', {}, i.name, h('small', {}, i.dir))),
      h('span', { className: 'num' }), h('span', { className: 'num' }),
      i.is_dir ? h('span') : h('button', { className: 'flat', ariaLabel: `下载 ${i.name}`, title: '下载', onclick: () => download('/api/file' + query({ path })) }, '↓'));
  });
  return () => {
    document.title = `搜索 ${q}`;
    frame(h('h1', {}, items.length ? `“${q}”的搜索结果` : `没有找到“${q}”`),
      h('p', { className: 'soft' }, more ? `只显示前 ${items.length} 项，可以多加几个词缩小范围。` : items.length ? `共 ${items.length} 项` : '只搜索文件名和文件夹名。多个词用空格分开，也会匹配上级文件夹的名字。'),
      h('ul', { className: 'list' }, rows)).elements.q.value = q;
  };
}

// ---- 分享 ----
const shareUrl = (s) => `${location.origin}/s/${s.token}`;
async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('链接已复制');
  } catch {
    // 非 HTTPS 页面不能写剪贴板。
    await dialog('复制链接', field('链接', { value: text, readOnly: true }), []);
  }
}

async function newShare(i) {
  const s = await dialog(`分享「${i.name}」`, [
    field('密码（可选）', { name: 'password', autocomplete: 'off', placeholder: '不填则任何拿到链接的人都能打开，至少 8 位' }),
    h('label', {}, '有效期', h('select', { name: 'days' }, [[1, '1 天'], [7, '7 天'], [30, '30 天'], [0, '永久']].map(([v, t]) => h('option', { value: v, selected: v === 7 }, t)))),
    i.dir && check('允许对方上传文件', { name: 'upload' }),
  ], [['创建链接', 'ok']], (_, f) => api('POST', '/api/shares', {
    path: join(view.path, i.name), password: f.password.value || null, days: +f.days.value, upload: !!f.upload?.checked,
  }));
  if (s) copy(shareUrl(s));
}

async function shares() {
  const list = await api('GET', '/api/shares');
  const now = Date.now() / 1000;
  return () => {
    document.title = '分享';
    frame(h('h1', {}, '分享'), list.length ? h('ul', { className: 'cards' }, list.map((s) => h('li', {},
      h('div', {}, s.path, h('small', {}, [
        s.expires ? (s.expires < now ? '已过期' : `${date(s.expires)} 到期`) : '永久有效',
        s.has_password && '有密码', s.upload && '可上传'].filter(Boolean).join(' · '))),
      h('button', { onclick: () => copy(shareUrl(s)) }, '复制链接'),
      h('button', { className: 'bad', onclick: () => attempt(async () => { await api('DELETE', '/api/shares' + query({ token: s.token })); await show(); }) }, '取消分享'))))
      : h('p', { className: 'empty' }, '还没有分享。在文件旁的 ⋯ 菜单里可以创建。'));
  };
}

// ---- 设置 ----
const secretField = () => field('当前密码', { name: 'old', type: 'password', required: true, autocomplete: 'current-password' });
async function refreshUser() {
  user = await api('GET', '/api/me');
  await show();
}
async function enable2fa() {
  const { secret, uri, qr } = await api('POST', '/api/2fa/new');
  const code = svg(`0 0 ${qr.size} ${qr.size}`, qr.path, { class: 'qr', role: 'img', 'aria-label': '两步验证二维码' });
  const done = await dialog('开启两步验证', [
    h('p', {}, '用验证器 App 扫码，再填入它显示的 6 位数字。在手机上可以直接', h('a', { className: 'link', href: uri }, '在验证器里打开'), '。'),
    code,
    h('p', { className: 'soft' }, '不能扫码时手动输入密钥：', h('code', {}, secret.match(/.{4}/g).join(' '))),
    secretField(), codeField()], [['开启', 'ok']],
  (_, f) => api('POST', '/api/2fa', { secret, password: f.old.value, code: f.code.value }));
  if (done) { toast('两步验证已开启，其他设备需要重新登录'); await refreshUser(); }
}
async function disable2fa() {
  const done = await dialog('关闭两步验证', [secretField(), codeField()], [['关闭两步验证', 'ok', 'bad']],
    (_, f) => api('DELETE', '/api/2fa', { password: f.old.value, code: f.code.value }));
  if (done) { toast('两步验证已关闭'); await refreshUser(); }
}
async function changeName() {
  const done = await dialog('修改用户名', field('新用户名', { name: 'username', value: user.name, required: true, maxLength: 64, autocomplete: 'off', autocapitalize: 'off' }),
    [['保存', 'ok']], (_, f) => api('POST', '/api/name', { name: f.username.value }));
  if (done) { toast('用户名已修改，下次用新名称登录'); await refreshUser(); }
}

async function settings() {
  const [st, list, guard] = await Promise.all([api('GET', '/api/status'), user.admin ? api('GET', '/api/users') : [], user.admin && api('GET', '/api/bans')]);
  const error = h('p', { className: 'error', role: 'alert' });
  const change = async (e) => {
    e.preventDefault();
    const f = e.target.elements;
    error.textContent = '';
    try {
      await api('POST', '/api/password', { old: f.old.value, new: f.fresh.value });
      login('密码已修改，请重新登录');
    } catch (x) { error.textContent = x.message; }
  };
  const add = async () => {
    const done = await dialog('添加账号', [
      h('p', { className: 'soft' }, '每个账号都能读写全部文件。'),
      field('用户名', { name: 'username', required: true, autocomplete: 'off', autocapitalize: 'off' }),
      field('密码', { name: 'password', type: 'password', required: true, minLength: 8, autocomplete: 'new-password' }),
      check('管理员（可以管理账号）', { name: 'admin' })], [['添加', 'ok']],
    (_, f) => api('POST', '/api/users', { name: f.username.value, password: f.password.value, admin: f.admin.checked }));
    if (done) attempt(show);
  };
  const del = async (u) => {
    if (await dialog(`删除账号「${u.name}」？`, h('p', {}, '文件不受影响，该账号会立即退出登录。'), [['删除', 'yes', 'bad']]))
      attempt(async () => { await api('DELETE', '/api/users' + query({ id: u.id })); await show(); });
  };
  const edit = async (u, title, text, button, body) => {
    if (await dialog(title, h('p', {}, text), [button]))
      attempt(async () => { await api('POST', '/api/users/edit', { id: u.id, ...body }); await show(); });
  };
  const others = (u) => [
    h('button', { onclick: () => (u.admin
      ? edit(u, `取消「${u.name}」的管理员？`, '该账号仍能读写全部文件，但不能再管理账号。', ['取消管理员', 'yes'], { admin: false })
      : edit(u, `把「${u.name}」设为管理员？`, '管理员可以添加、修改和删除账号，包括你的账号。', ['设为管理员', 'yes'], { admin: true })) },
    u.admin ? '取消管理员' : '设为管理员'),
    u.totp && h('button', { onclick: () => edit(u, `关闭「${u.name}」的两步验证？`, '对方手机丢失时使用。之后只凭密码就能登录，该账号会立即退出登录。', ['关闭两步验证', 'yes', 'bad'], { totp_off: true }) }, '关闭两步验证'),
    h('button', { className: 'bad', onclick: () => del(u) }, '删除')];
  const info = h('p');
  const again = h('button', { onclick: () => attempt(async () => { await api('POST', '/api/rescan'); again.disabled = true; setTimeout(watch, 500); }) }, '立即检查');
  const showIndex = (s) => {
    info.textContent = `${s.files.toLocaleString()} 个文件，${s.dirs.toLocaleString()} 个文件夹。`
      + (s.scanning ? `正在检查：${s.at ?? '…'}` : s.last_scan ? `上次检查：${date(s.last_scan)}，用时 ${(s.last_scan_ms / 1000).toFixed(1)} 秒，更新了 ${s.last_read} 个文件夹。` : '')
      + (s.errors > 0 ? `有 ${s.errors} 个文件夹读取失败，详见日志。` : '');
    again.disabled = s.scanning;
    if (s.scanning) setTimeout(watch, 1500);
  };
  const watch = () => info.isConnected && attempt(async () => showIndex(await api('GET', '/api/status')));
  return () => {
    document.title = '设置';
    frame(h('h1', {}, '设置'),
      h('h2', {}, '搜索索引'), info, again,
      h('h2', {}, '我的账号'),
      h('ul', { className: 'cards' },
        h('li', {}, h('div', {}, user.name, h('small', {}, user.admin ? '管理员' : '普通账号')),
          h('button', { onclick: () => attempt(changeName) }, '修改用户名'),
          h('button', { onclick: () => attempt(async () => { await api('POST', '/api/logout'); login(); }) }, '退出登录')),
        h('li', {}, h('div', {}, '两步验证', h('small', {}, user.totp ? '已开启，登录时需要验证码' : '未开启')),
          user.totp ? h('button', { onclick: () => attempt(disable2fa) }, '关闭') : h('button', { className: 'main', onclick: () => attempt(enable2fa) }, '开启'))),
      user.admin && [h('h2', {}, '其他账号'),
        list.length > 1 ? h('ul', { className: 'cards' }, list.filter((u) => u.id !== user.id).map((u) => h('li', {},
          h('div', {}, u.name, h('small', {}, [u.admin ? '管理员' : '普通账号', u.totp && '已开启两步验证'].filter(Boolean).join(' · '))), others(u))))
          : h('p', { className: 'soft' }, '只有你一个账号。不能删除正在使用的账号；想换名字，直接修改用户名即可。'),
        h('p', {}, h('button', { onclick: add }, '添加账号'))],
      guard && [h('h2', {}, '登录保护'),
        h('p', {}, guard.tries ? `同一个 IP 累计输错 ${guard.tries} 次会被封禁 ${guard.hours} 小时，一小时没有输错则重新计数。已登录的设备不受影响。` : 'IP 封禁已关闭（FB_BAN_TRIES=0）。'),
        h('p', {}, `你当前的 IP：${guard.me}`, guard.private && '（内网地址，不会被封禁）'),
        guard.private && h('p', { className: 'soft' }, '如果你现在是从外网访问，说明反向代理没有把真实 IP 传过来，封禁不会生效。请让它转发 X-Forwarded-For。'),
        guard.untrusted_proxy && h('p', { className: 'error' }, `请求经过了一个不受信任的反向代理。如果 ${guard.me} 是你的反代，请把它加入 FB_TRUSTED_PROXIES，否则别人输错密码会把它封掉。`),
        guard.bans.length ? h('ul', { className: 'cards' }, guard.bans.map((b) => h('li', {},
          h('div', {}, b.ip, h('small', {}, `${date(b.created)} 封禁，${date(b.until)} 自动解除`)),
          h('button', { onclick: () => attempt(async () => { await api('DELETE', '/api/bans' + query({ ip: b.ip })); toast(`已解除 ${b.ip}`); await show(); }) }, '解除封禁'))))
          : h('p', { className: 'soft' }, '目前没有被封禁的 IP。')],
      h('h2', {}, '修改密码'),
      h('form', { className: 'form narrow', onsubmit: change },
        h('input', { hidden: true, autocomplete: 'username', value: user.name }),
        secretField(),
        field('新密码（至少 8 位）', { name: 'fresh', type: 'password', required: true, minLength: 8, autocomplete: 'new-password' }),
        error, h('div', {}, h('button', {}, '修改密码'))));
    showIndex(st);
  };
}

// ---- 入口 ----
let visit = 0;
/** 读取地址对应的页面并显示。等数据时用户又去了别处，就不能再画出来。 */
async function show() {
  const mine = ++visit;
  const page = share ? '' : location.hash.slice(1);
  const load = page.startsWith('!search/') ? () => search(decodeURIComponent(page.slice(8))) : { '!shares': shares, '!settings': settings }[page] ?? files;
  try {
    const paint = await load();
    if (mine === visit) paint();
  } catch (e) {
    if (mine === visit) throw e;
  }
}
async function go() {
  $('.bar')?.remove();
  try {
    await show();
  } catch (e) {
    if (e.status === 401) return login();
    frame(h('div', { className: 'empty' }, h('p', {}, e.message), !(share && e.status === 404 && here() === '/') && h('a', { href: '#/' }, h('button', {}, '回到根目录'))));
  }
}
/** 重新打开网页后，接着显示还没跑完的任务。 */
async function resume() {
  const all = await api('GET', '/api/jobs').catch(() => []);
  all.filter((j) => !j.finished && !watching.has(j.id)).forEach(track);
}
async function start() {
  if (share) return go();
  try {
    user = await api('GET', '/api/me');
    resume();
  } catch (e) {
    return e.status === 401 ? login() : app.replaceChildren(h('p', { className: 'empty' }, e.message));
  }
  go();
}
addEventListener('hashchange', () => { scrollTo(0, 0); go(); });
start();
