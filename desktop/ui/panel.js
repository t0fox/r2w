'use strict';
// Связь панели R2O с Windows. Навигация не зависит от обмена с движком.
const $ = (id) => document.getElementById(id);
const all = (selector) => [...document.querySelectorAll(selector)];
const root = document.documentElement;
const invoke = (name, args) => window.__TAURI__.core.invoke(name, args);
const put = (id, text) => {
  const node = typeof id === 'string' ? $(id) : id;
  if (node.textContent !== String(text)) node.textContent = text;
};
function attribute(node, key, value) {
  if (node.getAttribute(key) !== String(value)) node.setAttribute(key, value);
}
function el(tag, cls = '', text) {
  const n = document.createElement(tag);
  n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  svg.setAttribute('class', 'nav-icon');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('viewBox', '0 0 24 24');
  use.setAttribute('href', '#i-' + name);
  svg.append(use);
  return svg;
}
function link(target, cls, text) {
  const a = el('a', cls, text);
  a.href = '#' + target;
  return a;
}
function row(title, value) {
  const r = el('div', 'pair');
  r.append(el('span', '', title), el('strong', '', value));
  return r;
}
function rows(id, values) {
  const node = typeof id === 'string' ? $(id) : id;
  if (node.childElementCount !== values.length) node.replaceChildren(...values.map((a) => row(...a)));
  else
    values.forEach(([title, value], i) => {
      const pair = node.children[i];
      put(pair.firstElementChild, title);
      put(pair.lastElementChild, value);
    });
}
const fmt = new Intl.NumberFormat('ru-RU');
const num = (n) => (n == null ? '—' : fmt.format(Math.round(n)));
const ms = (n) => (n == null ? '—' : num(n) + ' мс');
const pct = (n) => (n == null ? '—' : n.toFixed(1) + ' %');
const mb = (n) => (!n ? '—' : (n / 1048576).toFixed(1) + ' МиБ');
const time = (t) => new Date(t * 1000).toLocaleTimeString('ru-RU');
const protocol = (t) =>
  t.shape === 5 ? 'Голос' : t.transport === 17 ? 'QUIC' : t.shape === 7 ? 'HTTP' : 'TLS';
const ip = (t) => (t.endpoint.startsWith('[') ? 'IPv6' : 'IPv4');
const family = (r) => r.domain || r.target.host;
const evidence = (r) =>
  r.target?.shape === 5
    ? 'Двусторонний RTP'
    : r.evidence === 'Application'
      ? 'Полный HTTP'
      : 'Ответ протокола';
const stages = {
  closed: 'Соединение закрыто',
  cancelled: 'Клиент прервал запрос',
  invalid: 'Неполный или неверный ответ',
  http_error: 'HTTP вне диапазона 200–399',
  reset: 'Сброс TCP',
  alert: 'Отказ TLS',
  pending: 'Ожидание ответа',
  ACK: 'Получен ACK',
  protocol: 'Ответ протокола',
  application: 'Полный HTTP',
  timeout: 'Тайм-аут',
};
const desc = {
  Direct: 'Прямое соединение',
  Middle: 'Разделение по середине SNI',
  Reverse: 'Обратный порядок',
  Header: 'Разделение заголовка',
  QuicSplit: 'Разделение QUIC',
  VoiceBinding: 'STUN перед IP Discovery',
};
const reduce = matchMedia('(prefers-reduced-motion: reduce)');
const motion = () => !reduce.matches && !root.classList.contains('still') && !document.hidden;
const fx = window.R2oPanelMotion;
const saves = (key, val) => localStorage.setItem(key, JSON.stringify(val));
function read(key, fallback) {
  try {
    return JSON.parse(localStorage.getItem(key)) ?? fallback;
  } catch {
    return fallback;
  }
}
let state,
  service = {},
  stats = {},
  ready = false,
  blocked = true,
  screen = 'now',
  registry = [],
  selected = 'plans';
let busy = false,
  toastTimer,
  navTween,
  screenTween,
  pollTimer;
function toast(text) {
  put('toast', text);
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($('toast').hidden = true), 4300);
}
function ask(title, note, yes, accept) {
  const dlg = $('ask');
  put('question', title);
  put('warning', note);
  put('yes', yes);
  dlg.returnValue = '';
  dlg.onclose = () => {
    if (dlg.returnValue === 'yes') accept();
  };
  dlg.showModal();
}
async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Скопировано');
  } catch {
    toast(text);
  }
}
function settings() {
  const light = !!read('light', false),
    compact = read('compact', false);
  root.classList.toggle('light', light);
  root.classList.toggle('compact', compact);
  root.classList.toggle('still', !read('motion', true));
  $('light').checked = light;
  $('motion').checked = read('motion', true);
  $('compact').checked = compact;
  put($('theme').lastElementChild, light ? 'Тёмная тема' : 'Светлая тема');
  $('fold').setAttribute('aria-label', compact ? 'Развернуть меню' : 'Свернуть меню');
  if (!motion()) {
    fx.reset();
    navTween?.progress(1);
    screenTween?.progress(1);
  }
}
function setMode(key, val) {
  saves(key, val);
  if (key === 'light' && motion() && document.startViewTransition) document.startViewTransition(settings);
  else settings();
}
settings();
$('fold').onclick = () => setMode('compact', !$('compact').checked);
$('theme').onclick = () => setMode('light', !$('light').checked);
for (const k of ['light', 'compact', 'motion']) $(k).onchange = () => setMode(k, $(k).checked);
reduce.addEventListener('change', settings);
const nav = all('.index a[data-nav]'),
  screens = all('[data-screen]');
// Адаптация showScreen и animateScreen из R2O. Индикатор перемещается внутри панели навигации.
function show(id, first = false) {
  const next = $(id),
    item = nav.find((a) => a.dataset.nav === id);
  if (!item || !next) return;
  navTween?.progress(1);
  screenTween?.progress(1);
  const old = nav.find((a) => a.hasAttribute('aria-current'));
  const box = old.getBoundingClientRect();
  if (screen === 'live' && id !== 'live') frozen = null;
  screen = id;
  screens.forEach((n) => (n.hidden = n !== next));
  old.removeAttribute('aria-current');
  item.setAttribute('aria-current', 'page');
  put('screen-kicker', next.dataset.kicker);
  put('screen-title', next.dataset.title);
  window.scrollTo(0, 0);
  if (state) renderPage();
  if (!first && old !== item) {
    if (id === 'boxes' && revision !== service.catalog_revision) request();
    else if (['live', 'logs', 'diagnostics', 'telegram'].includes(id)) request('monitor');
    else if (id === 'now' && !state?.resources) request('overview');
  }
  if (!motion() || (!first && old === item)) return;
  fx.enter(next);
  const dest = item.getBoundingClientRect();
  item.setAttribute('data-nav-motion', '');
  navTween = gsap.fromTo(
    item,
    { '--motion-y': box.top - dest.top + 'px' },
    {
      '--motion-y': '0px',
      duration: 0.4,
      ease: 'power3.out',
      onComplete: () => item.removeAttribute('data-nav-motion'),
    },
  );
  const parts = [
    ...next.querySelectorAll(
      ':scope > .screen-head,:scope > .card,:scope > .status-panel,.shortcuts > a,.quick > a,.overview-grid > .card,.release-hero,.release-card,.auto-card,.context-bar',
    ),
  ];
  screenTween = gsap
    .timeline({ defaults: { ease: 'power3.out', clearProps: 'transform,opacity,visibility' } })
    .fromTo(next, { opacity: 0.55, y: 4 }, { opacity: 1, y: 0, duration: 0.23 }, 0);
  if (parts.length)
    screenTween.fromTo(
      parts,
      { opacity: 0, y: 13 },
      { opacity: 1, y: 0, duration: 0.43, stagger: { amount: 0.17 } },
      0,
    );
}
function jump(id) {
  if (id.startsWith('experience-')) {
    selectTab(id.slice(11));
    id = 'recipes-heading';
  }
  if (id === 'recipes-heading') $('discovery-recipes').open = true;
  const node = $(id);
  if (!node) return;
  node.scrollIntoView({ block: 'start', behavior: motion() ? 'smooth' : 'instant' });
  if (motion()) gsap.fromTo(node, { opacity: 0.35 }, { opacity: 1, duration: 0.5, clearProps: 'opacity' });
}
document.addEventListener('click', (e) => {
  const a = e.target.closest('a[href^="#"]');
  if (!a) return;
  const id = a.hash.slice(1);
  if (id === 'app') return;
  e.preventDefault();
  if (a.dataset.memoryProcess != null) $('process').value = a.dataset.memoryProcess || 'total';
  if ($(id)?.dataset.screen) show(id);
  else {
    if (screen !== 'boxes') show('boxes');
    jump(id);
  }
  if (a.dataset.memoryProcess != null) $('chart').closest('section').scrollIntoView({ block: 'center' });
});
function detailsMotion(e) {
  const node = e.target;
  if (!node.open || node.tagName !== 'DETAILS' || !motion()) return;
  const parts = [...node.children].slice(1, 9);
  if (parts.length)
    gsap.fromTo(
      parts,
      { y: -6, opacity: 0 },
      {
        y: 0,
        opacity: 1,
        stagger: 0.018,
        duration: 0.29,
        ease: 'power2.out',
        clearProps: 'opacity,transform',
      },
    );
}
document.addEventListener('toggle', detailsMotion, true);
function count(node, n, format = num) {
  put(node, format(n));
}
const categories = [
  ['families-title', 'families', 'Семейства'],
  ['boxes-list-title', 'boxes', 'Коробки'],
  ['experience-plans', 'controller', 'Планы'],
  ['experience-bindings', 'datapath', 'Привязки'],
];
const components = [
  ['svc', 'Служба', 'datapath'],
  ['ui', 'Интерфейс', 'panel'],
  ['web', 'WebView2', 'controller'],
];
const metrics = [
  ['packets', 'Пакеты'],
  ['applied', 'Применено'],
  ['cached', 'Из каталога'],
  ['protocol', 'Ответы'],
  ['application', 'Полный HTTP'],
  ['last_ms', 'Отклик'],
];
const services = [
  ['telegram', 'telegram', 'Telegram'],
  ['voice', 'voice', 'Discord Voice'],
  ['protector', 'shield', 'Meta Protector'],
];
const rtcStages = ['Ожидание RTC', 'Запрос TLS', 'Ответ TLS', 'Сброс TCP', 'Отказ TLS', 'Тайм-аут TLS', 'Сервер закрыл TCP', 'Клиент прервал запрос'];
const voiceTitle = (m) => (m.voice_stage ? voiceStages[m.voice_stage] : rtcStages[m.rtc_stage || 0]);
const voiceStages = ['Ожидание RTC', 'Запрос отправлен', 'UDP подключён', 'Обмен RTP', 'Нет ответа', 'RTP не подтверждён', 'Нет активности'];
const products = ['Facebook', 'Instagram', 'WhatsApp', 'Messenger', 'Threads', 'Quest', 'FB CDN'];
function setup() {
  products.forEach((name, i) => {
    const row = el('label', 'setting product');
    const mark = el('span', 'meta-icon');
    if (i === 6) mark.append(icon('datapath'));
    else mark.append(el('span', 'meta-mark meta-mark-' + name.toLowerCase()));
    const copy = el('span');
    const detail = el('small');
    detail.id = 'product-result-' + i;
    copy.append(el('strong', '', name), detail);
    const input = el('input');
    input.type = 'checkbox';
    input.id = 'product-' + i;
    input.setAttribute('role', 'switch');
    input.onchange = () => request({ meta_product: [i, input.checked] });
    row.append(mark, copy, input);
    $('products').append(row);
  });
  for (const [id, glyph, label] of categories) {
    const a = link(id, 'shortcut');
    a.append(icon(glyph), el('span', '', label), el('b', '', '—'), icon('arrow'));
    $('shortcuts').append(a);
  }
  for (const [id, glyph, label] of services) {
    const a = link(id, 'service-card');
    const copy = el('div');
    copy.append(el('strong', '', label), el('small'));
    a.append(icon(glyph), copy, el('span', 'lamp'));
    $('overview-services').append(a);
  }
  for (const [key, label] of metrics) {
    const a = link(key === 'cached' ? 'boxes' : 'diagnostics', 'metric-card');
    const v = el('strong', 'metric-value', '—');
    v.id = 'metric-' + key;
    a.append(el('span', 'metric-label', label), v);
    $('overview-metrics').append(a);
  }
  for (let i = 0; i < 24; i++) {
    const slot = el('span', 'discovery-slot');
    slot.append(el('span', 'discovery-slot-fill'));
    $('discovery-slots').append(slot);
  }
  for (const [key, label, glyph] of components) {
    const li = el('li', 'memory-component'),
      a = link('diagnostics', 'memory-component-link');
    a.dataset.memoryProcess = key;
    li.dataset.memory = glyph;
    const mark = el('span', 'memory-component-icon');
    mark.append(icon(glyph));
    const track = el('span', 'memory-track');
    track.append(el('span', 'memory-fill'));
    a.append(
      mark,
      el('span', 'memory-component-name', label),
      el('small', 'mem-cpu'),
      el('span', 'memory-component-value'),
      track,
    );
    li.append(a);
    $('memory-components').append(li);
    const segment = el('span', 'memory-segment');
    segment.dataset.memory = glyph;
    $('memory-stack').append(segment);
  }
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 420 140');
  svg.setAttribute('preserveAspectRatio', 'none');
  for (let i = 0; i < 19; i++) {
    const path = document.createElementNS(svg.namespaceURI, 'path');
    path.setAttribute(
      'd',
      'M-10 ' +
        (85 + i * 3) +
        ' C115 ' +
        (200 - i * 3) +
        ' 155 ' +
        (20 + i * 8) +
        ' 232 ' +
        (87 + i * 1.6) +
        ' S325 ' +
        (5 + i * 6) +
        ' 440 ' +
        (55 + i * 5),
    );
    path.setAttribute('fill', 'none');
    path.setAttribute('stroke', i < 10 ? 'var(--acc)' : 'var(--amber)');
    path.setAttribute('opacity', 0.15 + (i % 3) * 0.065);
    svg.append(path);
    if (i % 5 === 1) {
      const trail = path.cloneNode();
      trail.setAttribute('class', 'tracer');
      trail.style.animationDelay = -i * 0.59 + 's';
      svg.append(trail);
    }
  }
  document.querySelector('.wave').append(svg);
}
setup();
function resources() {
  const web = state.resources?.web || {};
  const data = [
    ready ? { memory: service.memory, cpu: state.resources?.svc } : {},
    { memory: state.memory, cpu: state.resources?.gui },
    web,
  ];
  const memory = data.reduce((sum, p) => sum + (p.memory || 0), 0);
  const cpuPartial =
    (service.running && data[0].cpu == null) ||
    data[1].cpu == null ||
    web.cpu == null ||
    web.counted !== web.count;
  const cpu = data.some((p) => p.cpu != null)
    ? Math.min(
        100,
        data.reduce((sum, p) => sum + (p.cpu || 0), 0),
      )
    : null;
  return { data, memory, cpu, cpuPartial, partial: web.read !== web.count || !web.memory };
}
function memoryPanel() {
  const { data, memory, cpu, cpuPartial, partial } = resources();
  const panel = $('memory-components');
  const key = [partial, cpuPartial, ...data.flatMap(v => [v.cpu, v.memory, v.count, v.read])].join('/');
  if (key === panel._key) return;
  panel._key = key;
  let offset = 0;
  count($('memory-total-value'), memory, mb);
  put('memory-note', partial ? 'Доступные рабочие наборы' : 'С учётом WebView2');
  put('discovery-cpu-core', pct(data[0].cpu));
  put('discovery-cpu-value', (cpuPartial && cpu != null ? '≥ ' : '') + pct(cpu));
  $('discovery-cpu').title =
    'Служба, интерфейс и дочерние процессы WebView2 за один интервал' +
    (cpuPartial ? ' · неполный замер' : '');
  $('discovery-cpu-fill').style.transform = 'scaleX(' + (cpu || 0) / 100 + ')';
  data.forEach((v, i) => {
    const li = $('memory-components').children[i],
      bar = $('memory-stack').children[i];
    const share = memory ? (v.memory || 0) / memory : 0;
    li.dataset.state = v.memory ? 'running' : 'unknown';
    put(li.querySelector('.mem-cpu'), 'CPU ' + pct(v.cpu));
    count(li.querySelector('.memory-component-value'), v.memory, mb);
    li.style.setProperty('--memory-share', share);
    bar.style.setProperty('--memory-share', share);
    bar.style.setProperty('--memory-offset', offset * 100 + '%');
    offset += share;
    if (i === 2) li.title = 'Измерено процессов WebView2 · ' + num(v.read) + ' / ' + num(v.count);
  });
}
function grouped(rows, fn) {
  const map = new Map();
  for (const r of rows) {
    const key = fn(r);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(r);
  }
  return map;
}
const planKey = (r) => r.box + ' · ' + r.recipe;
const resultNote = (r) =>
  [protocol(r), r.recipe, r.warm ? 'Из каталога' : 'Первый замер', ms(r.ms)].join(' · ');
function flowCard(r) {
  const node = el('div', 'live-item');
  const title = el('div', 'live-title');
  title.append(el('strong'), el('span'));
  const steps = el('div', 'progress-track');
  for (let i = 0; i < 4; i++) steps.append(el('span'));
  node.append(title, el('small'), steps);
  updateFlow(node, r);
  return node;
}
function updateFlow(node, r) {
  if (node.dataset.stage !== r.stage) node.dataset.stage = r.stage;
  put(node.firstElementChild.firstElementChild, r.host);
  put(node.firstElementChild.lastElementChild, stages[r.stage]);
  put(node.children[1], r.endpoint + ' · ' + (r.warm ? 'Из каталога' : 'Новый замер'));
  const labels = [
    protocol(r),
    r.recipe,
    r.transport === 17 ? 'QUIC' : r.stage === 'ACK' ? 'ACK' : 'Ответ',
    ms(r.ms),
  ];
  labels.forEach((value, i) => {
    const step = node.lastElementChild.children[i];
    let cls = '';
    if (i < 2 || ['application', 'protocol'].includes(r.stage) || (i === 2 && r.acked)) cls = 'done';
    else if (['timeout', 'reset', 'alert', 'closed', 'cancelled', 'invalid', 'http_error'].includes(r.stage)) cls = 'lost';
    else if (i === 2 || r.stage === 'ACK') cls = 'waiting';
    if (step.className !== cls) step.className = cls;
    put(step, value);
  });
}
function searches() {
  const root = $('searches'),
    current = service.activity?.[0],
    recent = service.outcomes?.[0];
  const r = ready && service.enabled && (current || recent);
  put(
    'workload-meta',
    !ready ? '—' : current ? num(stats.active) + ' в работе' : r ? 'Все результаты' : 'Все поиски',
  );
  let node = root.firstElementChild;
  if (r) {
    if (!node?.classList.contains('live-item')) root.replaceChildren(flowCard(r));
    else updateFlow(node, r);
  } else {
    if (!node?.classList.contains('waiting-search')) {
      node = el('div', 'waiting-search');
      node.append(icon('search'), el('span'));
      root.replaceChildren(node);
    }
    put(
      node.lastElementChild,
      !ready
        ? 'Нет данных службы'
        : service.enabled
          ? 'Ожидаем подключения приложений'
          : 'После включения здесь появятся активные замеры.',
    );
  }
}
let frozen = null;
const currentSnapshot = () => frozen && ready && service.enabled &&
  frozen.network === service.network && frozen.network_epoch === service.network_epoch;
function livePage() {
  if (!currentSnapshot()) frozen = null;
  const data = frozen || service;
  const counters = data.stats || {};
  put('search-ranked',ready ? num(counters.ranked || 0) : '—');
  put('search-fallbacks',ready ? num(counters.fallbacks || 0) : '—');
  put('search-checks',ready ? num(counters.started || 0) + (counters.pending_checks ? ' · ' + counters.pending_checks + ' в работе' : '') : '—');
  put('search-tls',ready ? num(counters.probe_ok || 0) : '—');
  $('freeze').disabled = !service.enabled;
  $('freeze').setAttribute('aria-pressed', !!frozen);
  put('freeze', frozen ? 'Продолжить показ' : 'Пауза отображения');
  const q = $('search-live').value.toLowerCase().trim(),
    mode = $('search-type').value;
  const match = (r) =>
    (!mode || r.warm === (mode === 'warm')) &&
    [r.host, r.endpoint, r.recipe, stages[r.stage]].join(' ').toLowerCase().includes(q);
  const items = (data.activity || []).filter(match);
  put(
    'live-total',
    ready ? 'Показано ' + items.length + ' из ' + num(data.stats.active) + (frozen ? ' · Пауза' : '') : '—',
  );
  const draw = (id, records, note) => {
    const parent = $(id),
      key = JSON.stringify(records) + note + ready;
    if (parent._key === key) return;
    parent._key = key;
    const before = new Map([...parent.children].map((n) => [n.dataset.id, n]));
    const nodes = records.map((r) => {
      const id = String(r.id),
        prior = before.get(id);
      if (prior && prior.dataset.stage === r.stage && prior.dataset.host === r.host) {
        updateFlow(prior.firstElementChild.firstElementChild, r);
        return prior;
      }
      const node = el('details', 'flow-detail');
      node.dataset.id = id;
      node.dataset.host = r.host;
      node.dataset.stage = r.stage;
      const title = el('summary');
      title.append(flowCard(r));
      node.append(title);
      node.append(
        row('Замер', '#' + id + ' · ' + time(r.at)),
        row('Попытка', num(r.attempt)),
        row('Данные подтверждены ACK', r.transport === 17 ? 'Не применяется' : r.acked ? 'Да' : 'Нет'),
        row('План', desc[r.recipe]),
        planSpec(r.recipe),
      );
      return node;
    });
    if (!nodes.length) list(id, [], note);
    else {
      [...parent.children].forEach((n) => {
        if (!nodes.includes(n)) n.remove();
      });
      nodes.forEach((node, i) => {
        if (parent.children[i] !== node) {
          parent.insertBefore(node, parent.children[i] || null);
        }
      });
    }
  };
  draw(
    'active-flows',
    items,
    service.enabled
      ? q || mode
        ? 'Нет совпадений'
        : 'Ожидание нового подключения'
      : 'Включите обработку трафика.',
  );
  draw('completed-flows', (data.outcomes || []).filter(match), 'Завершённых замеров нет.');
}
$('search-live').oninput = $('search-type').onchange = livePage;
$('freeze').onclick = () => {
  frozen = frozen ? null : service;
  if (frozen) livePage();
  else request('monitor');
};
function overview() {
  const s = service,
    m = stats;
  const active = ready ? m.active : null;
  const title = blocked
    ? state.portable
      ? 'Ошибка запуска'
      : 'Нет связи со службой'
    : state.portable && !s.running
      ? 'Готово к запуску'
      : !s.running
        ? 'Служба остановлена'
        : !s.enabled
          ? s.desired
            ? 'Ошибка запуска'
            : 'Выключено'
          : !s.network
            ? 'Ожидание сети'
            : 'Обработка включена';
  put('now-title', title);
  put(
    'now-lede',
    blocked
      ? help[state.connection] || help.unavailable
      : !s.running
        ? state.portable
          ? 'При включении Windows запросит разрешение.'
          : 'Нажмите «Включить» для запуска службы.'
        : !s.enabled
          ? s.desired
            ? 'Подробности в диагностике.'
            : 'Трафик проходит без обработки R2W.'
          : !s.network
            ? 'Подбор продолжится после подключения.'
            : 'Discovery следит за подключениями.',
  );
  attribute($('status-panel'), 'data-tone', blocked || (s.error && ready) ? 'bad' : s.enabled ? 'ok' : 'idle');
  const total = s.capacity || 0;
  const slotText = num(active) + (total ? ' / ' + num(total) : '');
  put('discovery-capacity-status', slotText);
  const slots = $('discovery-slots');
  attribute(slots, 'aria-label', 'Активные замеры · ' + slotText);
  const occupied = active > 0 && total ? Math.ceil((24 * active) / total) : 0;
  if (slots._occupied !== occupied) {
    [...slots.children].forEach((e, i) => {
      if (slots._occupied == null || (i < occupied) !== (i < slots._occupied))
        e.style.setProperty('--slot-fill', i < occupied ? 1 : 0);
    });
    slots._occupied = occupied;
  }
  put('discovery-cpu-reserve', ms(m.cold_ms) + ' / ' + ms(m.warm_ms));
  for (const [key] of metrics) count($('metric-' + key), ready ? m[key] : null, key === 'last_ms' ? ms : num);
  memoryPanel();
  const values = totals.values;
  [...$('shortcuts').children].forEach((a, i) => count(a.querySelector('b'), ready ? values[i] : null));
  const tg = tgReady(), connected = tg && s.telegram_activity?.confirmed > 0;
  const names = [
    connected ? 'Подключён' : tg ? 'Порт 11443' : s.telegram ? 'Ожидание' : 'Выключен',
    s.enabled ? voiceTitle(m) : 'Ожидание',
    s.meta_enabled ? (s.enabled ? 'Проверено · ' + num(verified()) : 'Ожидание') : 'Выключен',
  ];
  [...$('overview-services').children].forEach((a, i) => {
    put(a.querySelector('small'), ready ? names[i] : 'Нет данных');
    attribute(a.querySelector('.lamp'), 'data-tone', ready &&
      [connected, s.enabled && m.voice_stage === 3, s.enabled && s.meta_enabled && verified() > 0][i]
        ? 'ok'
        : 'idle');
  });
  searches();
  rows('overview-catalog', [
    ['Доменов', ready ? num(totals.domains) : '—'],
    ['Текущая сеть', ready ? num(totals.here) : '—'],
    ['Отклик', ms(m.last_ms)],
  ]);
  put('ip-count', ready ? num(totals.ips.size) : '—');
  put('ips', totals.labels);
  put('meta-summary', ready ? names[2] : '—');
  rows('meta-mini', metaRows());
}

// Раскрываем только выбранную ветвь. Сохраняем открытые карточки между запросами.
function fold(key, title, subtitle, meta, glyph, body) {
  const n = el('details', 'box-card disclosure');
  n.dataset.key = key;
  const summary = el('summary', 'box-head'),
    copy = el('div');
  copy.append(el('strong', '', title), el('small', '', subtitle));
  summary.append(icon(glyph), copy, el('span', 'mono', meta), icon('chevron'));
  n.append(summary);
  const fill = () => {
    if (n.open && n.children.length === 1) {
      const block = el('div', 'box-content');
      body(block);
      n.append(block);
    }
  };
  n.addEventListener('toggle', fill);
  if (openKeys.has(key)) {
    n.open = true;
    fill();
  }
  return n;
}
let openKeys = new Set(),
  lastCatalog = '',
  experience = null;
const tabs = ['plans', 'history', 'bindings'];
function selectTab(name) {
  if (!tabs.includes(name)) return;
  selected = name;
  for (const key of tabs) {
    const is = key === name,
      b = $('experience-tab-' + key);
    b.setAttribute('aria-selected', is);
    b.tabIndex = is ? 0 : -1;
    $('experience-panel-' + key).hidden = !is;
  }
  renderExperience();
  const panel = $('experience-panel-' + name);
  if (motion())
    gsap.fromTo(
      panel,
      { opacity: 0, y: 6 },
      { opacity: 1, y: 0, duration: 0.32, clearProps: 'opacity,transform' },
    );
}
tabs.forEach((key, i) => {
  const b = $('experience-tab-' + key);
  b.onclick = () => selectTab(key);
  b.onkeydown = (e) => {
    if (!['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
    e.preventDefault();
    selectTab(tabs[(i + (e.key === 'ArrowRight' ? 1 : 2)) % 3]);
    $('experience-tab-' + selected).focus();
  };
});
function binding(r) {
  const t = r.target,
    node = el('div', 'binding');
  const top = el('div', 'live-title');
  top.append(el('strong', '', t.host), el('span', '', evidence(r)));
  const endpoint = el('code', '', t.endpoint + ' · ' + protocol(t) + ' · ' + ms(r.ms));
  node.append(
    top,
    endpoint,
    el(
      'small',
      '',
      [
        t.network === service.network ? 'Текущая сеть' : 'Другая сеть',
        'Интерфейс ' + t.interface,
        ip(t),
        'Профиль ' + t.profile,
        t.prefix ? 'Префикс' : 'Целиком',
        r.recipe,
        new Date(r.at * 1000).toLocaleString('ru-RU'),
      ].join(' · '),
    ),
  );
  return node;
}
function planSpec(recipe) {
  const data = state.catalog?.plans?.find((x) => x.name === recipe);
  const node = el('pre', 'spec', data?.body || recipe);
  return node;
}
function renderExperience() {
  if (!experience) return;
  const id = 'experience-panel-' + selected;
  if ($(id).childElementCount) return;
  if (selected === 'history')
    list(id, experience.history.map(flowCard), 'Здесь появятся последние 80 исходов подбора для этой сети.');
  else list(id, experience.count ? [experience.view[selected]()] : [], experience.empty);
}
function list(id, nodes, label = 'Ожидаем первое подтверждение клиента.') {
  $(id).replaceChildren(
    ...(nodes.length ? nodes : [el('p', 'empty', ready ? label : 'Данные службы недоступны.')]),
  );
}
function catalog() {
  const q = $('filter').value.toLowerCase().trim(),
    scope = $('scope').value,
    transport = $('transport').value;
  const history = catalogHistory;
  const inScope = (t) =>
    (!scope || !t.network || t.network === service.network) && (!transport || protocol(t) === transport);
  const matches = (t, recipe, box = '') =>
    inScope(t) &&
    [t.host, t.endpoint, recipe, desc[recipe], box, protocol(t), ip(t)].join(' ').toLowerCase().includes(q);
  const key = JSON.stringify([q, scope, transport, snapshotNumber, service.network, ready]);
  put('reload-catalog', ready && service.catalog_revision !== revision ? 'Обновить •' : 'Обновить');
  if (key === lastCatalog) return;
  lastCatalog = key;
  openKeys = new Set(all('#boxes details[open][data-key]').map((n) => n.dataset.key));
  const rows = registry.filter((r) => matches(r.target, r.recipe, r.box));
  const groups = grouped(rows, family),
    boxes = grouped(rows, (r) => r.box),
    plans = grouped(rows, planKey);
  const counts = { family: groups.size, box: boxes.size, plan: plans.size, binding: rows.length };
  for (const [k, v] of Object.entries(counts)) put('catalog-' + k + '-count', ready ? num(v) : '—');
  put('catalog-status', ready ? 'WinDivert · до 7 суток' : 'Нет данных');
  put('filter-count', ready ? rows.length + ' из ' + registry.length : '—');
  put('families-meta', ready ? num(groups.size) : '—');
  $('filter-clear').hidden = !q;
  $('clear').disabled = !ready || (!registry.length && !ratings.length);
  const ranked = ratings.filter(r => matches(r.target, r.recipe));
  $('rankings').hidden = !ranked.length;
  put('rank-total', num(ranked.length));
  const now = Math.floor(Date.now()/1000);
  list('rank-list', ranked.map(r => {
    const age = Math.max(0, now - r.rejected_at);
    const paused = r.rejected_at && age <= 600;
    const label = paused ? 'Отказ TLS · ' + Math.ceil((600-age)/60) + ' мин'
      : num(r.successes) + ' подтв. · ' + ms(r.average_ms);
    const item = el('div', 'learn-item');
    const info = el('div');
    info.append(el('strong','',r.target.host),el('small','',r.target.endpoint + ' · ' + r.recipe));
    const badge = el('span', 'mono',label);
    if(paused) badge.dataset.paused = 'true';
    item.append(info,badge);
    return item;
  }), 'Нет истории');
  const empty = registry.length
    ? 'По заданным условиям ничего нет.'
    : 'Подтверждённые цели появятся после первых подключений.';
  list(
    'families-body',
    [...groups].map(([host, items]) =>
      fold(
        'family' + host,
        host,
        [...new Set(items.map((r) => protocol(r.target)))].join(' · '),
        'Целей · ' + items.length,
        'families',
        (body) => body.append(...items.map(binding)),
      ),
    ),
    empty,
  );
  const view = window.R2WCatalog(boxes, state.catalog?.plans || [], desc, service.network, openKeys);
  list('boxes-body', view.boxes, empty);
  const entries = history.filter((r) => matches(r, r.recipe));
  put('experience-count-history', ready ? entries.length : '—');
  experience = { view, history: entries, empty, count: rows.length };
  for (const key of tabs) $('experience-panel-' + key).replaceChildren();
  renderExperience();
  put('experience-count-plans', ready ? plans.size : '—');
  put('experience-count-bindings', ready ? rows.length : '—');
  $('recipes-list').hidden = false;
  put(
    'recipes-summary',
    ready
      ? 'Подтверждённые планы, исходы текущего сеанса и точные привязки к целям.'
      : 'Нет данных от службы.',
  );
  const supported = state.catalog?.plans || [];
  list(
    'library',
    supported.map((p) =>
      fold('spec' + p.name, p.name, desc[p.name], 'WinDivert', 'controller', (b) =>
        b.append(planSpec(p.name)),
      ),
    ),
  );
}
$('reload-catalog').onclick = () => request();
for (const id of ['scope', 'transport', 'filter']) $(id).oninput = catalog;
$('filter-clear').onclick = () => {
  $('filter').value = '';
  catalog();
  $('filter').focus();
};
$('clear').onclick = () =>
  ask(
    'Очистить подобранное?',
    'Будут удалены привязки всех сетей, предыдущие результаты и счётчики. Подбор начнётся заново.',
    'Очистить',
    () => request('clear'),
  );

const palette = $('command'),
  search = $('command-input');
let cursor = 0,
  options = [];
function highlight(i) {
  if (!options.length) return;
  cursor = (i + options.length) % options.length;
  [...$('command-list').children].forEach((n, j) => n.setAttribute('aria-selected', j === cursor));
  $('command-list').children[cursor]?.scrollIntoView({ block: 'nearest' });
  search.setAttribute('aria-activedescendant', 'option-' + cursor);
}
function commandList() {
  const q = search.value.toLowerCase().trim(),
    seen = new Set();
  options = [
    ...nav.map((a) => [a.dataset.nav, $(a.dataset.nav).dataset.title, $(a.dataset.nav).dataset.kicker]),
    ...categories.map(([id, , name]) => [id, name, 'Каталог']),
    ['experience-history', 'История', 'Подбор'],
    ...registry.map((r) => [
      'boxes',
      r.target.host,
      [r.target.endpoint, r.box, r.recipe].join(' · '),
      r.target.host,
    ]),
  ];
  options = options
    .filter(([, a, b]) => {
      const id = a + b;
      if (seen.has(id) || !id.toLowerCase().includes(q)) return false;
      seen.add(id);
      return true;
    })
    .slice(0, 60);
  $('command-empty').hidden = !!options.length;
  $('command-list').replaceChildren(
    ...options.map(([, title, desc], i) => {
      const li = el('li', 'command-item');
      li.id = 'option-' + i;
      li.setAttribute('role', 'option');
      const copy = el('span', 'command-item-copy');
      copy.append(el('strong', '', title), el('small', '', desc));
      li.append(icon('search'), copy, icon('arrow'));
      li.onclick = () => choose(i);
      li.onmouseenter = () => highlight(i);
      return li;
    }),
  );
  highlight(0);
}
function choose(i) {
  if (!options[i]) return;
  palette.close();
  const [id, , , host] = options[i];
  if (host) {
    $('filter').value = host;
    $('transport').value = '';
    $('scope').value = '';
  }
  if ($(id)?.dataset.screen) show(id);
  else {
    show('boxes');
    jump(id);
  }
  if (host) {
    const group = $('families-body').querySelector('details');
    if (group) group.open = true;
  }
}
function openSearch() {
  if (document.querySelector('dialog[open]')) return;
  palette.showModal();
  search.value = '';
  commandList();
  search.focus();
}
$('command-open').onclick = openSearch;
document.querySelector('.brand').onclick = openSearch;
search.oninput = commandList;
search.onkeydown = (e) => {
  if (e.key === 'Enter') choose(cursor);
  if (['ArrowDown', 'ArrowUp'].includes(e.key)) {
    e.preventDefault();
    highlight(cursor + (e.key === 'ArrowDown' ? 1 : -1));
  }
};
document.addEventListener('keydown', (e) => {
  if (e.ctrlKey && e.code === 'KeyK') {
    e.preventDefault();
    openSearch();
  }
  if (
    e.code === 'Slash' &&
    !e.ctrlKey &&
    !e.altKey &&
    !document.querySelector('dialog[open]') &&
    !e.target.matches('input,select,textarea')
  ) {
    e.preventDefault();
    if (screen === 'boxes') $('filter').focus();
    else openSearch();
  }
});
function verified() {
  return (service.protection || []).reduce((n, v) => n + v.verified, 0);
}
function metaRows() {
  return [
    ['Адреса с проверенным TLS', num(verified())],
    ['Ответы по сервисам Meta', num(stats.meta)],
    ['Восстановлено адресов', num(stats.meta_repaired)],
  ];
}
function route(id, names, active) {
  const box = $(id);
  box.classList.toggle('flowing', active);
  const key = names.join('/');
  if (box._key === key) return;
  box._key = key;
  box.replaceChildren(
    ...names.map(([glyph, label]) => {
      const node = el('div', 'hop');
      node.append(icon(glyph), el('span', '', label));
      return node;
    }),
  );
  if (motion() && box.getClientRects().length)
    gsap.from(box.children, {
      scale: 0.89,
      opacity: 0.2,
      stagger: 0.09,
      duration: 0.42,
      clearProps: 'transform,opacity',
    });
}
const tgReady = () => !!service.telegram_status?.startsWith('SOCKS5 ·');
function telegramPanel() {
  const s = service;
  $('telegram-cf').checked = !!s.telegram_cf;
  $('telegram-cf').disabled = !ready;
  $('telegram-on').checked = !!s.telegram;
  $('telegram-on').disabled = !ready;
  telegramDetails(s);
}
function protectorPanel() {
  const s = service;
  $('meta-on').checked = !!s.meta_enabled;
  $('meta-on').disabled = !ready;
  const active = ready && s.enabled && s.meta_enabled;
  $('meta-check').disabled = !active || (s.protection || []).some((v) => v.checking);
  products.forEach((_, i) => {
    const product = $('product-' + i),
      v = s.protection?.[i];
    product.checked = !(s.meta_disabled & (1 << i));
    product.disabled = !ready || !s.meta_enabled;
    put(
      'product-result-' + i,
      !product.checked || !s.meta_enabled
        ? 'Выключено'
        : !active
          ? 'Ожидание запуска'
          : v?.checking
            ? 'Проверка TLS…'
            : v?.verified
              ? 'Проверено ' + v.verified + ' из ' + v.seen
              : v?.failed
                ? 'Нет подтверждения'
                : 'В очереди',
    );
  });
  const sum = (field) => (s.protection || []).reduce((n, v) => n + (v[field] || 0), 0);
  rows('meta-details', [
    ...metaRows(),
    ['Ответы HTTP при ручной проверке', num(sum('http_replies'))],
    ['Из них HTTP 4xx и 5xx', num(sum('http_errors'))],
  ]);
}
function voicePanel() {
  const s = service;
  const m = stats,
    stage = s.enabled ? m.voice_stage || 0 : 0;
  put('voice-state', !ready ? 'Нет данных' : !s.enabled ? 'Обработка выключена' : voiceTitle(m));
  put('voice-latency', m.voice_ms != null ? 'Ответ за ' + ms(m.voice_ms) : '');
  route(
    'voice-flow',
    [
      ['panel', m.rtc_port ? 'TLS · ' + m.rtc_port : 'Клиент'],
      ['datapath', 'UDP'],
      ['voice', 'Голос'],
    ],
    stage === 1,
  );
  $('voice-flow').dataset.step = stage;
  put(
    'voice-guide',
    !s.enabled
      ? 'Включите обработку на странице обзора.'
      : [
          [
            'Пока нет запроса к голосовому серверу. Проверьте, доходит ли Discord до подключения RTC.',
            'Клиент начал установление TLS-соединения с голосовым сервером Discord.',
            'Голосовой сервер ответил на TLS. Ждём клиентский запрос IP Discovery или STUN.',
            'Сигнальное соединение сброшено до начала голосового обмена. При новом подключении R2W сменит план.',
            'Клиент получил отказ TLS. UDP-подключение ещё не началось.',
            'Голосовой сервер не ответил на TLS. При повторном подключении R2W попробует следующий план.',
            'Сервер закрыл соединение до ответа TLS.',
            'Клиент прервал запрос. Эта попытка не влияет на подбор.',
          ][m.rtc_stage || 0],
          'Ожидаем ответ голосового сервера на запрос этого клиента.',
          'Сервер ответил. Ждём последовательность голосовых пакетов в обе стороны.',
          'Обнаружен двусторонний обмен RTP. Содержимое аудио не анализируется.',
          'За пять секунд ответ не пришёл. При повторном запросе IP Discovery R2W попробует другой вариант подключения.',
          'UDP ответил, но за две минуты не было трёх последовательных обновлений RTP в обе стороны. Возможны тишина или выключенный микрофон.',
          'Обмен RTP ранее подтверждён. Последние две минуты новых медиапакетов не было.',
        ][stage],
  );
  rows('voice-details', [
    ['Сигнальный TLS · запросы / ответы', num(m.rtc_hello) + ' / ' + num(m.rtc_reply)],
    ['Запросы UDP', num(m.voice_requests)],
    ['Подготовка через STUN', num(m.voice_stun)],
    ['Смена варианта при повторе', num(m.voice_retries)],
    ['Ответы сервера', num(m.voice_replies)],
    ['Попытки без ответа', num(m.voice_timeouts)],
    ['RTP · входящие / исходящие', num(m.voice_in) + ' / ' + num(m.voice_out)],
    ['Подтверждённые сеансы', num(m.voice)],
    ['RTP в обе стороны за последние 2 с', num(m.voice_recent)],
  ]);
}
function telegramDetails(s) {
  const tg = tgReady(), a = s.telegram_activity || {}, connected = tg && a.confirmed > 0;
  put(
    'telegram-status',
    !ready
      ? 'Нет данных службы'
      : connected ? 'Подключён · получен ответ MTProto'
      : tg ? 'Локальный прокси · нет подтверждённых сеансов'
      : s.telegram_status || (s.telegram ? 'Ожидание запуска обработки' : 'Прокси выключен'),
  );
  $('copy-tg').disabled = !tg;
  route(
    'tg-flow',
    [
      ['panel', 'Telegram'],
      ['telegram', 'SOCKS5'],

      ['datapath', 'Сеть'],
    ],
    connected,
  );
  const checks = s.dc_checks || [];
  const waiting = checks.filter(c=>c.stage === 'pending').length;
  $('dc-check').disabled = !tg || !!waiting;
  put('dc-check', waiting ? 'Проверяем · ' + (10-waiting) + '/10' : 'Проверить DC1–DC5');
  rows('telegram-details', [
    ['Локальный порт', tg ? 'Открыт' : '—'],
    ['Активные сеансы · из них медиа', num(a.active || 0) + ' / ' + num(a.media || 0)],
    ['С ответом MTProto по WSS', num(a.confirmed || 0)],
    ['Прямой TCP · без проверки MTProto', num(a.tcp || 0)],
    ['Отправлено / получено', mb(a.sent || 0) + ' / ' + mb(a.received || 0)],
    ['Ошибки маршрутов · из них зависаний', num(a.failures || 0) + ' / ' + num(a.stalls || 0)],
    ['Последняя ошибка', a.last_error || '—'],
    ['Подтверждено MTProto', checks.length ? checks.filter(c=>c.stage==='ok').length + ' из 10' : 'Нет измерений'],
  ]);
  const table = $('dc-results');
  for(let i=1;i<=5;i++) {
    if (table.children.length < i) {
      const row = el('tr');
      row.append(el('th','','DC'+i),el('td'),el('td'));
      table.append(row);
    }
    for (const media of [false,true]) {
      const result = checks.find(c=>c.dc===i && c.media===media);
      const cell = table.children[i-1].children[media ? 2 : 1];
      const stage = result?.stage || 'none';
      if(cell.dataset.state !== stage)cell.dataset.state=stage;
      put(cell, stage === 'ok' ? ms(result.ms) : ({pending:'Проверяем…',invalid:'Не подтверждён',timeout:'Тайм-аут',unavailable:'Нет ответа'})[stage] || '—');
    }
  }
}
function updates() {
  if (state.portable) {
    put('update-state', 'R2W Portable');
    put('update-current', state.version);
    put('update-check', 'Копировать ссылку');
    $('update-check').onclick = () => copy('https://github.com/t0fox/r2w/releases/latest/download/R2W.exe');
    rows('release-details', [
      ['Файл', 'R2W.exe'],
      ['Версия', state.version],
      ['Канал', 'GitHub Releases'],
    ]);
    return;
  }
  const status = state.update || 'Обновления ещё не проверялись';
  put('update-state', status);
  put('update-current', state.version);
  $('update-auto').checked = state.updates;
  const checking = status.startsWith('Проверка');
  $('update-check').disabled = checking;
  $('updates-body').dataset.mode = checking ? 'loading' : 'idle';
  $('update-lamp').dataset.tone = checking ? 'live' : status.includes('недоступно') ? 'warn' : 'idle';
  rows('release-details', [
    ['Панель', state.version],
    [state.portable ? 'Движок' : 'Служба', service.version || '—'],
    ['Подпись', 'Ed25519'],
    ['Источник', 't0fox.github.io/r2w'],
  ]);
  const checks = read('checks', []);
  rows('checks', checks.length ? checks : [['Проверок пока нет', '—']]);
}
function events(id, limit = 160) {
  const q = id === 'events' ? $('query').value.toLowerCase() : '',
    kind = id === 'events' ? $('kind').value : '';
  const lines = [
    ...(service.log || []).map((t) => [Number(t.split(' ')[0]), 'system', t.slice(t.indexOf(' ')).trim()]),
    ...(service.outcomes || []).map((r) => [
      r.at,
      r.stage,
      [r.host, stages[r.stage], resultNote(r)].join(' · '),
    ]),
  ];
  const visible = lines
    .filter(([, k, text]) => (!kind || k === kind) && text.toLowerCase().includes(q))
    .sort((a, b) => b[0] - a[0])
    .slice(0, limit);
  rows(
    id,
    visible.length
      ? visible.map(([t, , v]) => [time(t), v])
      : [[ready ? 'Нет событий' : 'Нет данных службы', '—']],
  );
}
$('query').oninput = $('kind').onchange = () => events('events');

// История включается по желанию и содержит только время, число байтов и показания CPU.
let historyRows = read('memoryHistory', []),
  pin = null;
$('collect').checked = read('collect', false);
$('collect').onchange = () => saves('collect', $('collect').checked);
function recordMemory() {
  const now = Date.now();
  if (!$('collect').checked || now - (historyRows.at(-1)?.[0] || 0) < 15000) return;
  const { data, memory, cpu } = resources();
  historyRows = historyRows.filter((r) => r[0] >= now - 86400000).slice(-5759);
  historyRows.push([now, ...[{ memory, cpu }, ...data].flatMap((p) => [p.memory || null, p.cpu ?? null])]);
  saves('memoryHistory', historyRows);
}
let graphCache;
function graph() {
  const now = Date.now(),
    spanMs = Number($('range').value) * 3600000;
  const cpu = $('series').value === 'cpu',
    format = cpu ? pct : mb;
  const column = 1 + 2 * $('process').selectedIndex + Number(cpu);
  if (graphCache?.history === historyRows && graphCache.column === column &&
      graphCache.spanMs === spanMs && now >= graphCache.at && now <= graphCache.until) return;
  const points = historyRows.filter((r) => r[0] >= now - spanMs);
  graphCache = { history: historyRows, column, spanMs, at: now, until: points.length ? points[0][0] + spanMs : Infinity };
  const chart = $('chart'),
    input = $('cursor');
  $('purge').disabled = !historyRows.length;
  input.hidden = !points.length;
  if (!points.length) {
    input.oninput = null;
    put(chart, 'История за этот период пока пуста.');
    put('caption', '');
    return;
  }
  const index =
    pin === null
      ? points.length - 1
      : Math.max(
          0,
          points.findIndex((p) => p[0] === pin),
        );
  input.max = points.length - 1;
  input.value = index;

  const max = Math.max(1, ...points.map((r) => r[column] || 0));
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 640 116');
  svg.setAttribute('preserveAspectRatio', 'none');
  const start = points[0][0],
    span = points.at(-1)[0] - start;
  const x = (i) => (span ? 4 + ((points[i][0] - start) * 632) / span : 320);
  const y = (i) => 108 - (99 * (points[i][column] || 0)) / max;
  const line = document.createElementNS(svg.namespaceURI, 'path');
  line.setAttribute(
    'd',
    points
      .map((p, i) =>
        p[column] == null
          ? ''
          : (!i || points[i - 1][column] == null || p[0] - points[i - 1][0] > 60000 ? 'M' : 'L') +
            x(i).toFixed(2) +
            ' ' +
            y(i).toFixed(2),
      )
      .join(' '),
  );
  line.setAttribute('vector-effect', 'non-scaling-stroke');
  svg.append(line);
  const dot = document.createElementNS(svg.namespaceURI, 'circle');
  dot.setAttribute('r', '4');
  svg.append(dot);
  function select(i) {
    dot.style.display = points[i][column] == null ? 'none' : '';
    dot.setAttribute('cx', x(i));
    dot.setAttribute('cy', y(i));
    put('caption', time(points[i][0] / 1000) + ' · ' + format(points[i][column]) + ' · Замеров ' + points.length);
  }
  input.oninput = () => {
    const i = Number(input.value);
    pin = i === points.length - 1 ? null : points[i][0];
    select(i);
  };
  select(index);
  chart.replaceChildren(svg);
}
for (const k of ['series', 'process', 'range'])
  $(k).onchange = () => {
    pin = null;
    graph();
  };
$('purge').onclick = () =>
  ask(
    'Очистить историю памяти?',
    'Удалить локальные замеры за сутки? Каталог сохранится.',
    'Очистить',
    () => {
      historyRows = [];
      pin = null;
      localStorage.removeItem('memoryHistory');
      graph();
    },
  );
const tlsReasons = {
  'execution-only': 'Клиент отправил запрос.',
  'recheck-only': 'Требуется повторная проверка.',
  'transport-only': 'Сервер подтвердил данные по TCP.',
  'encrypted-content-unknown': 'Получена зашифрованная запись. Содержимое неизвестно.',
  'handshake-progress': 'Получен ServerHello.',
  'later-server-hello': 'Поздний ServerHello уточнил результат этого подключения.',
  'unmatched-execution': 'Попытку уже заменила другая.',
  'catalog-changed': 'Во время подключения изменился каталог.',
  'unknown-client-profile': 'Недостаточно данных о профиле клиента.',
  'no-current-owner': 'Для этого плана нет действующей привязки.',
  'no-comparable-local-success': 'Нет подтверждения на этом пути.',
  'preference-withdrawn': 'После отказа TLS приоритет плана снят на 10 минут.',
};
function tlsDiagnostics() {
  const d = stats.client_tls;
  rows('tls-outcomes', [
    ['Только отправка', num(d?.applied_only)],
    ['Повторная проверка', num(d?.recheck)],
    ['Только TCP ACK', num(d?.transport_ack)],
    ['Зашифрованная запись', num(d?.encrypted_record)],
    ['Явный отказ TLS', num(d?.explicit_peer_alert)],
    ['ServerHello', num(d?.server_hello)],
    ['Приоритет снят / восстановлен', num(d?.suppressed_preferences) + ' / ' + num(d?.recovered)],
  ]);
  put('tls-reason', tlsReasons[d?.last] || 'Нет данных о последнем подключении.');
}
$('client-tls').ontoggle = () => {
  if (screen === 'diagnostics' && $('client-tls').open) tlsDiagnostics();
};
function diagnostics() {
  if ($('client-tls').open) tlsDiagnostics();
  const m = stats;
  $('probe').disabled = !service.enabled || service.probe === 'Проверка…';
  $('export').disabled = !ready;
  put('result', service.probe || 'Собственная проба не засчитывается как успех клиента.');
  rows('stages', [
    [state.portable ? 'Движок' : 'Служба Windows', document.querySelector('.mast-state-text').textContent],
    ['WinDivert', ready ? (service.enabled ? 'Подключён' : 'Отключён') : '—'],
    ['TCP · SYN-ACK', num(m.connected)],
    ['TCP · подтверждение данных ACK', num(m.ack)],
    ['Планы применены', num(m.applied)],
    ['Ответы протокола', num(m.protocol)],
    ['Полный прикладной обмен HTTP', num(m.application)],
    ['Двусторонний RTP', num(m.voice)],
  ]);
  rows('workers', [
    ['Текущие замеры', num(m.active)],
    ['Пакеты', num(m.packets)],
    ['Проверки плана на новой цели', num(m.family_trials)],
    ['Отказы TLS', num(m.tls_alerts)],
    ['Повторные проверки · ответ TLS', num(m.probe_ok)],
    ['Повторные проверки · нет ответа TLS', num(m.probe_fail)],
    ['Повторные проверки · нет данных', num(m.probe_unknown)],
    ['Тайм-ауты', num(m.timeouts)],
    ['Ошибки возврата', num(m.local_errors)],
    ['Сеть', service.network?.slice(0, 16) || '—'],
    ['Первый / повтор', ms(m.cold_ms) + ' / ' + ms(m.warm_ms)],
  ]);
  const { data } = resources();
  rows(
    'processes',
    data.map((d, i) => [components[i][1], mb(d.memory) + ' · CPU ' + pct(d.cpu)]),
  );
  graph();
  events('last-events', 5);
}
function renderPage() {
  if (screen === 'now') overview();
  else if (screen === 'live') livePage();
  else if (screen === 'boxes') catalog();
  else if (screen === 'logs') events('events');
  else if (screen === 'diagnostics') diagnostics();
  else if (screen === 'updates') updates();
  else if (screen === 'settings') {
    $('autostart').checked = state.autostart;
    $('minimize').checked = state.minimize ?? true;
    $('stop').disabled = !ready;
    rows('build', [
      ['Панель', state.version],
      [state.portable ? 'Движок' : 'Служба', service.version || '—'],
      [
        'Канал управления',
        state.portable && !service.running ? 'Ожидание запуска' : ready ? 'Подключён' : 'Недоступен',
      ],
    ]);
  } else if (screen === 'voice') voicePanel();
  else if (screen === 'telegram') telegramPanel();
  else if (screen === 'protector') protectorPanel();
}
const help = {
  missing: 'Установите службу с помощью установщика R2W.',
  denied: 'Windows отклонила запрос. Обновите службу и панель одним установщиком.',
  unavailable: 'Повторите подключение к службе.',
};
// Группируем записи при получении полного снимка. Пока движок собирает
// новые результаты, пользователь продолжает читать открытый каталог.
let revision,
  totals,
  catalogHistory = [],
  ratings = [],
  snapshotNumber = 0,
  lastFull = 0;
function indexCatalog(data) {
  revision = service.catalog_revision;
  catalogHistory = service.outcomes || [];
  ratings = ready ? service.experience || [] : [];
  lastFull = Date.now();
  snapshotNumber++;
  registry = [];
  if (ready)
    for (const [box, plans] of Object.entries(data.catalog.boxes)) {
      for (const indices of Object.values(plans))
        for (const index of indices) registry.push({ ...service.catalog[index], box, domain: data.catalog.domains?.[index] });
    }
  registry.sort((a, b) => b.at - a.at);
  const ips = new Set(registry.map((r) => r.target.endpoint.replace(/:\d+$/, '')));
  totals = {
    values: [
      grouped(registry, family).size,
      grouped(registry, (r) => r.box).size,
      grouped(registry, planKey).size,
      registry.length,
    ],
    domains: grouped(registry, (r) => r.target.host).size,
    here: registry.filter((r) => r.target.network === service.network).length,
    ips,
    labels: [...ips].join(' · '),
  };
}
function portableLabels() {
  const qs = (sel) => document.querySelector(sel);
  put(qs('.brand-text small'), 'Portable');
  put(qs('.discovery-cpu-details dt'), 'Движок');
  put(qs('#memory-components .memory-component-name'), 'Движок');
  components[0][1] = 'Движок';
  put(qs('#process option[value="svc"]'), 'Движок');
  put(qs('#kind option[value="system"]'), 'Движок');
  put(qs('#logs .screen-head p'), 'События движка и результаты клиентских проверок.');
  put(qs('#settings .screen-head p'), 'Параметры R2W Portable хранятся в папке R2W.data рядом с программой.');
  $('autostart').closest('label').hidden = true;
  put(
    $('stop').previousElementSibling,
    'В трее обработка продолжается. При выходе сетевой движок завершает работу.',
  );
  put('stop', 'Отключить и выйти…');
  put(qs('#updates .screen-head p'), 'Для обновления выйдите из R2W и замените файл R2W.exe.');
  put(
    qs('#updates .release-card p'),
    'Ссылка ведёт на последнюю переносную версию в GitHub Releases. Оставьте папку R2W.data на месте, чтобы сохранить каталог и настройки.',
  );
  qs('#updates .release-card details').hidden = true;
  qs('#updates .auto-card').hidden = true;
}
function render(data) {
  const first = !state,
    prev = state?.update;
  const full = !!data.catalog;
  if (!full) {
    data.catalog = state?.catalog;
    for (const key of ['minimize', 'updates', 'autostart']) data[key] ??= state?.[key];
  }
  state = data;
  service = data.service;
  blocked = !['ready', 'stopped'].includes(data.connection);
  ready = !blocked && (service.running || data.portable);
  if (first && data.portable) portableLabels();
  if (data.portable) $('probe').disabled = !service.running;
  stats = ready ? service.stats : {};
  if (screen === 'now' && !document.hidden && state.resources) {
    const { cpu, cpuPartial } = resources();
    window.sampleR2wCpu(cpuPartial ? null : cpu);
  }
  if (full || first || (!ready && revision !== undefined)) indexCatalog(data);
  if (!data.portable && data.update && prev !== data.update && !data.update.startsWith('Проверка')) {
    const checks = read('checks', []);
    if (!first || checks[0]?.[1] !== data.update)
      saves('checks', [[new Date().toLocaleString('ru-RU'), data.update], ...checks.slice(0, 19)]);
  }
  root.classList.toggle('running', !!service.enabled);
  root.classList.toggle('connected', ready);

  put('rail-version', 'R2W   v' + data.version);
  put('nav-boxes', ready && registry.length ? registry.length : '');
  put('nav-live', stats.active || '');
  put('nav-telegram', tgReady() ? (service.telegram_activity?.confirmed ? 'ON' : 'Лок.') : '');
  put(
    document.querySelector('.mast-state-text'),
    data.portable
      ? blocked
        ? 'Ошибка запуска'
        : service.running
          ? 'Движок запущен'
          : 'Без установки'
      : blocked
        ? 'Нет связи со службой'
        : ready
          ? 'Служба запущена'
          : 'Служба остановлена',
  );
  attribute(document.querySelector('#engine-state .lamp'), 'data-tone', blocked ? 'bad' : ready ? 'ok' : 'idle');
  put($('toggle').lastElementChild, blocked ? 'Повторить' : service.desired ? 'Выключить' : 'Включить');
  attribute($('toggle'), 'data-variant', service.desired ? 'ghost' : 'primary');
  const notice = data.portable
    ? service.error || data.update || ''
    : blocked
      ? [help[data.connection] || help.unavailable, service.error].join(' ')
      : ready
        ? service.error
        : '';
  if ($('notice').hidden !== !notice) $('notice').hidden = !notice;
  put('notice', notice);
  if (document.hidden) return;
  if (state.resources) recordMemory();
  if (first) show('now', true);
  else if (!(screen === 'live' && currentSnapshot()))
    renderPage();
}
function poll() {
  if (document.hidden) return;
  const changed = revision !== service.catalog_revision;
  if (
    !ready ||
    !state.catalog ||
    revision == null ||
    (screen !== 'boxes' && (service.network !== lastNetwork || (changed && Date.now() - lastFull >= 12000)))
  )
    return request();
  return request(readMode());
}
function readMode() {
  const details = (screen === 'live' && !frozen) || ['logs', 'diagnostics', 'telegram'].includes(screen);
  return details ? 'monitor' : 'overview';
}
let lastNetwork, refreshAfter;
const actions = [];
async function request(op = 'status') {
  const pending = !['status', 'monitor', 'overview'].includes(op);
  if (busy) {
    if (pending) actions.push(op);
    else if (refreshAfter !== 'status') refreshAfter = op;
    return;
  }
  busy = true;
  clearTimeout(pollTimer);
  if (pending) {
    $('toggle').disabled = true;
    root.classList.add('sending');
  }
  try {
    const sample = !document.hidden && (screen === 'now' || screen === 'diagnostics' ||
      ($('collect').checked && Date.now() - (historyRows.at(-1)?.[0] || 0) >= 15000));
    const data = await invoke('control', { op, sample });
    if (data.catalog) lastNetwork = data.service.network;
    render(data);
    if (op === 'clear') toast('Каталог очищен');
  } catch (e) {
    if (!pending)
      render({
        connection: 'unavailable',
        version: state?.version || '—',
        resources: state?.resources,
        service: { error: String(e) },
      });
    else {
      toast(String(e));
      if (state) renderPage();
    }
  } finally {
    busy = false;
    if (pending) root.classList.remove('sending');
    if ($('toggle').disabled !== !state) $('toggle').disabled = !state;
    if (actions.length) request(actions.shift());
    else if (!document.hidden) {
      if (refreshAfter) {
        const mode = refreshAfter === 'status' ? 'status' : readMode();
        refreshAfter = undefined;
        request(mode);
      } else
        pollTimer = setTimeout(poll, screen === 'live' && !frozen ? 1250 : service.enabled ? 2500 : 5000);
    } else refreshAfter = undefined;
  }
}
$('toggle').onclick = () => request(blocked ? 'status' : service.desired ? 'disable' : 'enable');
$('stop').onclick = () =>
  ask(
    state.portable ? 'Отключить и выйти?' : 'Остановить службу?',
    state.portable
      ? 'R2W сохранит каталог и завершит работу движка.'
      : 'Обработка трафика и прокси Telegram будут отключены. Запустить службу можно кнопкой «Включить».',
    'Остановить',
    () => request('stop'),
  );
$('probe').onclick = () => request('probe');
$('refresh').onclick = () => request();
$('dc-check').onclick = () => request('telegram_check');
$('telegram-cf').onchange = () => request({ telegram_cf: $('telegram-cf').checked });
$('telegram-on').onchange = () => request($('telegram-on').checked ? 'telegram_on' : 'telegram_off');
$('meta-on').onchange = () => request($('meta-on').checked ? 'meta_on' : 'meta_off');
$('meta-check').onclick = () => request('meta_check');
for (const k of ['autostart', 'minimize', 'update-auto'])
  $(k).onchange = async () => {
    try {
      await invoke('preference', { name: k === 'update-auto' ? 'updates' : k, on: $(k).checked });
    } catch (e) {
      toast(String(e));
      $(k).checked = !$(k).checked;
    }
    request();
  };
$('export').onclick = async () => {
  try {
    toast('Сохранено в ' + (await invoke('export')));
  } catch (e) {
    toast(String(e));
  }
};
$('update-check').onclick = async () => {
  try {
    await invoke('upgrade');
    request();
  } catch (e) {
    toast(String(e));
  }
};
$('copy-tg').onclick = () => copy('tg://socks?server=127.0.0.1&port=11443');
$('source').onclick = () => copy('https://github.com/t0fox/r2w');
document.addEventListener('visibilitychange', () => {
  root.classList.toggle('background', document.hidden);
  if (document.hidden) clearTimeout(pollTimer);
  else request();
});
request();
