(function client(layoutGraph, layoutTimeline, stateOfMessage) {
  const data = JSON.parse(document.getElementById('data').textContent);
  const $ = (id) => document.getElementById(id);
  const MAX_STOPS = 200;
  const MAX_MESSAGES = 1000;

  // What the page is showing. `live` is the run this page was opened for;
  // `shown` is that, or a saved run opened from the list.
  const own = { summary: data.summary, records: new Map((data.records || []).map((r) => [r.id, r])), running: !!data.live };
  let shown = own;
  const state = { page: data.summary ? 'overview' : 'runs', only: null, find: '', open: new Set(), openThings: new Set(), openMessages: new Set(), filter: '', flagged: false, allStops: false };
  const runs = { list: null, confirm: null, error: '', busy: false };

  // --- small helpers --------------------------------------------------------

  const el = (tag, attrs, ...children) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? '' : v);
    }
    for (const child of children.flat(3)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  };
  const draw = (tag, attrs, ...children) => {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
    node.append(...children);
    return node;
  };
  const bytes = (n) => (n < 1000 ? `${n} B` : n < 1e6 ? `${(n / 1e3).toFixed(n < 1e4 ? 1 : 0)} kB` : n < 1e9 ? `${(n / 1e6).toFixed(n < 1e7 ? 1 : 0)} MB` : `${(n / 1e9).toFixed(1)} GB`);
  const duration = (ms) => (ms === null || ms === undefined ? '' : ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.floor(ms / 60000)} min ${Math.round((ms % 60000) / 1000)} s`);
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  // The names the report uses, in everyday words.
  const easy = (text) => text.replace(/ \(env\)/g, '').replace(/hardware UUID/g, 'hardware ID').replace(/OS username/g, 'login name').replace(/home directory path/g, 'home folder path').replace(/\bhostname\b/g, 'computer name');
  const sentence = (text) => (text ? text[0].toUpperCase() + text.slice(1) : '');
  const when = (iso) => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '');
  const andList = (items) => (items.length > 1 ? `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}` : items[0] || '');
  const hostOf = (r) => {
    const usual = r.protocol === 'http' || r.protocol === 'ws' ? 80 : 443;
    return r.port && r.port !== usual ? `${r.host}:${r.port}` : r.host;
  };
  // "curl ← node" reads better as "curl, started by node".
  const program = (chain) => chain.split(' ← ').join(', started by ');

  const KIND = { llm: 'AI service', telemetry: 'usage tracking', registry: 'package downloads', code: 'code hosting', auth: 'sign-in', local: 'your own network' };
  const ENCODING = { base64: 'encoded as base64', md5: 'as an MD5 fingerprint', sha1: 'as a SHA-1 fingerprint', sha256: 'as a SHA-256 fingerprint' };
  // Why it matters, in a sentence, for people who have never had to care.
  const WHY = {
    email: 'Ties this computer to you by name, and lets records be joined up.',
    name: 'Says who you are.',
    secret: 'Whoever holds it can act as you.',
    hostname: 'The name of this computer. It often has your own name in it.',
    device: 'A number that never changes, so this computer can be recognised again.',
    username: 'The name you log in with.',
    homedir: 'The folder your files are in. It has your user name in it.',
    project: 'Says what you are working on.',
    custom: 'Something you asked to watch for.',
  };
  const KINDS_REDACTED = ['email', 'name', 'custom', 'hostname', 'device'];

  // "body $.user.email (sha256)" becomes "in the message, under user › email,
  // as a SHA-256 fingerprint".
  const inWords = (place) => {
    const m = /^(.*?)(?: \(([a-z0-9]+)\))?$/.exec(place);
    let what = m[1];
    const coded = ENCODING[m[2]] || (m[2] ? `as ${m[2]}` : '');
    if (what.startsWith('body $')) {
      const steps = what.slice(6).replace(/\[\d*\]/g, '').split('.').filter(Boolean);
      what = steps.length ? `in the message, under ${steps.join(' › ')}` : 'in the message';
    } else if (what === 'body') what = 'in the message';
    else if (what.startsWith('body ')) what = `in the message, under ${what.slice(5)}`;
    else if (what.startsWith('header ')) what = `in the ${what.slice(7)} header`;
    else if (what === 'URL path') what = 'in the web address';
    else if (what.startsWith('URL ')) what = `in the web address, ${what.slice(4)}`;
    else if (what.startsWith('WebSocket')) what = 'in a WebSocket message';
    return coded ? `${what}, ${coded}` : what;
  };
  const placeOf = (f) => {
    let t = f.where === 'header' ? `header ${f.detail}` : f.where === 'url' ? (f.detail === 'path' ? 'URL path' : `URL ${f.detail}`) : f.where === 'ws' ? 'WebSocket message' : f.detail ? `body ${f.detail}` : 'body';
    if (f.encoding && f.encoding !== 'plain') t += ` (${f.encoding})`;
    return inWords(t);
  };

  // --- reading the summary --------------------------------------------------

  // One entry per server, with everything it was sent.
  const KEY = [
    ['leaked', 'Leaked', 'Something of yours that this server had no need for'],
    ['ident', 'Identifies you', 'Something that points at you or your machine'],
    ['key', 'Key, owner unknown', 'A key sent the usual way, to a server that could not be checked'],
    ['prompt', 'In an AI question', 'Your details inside a question sent to an AI service'],
    ['minor', 'Small detail', 'Your user name or a folder path'],
    ['stopped', 'Stopped', 'Found and stopped before it left'],
    ['dark', 'Could not be read', 'The connection was seen, its contents were not'],
    ['clean', 'Nothing of yours found', 'Read, and nothing of yours was in it'],
  ];
  const RANK = Object.fromEntries(KEY.map(([id], i) => [id, i]));

  function stopsOf(s) {
    const stops = new Map(s.hosts.map((h) => [h.host, { ...h, leaks: [], prompts: [], keys: [] }]));
    const at = (host) => {
      if (!stops.has(host)) stops.set(host, { host, category: 'other', requests: 0, sent: 0, received: 0, inspected: 1, blocked: 0, clients: [], ids: [], reasons: [], leaks: [], prompts: [], keys: [] });
      return stops.get(host);
    };
    for (const leak of s.leaks) for (const d of leak.destinations) at(d.host).leaks.push({ ...leak, ...d, destinations: undefined });
    for (const p of s.prompts) for (const host of p.hosts) at(host).prompts.push(p);
    for (const c of s.credentials) for (const h of c.hosts) at(h.host).keys.push({ ...c, via: h.via, verified: h.verified });
    for (const stop of stops.values()) {
      const active = stop.leaks.filter((l) => l.active);
      stop.state = active.some((l) => l.severity === 'high') ? 'leaked'
        : active.some((l) => l.severity === 'medium') ? 'ident'
          : stop.keys.some((k) => !k.verified) ? 'key'
            : stop.prompts.some((p) => !p.redacted) ? 'prompt'
              : active.length ? 'minor'
              : stop.leaks.length || stop.prompts.length || stop.blocked ? 'stopped'
                : stop.inspected === 0 ? 'dark' : 'clean';
    }
    return [...stops.values()].sort((a, b) => RANK[a.state] - RANK[b.state] || b.sent - a.sent);
  }

  const stateOfLeak = (l) => (!l.active ? 'stopped' : l.severity === 'high' ? 'leaked' : l.severity === 'medium' ? 'ident' : 'minor');
  const wire = (stateName, sent) => el('span', { class: `wire ${stateName}`, 'aria-hidden': 'true', style: `--w:${sent === undefined ? 6 : Math.max(4, Math.min(16, Math.round(Math.log10(Math.max(10, sent)) * 2.6)))}px` });

  // --- the answer -----------------------------------------------------------

  const ANSWER = { blabbermouth: ['Leaked', 'bad'], chatty: ['Chatty', 'mid'], unseen: ['Could not be read', ''], 'tight-lipped': ['Kept quiet', 'good'], silent: ['Sent nothing', 'good'] };
  // Green, and "kept quiet", only when nothing is known to have got out.
  const answer = (run) => (run.verdict === 'tight-lipped' && !run.quiet ? ['Mostly quiet', ''] : ANSWER[run.verdict] || ['', '']);

  // Your computer, drawn with a face: it blabs, keeps its mouth zipped, or sleeps.
  function face(mood) {
    const line = { fill: 'none', stroke: 'var(--ink)', 'stroke-width': 9, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' };
    const eye = (x, r) => [draw('circle', { cx: x, cy: 92, r, fill: 'var(--ink)' }), draw('circle', { cx: x + r / 3, cy: 92 - r / 3, r: r / 3.2, fill: 'var(--screen)' })];
    const parts = {
      bad: [...eye(112, 17), ...eye(208, 17), draw('path', { ...line, d: 'M88 60 L124 50' }), draw('path', { ...line, d: 'M232 60 L196 50' }),
        draw('path', { d: 'M92 128 H228 C228 182 200 198 160 198 C120 198 92 182 92 128 Z', fill: 'var(--ink)' }), draw('path', { d: 'M118 185 C124 160 196 160 202 185 C190 195 176 198 160 198 C144 198 130 195 118 185 Z', fill: 'var(--red)' }), draw('path', { d: 'M108 128 H212 V141 H108 Z', fill: 'var(--paper)' })],
      mid: [...eye(112, 14), ...eye(208, 14), draw('path', { ...line, d: 'M92 58 L130 62' }), draw('path', { ...line, d: 'M190 54 L228 46' }), draw('ellipse', { cx: 168, cy: 158, rx: 24, ry: 28, fill: 'var(--ink)' }), draw('ellipse', { cx: 168, cy: 171, rx: 15, ry: 11, fill: 'var(--red)' })],
      good: [draw('path', { ...line, d: 'M94 96 Q112 76 130 96' }), draw('path', { ...line, d: 'M190 96 Q208 76 226 96' }), draw('path', { ...line, d: 'M98 148 Q160 190 222 148' }),
        ...[112, 136, 160, 184, 208].map((x) => { const y = 148 + 21 * (1 - ((x - 160) / 62) ** 2); return draw('path', { ...line, 'stroke-width': 6, d: `M${x} ${y - 11} V${y + 11}` }); }), draw('rect', { x: 218, y: 140, width: 14, height: 32, rx: 5, fill: 'var(--yellow)', stroke: 'var(--ink)', 'stroke-width': 5 })],
      sleep: [draw('path', { ...line, d: 'M94 94 Q112 108 130 94' }), draw('path', { ...line, d: 'M190 94 Q208 108 226 94' }), draw('path', { ...line, d: 'M146 160 H174' })],
      blind: [draw('path', { d: 'M78 74 H242 V96 C242 116 220 122 204 122 C182 122 172 112 168 94 H152 C148 112 138 122 116 122 C100 122 78 116 78 96 Z', fill: 'var(--ink)' }), draw('path', { ...line, d: 'M128 164 H192' })],
      calm: [...eye(112, 14), ...eye(208, 14), draw('path', { ...line, d: 'M122 154 Q160 176 198 154' })],
    };
    return draw('svg', { viewBox: '0 0 320 282', 'aria-hidden': 'true', class: 'face' },
      draw('path', { d: 'M132 226 L122 264 H198 L188 226 Z', fill: 'var(--shell-dark)', stroke: 'var(--ink)', 'stroke-width': 8, 'stroke-linejoin': 'round' }), draw('path', { ...line, d: 'M92 268 H228' }),
      draw('rect', { x: 14, y: 14, width: 292, height: 216, rx: 34, fill: 'var(--shell)', stroke: 'var(--ink)', 'stroke-width': 8 }), draw('rect', { x: 34, y: 33, width: 252, height: 178, rx: 20, fill: 'var(--screen)' }), ...parts[mood]);
  }
  function logo() {
    return draw('svg', { viewBox: '0 0 40 34', 'aria-hidden': 'true' }, draw('path', { d: 'M7 2 H33 A5 5 0 0 1 38 7 V22 A5 5 0 0 1 33 27 H19 L10 33 V27 H7 A5 5 0 0 1 2 22 V7 A5 5 0 0 1 7 2 Z', fill: 'var(--brand)' }), draw('path', { d: 'M10 10 H30 C30 18 26 22 20 22 C14 22 10 18 10 10 Z', fill: 'var(--paper)' }));
  }
  const moodOf = (s, waiting, tone) => (waiting ? 'calm' : s.verdict === 'silent' ? 'sleep' : s.verdict === 'unseen' ? 'blind' : { bad: 'bad', mid: 'mid', good: 'good' }[tone] || 'calm');

  // What the computer is blurting out: the worst things first.
  function bubbles(s) {
    const said = groups(s).flatMap(([stateName, , , items]) => items.map((item) => [stateName, easy(item.label)]));
    const seen = new Set();
    const distinct = said.filter(([stateName, label]) => stateName !== 'stopped' && !seen.has(label) && seen.add(label));
    const list = distinct.length ? distinct : said.slice(0, 3);
    const out = list.slice(0, 5);
    const more = distinct.length - out.length;
    return el('div', { class: 'bubbles', 'aria-hidden': 'true' }, out.map(([stateName, label]) => el('span', { class: `bubble ${stateName}`, text: label })), more > 0 ? el('span', { class: 'bubble', text: `${more} more` }) : null);
  }

  let heroKey = '';
  function renderTop() {
    const s = shown.summary;
    const back = $('back');
    back.hidden = shown === own || state.page === 'runs';
    if (shown !== own) back.replaceChildren(el('div', { class: 'note back' }, el('span', { text: `You are looking at a saved run from ${when(s.startedAt)}.` }), own.summary ? el('button', { class: 'btn', onclick: () => show(own), text: own.running ? 'Back to the live run' : 'Back to this run' }) : null));
    const hero = $('hero');
    if (!s || state.page === 'runs') {
      hero.className = '';
      heroKey = '';
      hero.replaceChildren();
      return renderNotes(null);
    }
    const waiting = shown.running && s.verdict === 'silent';
    const [word, tone] = answer(s);
    let text = s.verdict === 'silent' ? 'nothing was sent' : s.verdictDetail;
    text = easy(text.replace(/\bhost(s?)\b/g, 'server$1').replace(/telemetry endpoint/g, 'usage-tracking server').replace(/\brequest(s?)\b/g, 'message$1').replace(/AI prompts/g, 'AI questions').replace(/device identifier/g, 'computer ID'));
    text = waiting ? 'Listening. Nothing has gone out yet.' : `${sentence(text)}.`;
    const t = s.totals;
    const ended = shown.running ? 'Listening now' : shown.lost ? 'Disconnected' : [s.signal ? `killed by ${s.signal}` : s.exitCode === null || s.exitCode === undefined ? '' : `exit ${s.exitCode}`, when(s.startedAt)].filter(Boolean).join(', ');
    // Drawn again only when it says something new, so it does not flicker.
    const key = JSON.stringify([state.page === 'overview', word, tone, text, waiting, ended, t, s.durationMs, shown.id]);
    if (key !== heroKey) {
      heroKey = key;
      const status = el('span', { class: 'status' }, shown.running ? el('span', { class: 'live' }) : null, ended);
      const tag = waiting ? null : el('span', { class: 'tag', text: word });
      hero.className = `hero ${waiting ? '' : tone}${state.page === 'overview' ? '' : ' small'}`;
      if (state.page !== 'overview') hero.replaceChildren(el('div', { class: 'wrap' }, tag, el('p', { text }), status));
      else {
        const took = s.durationMs !== null && s.durationMs !== undefined ? ` in ${duration(s.durationMs)}` : '';
        const extra = [t.blocked ? `${plural(t.blocked, 'message')} blocked.` : '', t.redacted ? `${t.redacted} of your details hidden before sending.` : ''].filter(Boolean);
        hero.replaceChildren(el('div', { class: 'wrap' },
          el('div', { class: 'words' },
            el('div', { class: 'line' }, tag, status),
            el('h1', { 'aria-live': 'polite', text }),
            el('p', { class: 'sum' }, 'You ran ', el('code', { text: s.command || 'a command' }), t.requests ? `. It ${t.blocked ? 'tried to send' : 'sent'} ${plural(t.requests, 'message')} to ${plural(t.hosts, 'server')}${took}. ` : '. ', extra.join(' '))),
          el('div', { class: 'art' }, bubbles(s), face(moodOf(s, waiting, tone)))));
      }
    }
    renderNotes(s);
  }

  // --- notes ------------------------------------------------------------------
  // Kept out of the way behind a button in the menu, one note per program
  // rather than one per server, with a dot while there is something unread.

  function notesOf(s) {
    if (!s) return [];
    const refused = new Map();
    for (const r of s.rejections || []) {
      const who = r.client || '';
      if (!refused.has(who)) refused.set(who, []);
      refused.get(who).push(r.host);
    }
    const out = [];
    for (const [who, hosts] of refused) {
      const one = hosts.length === 1;
      const them = one ? 'that server' : 'these servers';
      out.push({
        title: `${who || 'A program'} refused to be listened to`,
        text: `${one ? 'Its connection' : `Its connections to ${hosts.length} servers`} failed, because it does not accept blabbermouth's certificate. ${who ? `Run the command again: from now on it is watched from the outside for ${them}, so you see where it connects and how much it sends, but not what.` : `To leave ${them} alone, run it again with --passthrough.`}`,
        hosts,
      });
    }
    const unreachable = s.unreachable || [];
    if (unreachable.length) {
      const one = unreachable.length === 1;
      out.push({
        title: one ? `${unreachable[0].host} could not be reached` : `${unreachable.length} servers could not be reached`,
        text: `blabbermouth could not get through to ${one ? 'it' : 'them'}, so ${one ? 'that request' : 'those requests'} failed: ${unreachable[0].reason}.${s.upstreamProxy || !unreachable.some((u) => /^(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|ECONNRESET)$/.test(u.reason)) ? '' : ' If this network only lets traffic out through a proxy, set HTTPS_PROXY or use --upstream-proxy.'}`,
        hosts: unreachable.map((u) => u.host),
      });
    }
    for (const n of s.notes || []) out.push({ text: n });
    if (s.internalErrors) out.push({ text: `${plural(s.internalErrors, 'internal error')} happened while watching, so something may be missing here.` });
    return out;
  }

  let notesKey = '';
  let notesSeen = '';
  function renderNotes(s) {
    const list = notesOf(s);
    const key = JSON.stringify(list);
    const bell = $('bell');
    bell.hidden = !list.length;
    if (!list.length) openNotes(false);
    if (key !== notesKey) {
      notesKey = key;
      $('bell-n').textContent = String(list.length);
      bell.setAttribute('aria-label', `Notes, ${list.length}`);
      $('notes-list').replaceChildren(...list.map((n) => el('div', { class: 'item' },
        n.title ? el('b', { text: n.title }) : null,
        el('p', { text: n.text }),
        n.hosts ? el('ul', { class: 'hosts', 'aria-label': 'Servers' }, n.hosts.map((h) => el('li', {}, el('code', { text: h })))) : null)));
    }
    if ($('notes-panel').hidden === false) notesSeen = key;
    bell.classList.toggle('new', Boolean(list.length) && key !== notesSeen);
  }
  function openNotes(open) {
    const panel = $('notes-panel');
    if (panel.hidden === !open) return;
    panel.hidden = !open;
    $('bell').setAttribute('aria-expanded', String(open));
    if (open) {
      notesSeen = notesKey;
      $('bell').classList.remove('new');
      $('notes-close').focus();
    }
  }

  // --- pages ----------------------------------------------------------------

  const PAGES = [['overview', 'Overview'], ['data', 'Your data'], ['servers', 'Servers'], ['fix', 'Fix it'], ['messages', 'Messages'], ['runs', 'Saved runs']];
  const available = () => PAGES.map(([id]) => id).filter((id) => (id === 'runs' ? data.server : shown.summary));
  function renderNav() {
    const s = shown.summary;
    const counts = s ? { data: groups(s).filter(([stateName]) => stateName !== 'stopped').reduce((n, g) => n + g[3].length, 0), servers: s.hosts.length, fix: stepsOf(s).length, messages: s.totals.requests } : {};
    const can = available();
    const nav = $('nav');
    const scrolled = nav.scrollLeft;
    nav.replaceChildren(...PAGES.filter(([id]) => can.includes(id)).map(([id, label]) => el('a', { href: `#${id}`, 'data-k': `nav:${id}`, 'aria-current': state.page === id ? 'page' : null }, label, counts[id] ? el('span', { class: `n${id === 'data' ? ' hot' : ''}`, text: counts[id] > 999 ? '999+' : String(counts[id]) }) : null)));
    // On a narrow screen the menu scrolls sideways; keep the current page in it.
    const current = nav.querySelector('[aria-current]');
    const left = current ? current.offsetLeft - nav.offsetLeft : 0;
    nav.scrollLeft = !current || (left >= scrolled && left + current.offsetWidth <= scrolled + nav.clientWidth) ? scrolled : left - 40;
  }
  function go(page, scroll = true) {
    if (location.hash !== `#${page}`) location.hash = page;
    if (state.page !== page) {
      state.page = page;
      if (page === 'runs') loadRuns();
      render();
    }
    if (scroll) window.scrollTo(0, 0);
  }
  function followHash() {
    const page = location.hash.slice(1);
    if (page === state.page || !available().includes(page)) return;
    go(page);
    $('content').focus({ preventScroll: true });
  }
  // From anywhere a server is named, to that server.
  function toServer(host) {
    state.only = null;
    state.find = $('find').value = '';
    state.open.add(host);
    state.allStops = true;
    go('servers', false);
    renderView();
    const row = [...document.querySelectorAll('.stop')].find((x) => x.dataset.host === host);
    if (row) {
      row.scrollIntoView({ block: 'center' });
      row.querySelector('button').focus({ preventScroll: true });
    }
  }
  function toGroup(index) {
    go('data');
    const group = document.querySelectorAll('.group')[index];
    if (group && index) group.scrollIntoView();
  }
  const hostLink = (host) => el('button', { type: 'button', class: 'host-link', title: 'Show this server', onclick: () => toServer(host), text: host });

  function renderOverview() {
    const s = shown.summary;
    const found = groups(s);
    const steps = stepsOf(s);
    const stops = stopsOf(s);
    const most = Math.max(1, ...stops.map((x) => x.sent));
    const tiles = found.map(([stateName, title, , items], i) => el('a', { class: `tile ${stateName}`, href: '#data', 'data-k': `tile:${i}`, onclick: (e) => { e.preventDefault(); toGroup(i); } },
      el('span', { class: 'big', text: String(items.length) }), el('span', { class: 't', text: title }), el('span', { class: 'names', text: easy(andList(items.length > 3 ? [...items.slice(0, 2).map((x) => x.label), `${items.length - 2} more`] : items.map((x) => x.label))) })));
    return [
      tiles.length ? el('div', { class: 'tiles' }, tiles) : el('p', { class: 'allclear', text: shown.running ? 'Nothing of yours has been found yet.' : !s.totals.requests ? 'This command did not use the network.' : s.totals.opaque === s.totals.requests ? 'Nothing could be read, so what was sent is not known.' : 'Nothing of yours was found in what was read.' }),
      pictures(s, stops),
      el('div', { class: 'split' },
        stops.length ? el('div', {}, el('h2', { text: stops.some((x) => !['clean', 'dark', 'stopped'].includes(x.state)) ? 'Who got something' : 'Where it connected' }),
          el('ul', { class: 'top-servers' }, stops.slice(0, 5).map((stop) => el('li', {}, el('button', { type: 'button', 'data-k': `top:${stop.host}`, onclick: () => toServer(stop.host) },
            el('span', { class: 'host', text: stop.host }), el('span', { class: 'what', text: KEY[RANK[stop.state]][1] }),
            el('span', { class: 'track' }, el('span', { class: `fill ${stop.state}`, style: `width:${Math.max(4, Math.round((stop.sent / most) * 100))}%` })))))),
          el('a', { class: 'next', href: '#servers', text: stops.length > 5 ? `All ${stops.length} servers` : 'More about these servers' })) : null,
        steps.length ? el('div', {}, el('h2', { text: 'Do this next' }),
          el('ol', { class: 'short-steps' }, steps.slice(0, 3).map((step) => el('li', {}, el('b', { text: step.title }), ` ${step.text}`))),
          el('a', { class: 'next', href: '#fix', text: steps.length > 3 ? `All ${steps.length} steps, with the commands` : 'The commands for this' })) : null)];
  }

  // --- the pictures -----------------------------------------------------------
  // Where it went, as a graph: your computer in the middle and every server it
  // talked to around it. A line is as thick as what was sent and coloured by
  // the worst thing in it; a stopped one ends at a wall. Then when it went,
  // one dot per message. Both are drawn here, by hand, in SVG.

  const narrowScreen = () => window.innerWidth < 640;
  const words = (text) => document.createTextNode(text);
  const press = (node, action) => {
    node.addEventListener('click', action);
    node.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); action(); } });
    return node;
  };

  function graph(s, stops) {
    const g = layoutGraph(stops, { narrow: narrowScreen() });
    const what = (node) => (node.more ? `${node.label}, ${bytes(node.sent)} sent` : `${node.host}: ${KEY[RANK[node.state]][1].toLowerCase()}, ${plural(node.requests, 'message')}, ${bytes(node.sent)} sent${node.blocked ? `, ${node.blocked} blocked` : ''}`);
    const edges = g.nodes.map((node) => draw('g', { class: `gedge ${node.state}` },
      draw('path', { d: node.d, 'stroke-width': node.w }),
      node.wall ? draw('line', { class: 'gwall', x1: node.wall.x1, y1: node.wall.y1, x2: node.wall.x2, y2: node.wall.y2 }) : words('')));
    const nodes = g.nodes.map((node) => press(draw('g', { class: `gnode ${node.state}${node.more ? ' rest' : ''}`, tabindex: '0', role: 'button', 'aria-label': what(node), 'data-k': `graph:${node.host || 'more'}` },
      draw('title', {}, what(node)),
      draw('circle', { cx: node.x, cy: node.y, r: node.r }),
      draw('text', { x: node.lx, y: node.ly, 'text-anchor': node.anchor, 'dominant-baseline': 'middle' }, node.label)),
    () => (node.more ? go('servers') : toServer(node.host))));
    const me = face(moodOf(s, shown.running && s.verdict === 'silent', answer(s)[1]));
    const size = g.me.r * 2;
    me.setAttribute('x', g.me.x - size / 2);
    me.setAttribute('y', g.me.y - size / 2 - 6);
    me.setAttribute('width', size);
    me.setAttribute('height', size);
    return draw('svg', { class: `graph${narrowScreen() ? ' narrow' : ''}`, viewBox: `0 0 ${g.width} ${g.height}`, role: 'group', 'aria-label': 'Where it went: your computer, and each server it sent something to. Choose a server for its details.' },
      draw('g', { 'aria-hidden': 'true' }, ...edges),
      me,
      draw('text', { class: 'gme-label', x: g.me.x, y: g.me.y + g.me.r + 18, 'text-anchor': 'middle', 'aria-hidden': 'true' }, 'Your computer'),
      ...nodes);
  }

  function timeline(s, stops) {
    const messages = [...shown.records.values()].map((r) => ({ id: r.id, host: hostOf(r), t0: r.t0, state: stateOfMessage(r) }));
    const t = layoutTimeline(messages, stops.map((x) => x.host), { narrow: narrowScreen(), start: s.startedAt ? Date.parse(s.startedAt) : undefined });
    if (!t) return null;
    const seconds = (ms) => (t.span < 2000 ? `${ms} ms` : duration(ms));
    return draw('svg', { class: 'timeline', viewBox: `0 0 ${t.width} ${t.height}`, role: 'img', 'aria-label': `${plural(messages.length, 'message')} over ${seconds(t.span)}, one row per server.` },
      ...t.lanes.map((lane) => draw('g', { class: 'lane' },
        draw('line', { x1: t.left, x2: t.width - t.right, y1: lane.y, y2: lane.y }),
        draw('text', { x: lane.lx, y: lane.ly, 'text-anchor': lane.anchor, 'dominant-baseline': 'middle' }, lane.label))),
      draw('line', { class: 'axis', x1: t.left, x2: t.width - t.right, y1: t.axis, y2: t.axis }),
      ...t.ticks.map((tick, i) => draw('text', { class: 'tick', x: tick.x, y: t.axis + 18, 'text-anchor': i === 0 ? 'start' : i === 2 ? 'end' : 'middle' }, i === 0 ? 'start' : `+${seconds(tick.at)}`)),
      ...t.dots.map((dot) => draw('circle', { class: `dot ${dot.state}`, cx: dot.x, cy: dot.y, r: 6 }, draw('title', {}, `${dot.host}, +${seconds(dot.at)}: ${KEY[RANK[dot.state]] ? KEY[RANK[dot.state]][1].toLowerCase() : ''}`))));
  }

  function pictures(s, stops) {
    if (!stops.length) return null;
    const present = KEY.filter(([id]) => stops.some((x) => x.state === id));
    const when = timeline(s, stops);
    return el('div', { class: 'pictures' },
      el('h2', { text: 'Where it went' }),
      el('p', { class: 'how', text: 'Each line goes to a server. A thicker line carried more, and its colour says the worst thing it carried. A line that stops at a bar was stopped before it got there. Choose a server for the details.' }),
      graph(s, stops),
      el('ul', { class: 'gkey', 'aria-label': 'What the colours mean' }, present.map(([id, label, title]) => el('li', { title }, el('span', { class: `sw ${id}`, 'aria-hidden': 'true' }), label))),
      when ? [el('h2', { text: 'When it went' }), el('p', { class: 'how', text: 'One dot per message, one row per server, from the start of the run to the last message.' }), when] : null);
  }
  let wasNarrow = narrowScreen();
  window.addEventListener('resize', () => { if (narrowScreen() !== wasNarrow) { wasNarrow = narrowScreen(); if (state.page === 'overview' && shown.summary) renderView(); } });

  // --- the map --------------------------------------------------------------

  // A thing of yours, marked the way you would mark it on paper.
  const mark = (stateName, label) => el('span', { class: `thing ${stateName}`, text: easy(label) });

  function thingsOf(stop) {
    const out = [];
    for (const l of stop.leaks) out.push(mark(stateOfLeak(l), l.label));
    for (const p of stop.prompts) out.push(mark(p.redacted ? 'stopped' : 'prompt', p.label));
    for (const k of stop.keys) out.push(mark('key', k.label));
    return out;
  }

  function lead(stop) {
    switch (stop.state) {
      case 'leaked': case 'ident': case 'minor': return 'Got';
      case 'key': return 'Got a key, and it is not known whose:';
      case 'prompt': return 'Got, inside an AI question';
      case 'stopped':
        if (!stop.leaks.length && !stop.prompts.length) return 'Refused: not allowed to be contacted';
        return stop.blocked >= stop.requests ? 'Would have got' : 'Got messages with these hidden';
      case 'dark': return stop.reasons.length ? `Not read: ${stop.reasons[0]}` : 'Connected, contents not read';
      default: return stop.keys.length ? 'Got its own key, nothing else of yours' : 'Nothing of yours found';
    }
  }

  const how = (label, places, extra) => el('li', {}, el('b', { text: easy(label) }), ' ', el('span', { class: 'how', text: [...places.map(inWords), ...extra].filter(Boolean).join('; ') }));

  // What to add to the command next time, for what this server was sent.
  function remedies(stop) {
    const out = [];
    const active = stop.leaks.filter((l) => l.active);
    const hideable = [...active, ...stop.prompts.filter((p) => !p.redacted)].filter((x) => KINDS_REDACTED.includes(x.kind) && !(x.places || []).some((p) => /\((base64|md5|sha1|sha256)\)$/.test(p)));
    const names = [...new Set(hideable.map((x) => x.label))];
    if (names.length) out.push([el('code', { text: '--redact' }), ` hides ${easy(andList(names))} before it leaves.`]);
    if (active.some((l) => l.severity !== 'low')) out.push([el('code', { text: '--block' }), ' stops a message like this from being sent.']);
    if (active.length || stop.prompts.length || stop.state === 'key' || stop.category === 'telemetry') out.push([el('code', { text: `--deny ${stop.host.replace(/:\d+$/, '')}` }), ' cuts this server off completely.']);
    return out;
  }

  function more(stop) {
    const found = [
      ...stop.leaks.map((l) => how(l.label, l.places, [
        l.belongs ? `it belongs to ${l.belongs}` : '', l.count > 1 ? `${l.count} times` : '', l.clients.length ? `sent by ${l.clients.map(program).join('; ')}` : '',
        l.redacted === l.count ? 'hidden before sending' : l.blocked === l.count ? 'blocked' : l.stopped ? `${l.stopped} of ${l.count} stopped` : ''])),
      ...stop.prompts.map((p) => how(p.label, [], ['inside the question itself, where the AI can read it', p.redacted ? 'hidden before sending' : p.stopped ? 'sometimes hidden before sending' : ''])),
      ...stop.keys.map((k) => how(k.label, k.via, [k.verified ? 'this is the key’s own service' : 'whether this is the key’s own service is not known', k.leaked ? 'the same key also leaked elsewhere' : k.spread ? `sent to ${k.sites} different sites` : ''])),
    ];
    const steps = remedies(stop);
    const list = [...shown.records.values()].filter((r) => hostOf(r) === stop.host).sort((a, b) => a.id - b.id);
    const facts = [];
    if (stop.ids.length) facts.push(`Fields that look like identifiers: ${stop.ids.join(', ')}.`);
    if (stop.clients.length) facts.push(`Contacted by ${andList(stop.clients)}.`);
    for (const reason of stop.inspected === 0 ? stop.reasons : []) facts.push(sentence(reason) + (/[.!?]$/.test(reason) ? '' : '.'));
    return el('div', { class: 'more' },
      found.length ? [el('h3', { text: 'What it got, and where it was' }), el('ul', {}, found)] : null,
      facts.length ? [el('h3', { text: 'Also worth knowing' }), facts.map((f) => el('p', { text: f }))] : null,
      steps.length ? [el('h3', { text: 'To stop it next time' }), steps.map((parts) => el('p', {}, parts))] : null,
      list.length ? [el('h3', { text: list.length > 40 ? `The last 40 of ${list.length} messages` : plural(list.length, 'message') }), messageTable(list.slice(-40), false)] : null);
  }

  function renderMap() {
    const s = shown.summary;
    const stops = stopsOf(s);
    const counts = {};
    for (const stop of stops) counts[stop.state] = (counts[stop.state] || 0) + 1;
    if (state.only && !counts[state.only]) state.only = null;
    const key = el('div', { class: 'legend', role: 'group', 'aria-label': 'What the lines mean. Choose one to show only those servers.' },
      KEY.filter(([id]) => counts[id]).map(([id, label, title]) =>
        el('button', { type: 'button', title, 'data-k': `key:${id}`, 'aria-pressed': String(state.only === id), onclick: () => { state.only = state.only === id ? null : id; renderView(); } }, wire(id), label, el('span', { class: 'n', text: String(counts[id]) }))));

    const needle = state.find.toLowerCase();
    const wanted = stops.filter((stop) => (!state.only || stop.state === state.only) && (!needle || [stop.host, KIND[stop.category], ...thingsOf(stop).map((x) => x.textContent)].some((x) => x && x.toLowerCase().includes(needle))));
    const visible = state.allStops ? wanted : wanted.slice(0, MAX_STOPS);
    const rows = visible.map((stop) => {
      const open = state.open.has(stop.host);
      const things = thingsOf(stop);
      const facts = [KIND[stop.category] || '', plural(stop.requests, 'message'), `${bytes(stop.sent)} out`].filter(Boolean).join(', ');
      return el('div', { class: `stop${open ? ' open' : ''}`, 'data-host': stop.host },
        el('button', { type: 'button', 'data-k': `stop:${stop.host}`, 'aria-expanded': String(open), onclick: () => { open ? state.open.delete(stop.host) : state.open.add(stop.host); renderView(); } },
          wire(stop.state, stop.sent),
          el('span', { class: 'who' },
            el('span', { class: 'host', text: stop.host }), el('span', { class: 'kind', text: facts }),
            el('span', { class: 'got' }, lead(stop), things.length ? [' ', things.map((t) => [t, ' '])] : null)),
          el('span', { class: 'plus', 'aria-hidden': 'true', text: open ? '−' : '+' })),
        open ? more(stop) : null);
    });
    if (wanted.length > visible.length) rows.push(el('p', {}, el('button', { class: 'btn', onclick: () => { state.allStops = true; renderView(); }, text: `Show ${wanted.length - visible.length} more servers` })));
    $('servers-lead').textContent = stops.length ? 'Each line is a server this command talked to. A thicker line carried more. Select one to see what it got and how to stop it.' : shown.running ? 'Waiting for the first message.' : 'No message went out.';
    $('find').parentNode.hidden = stops.length < 6;
    if (!stops.length) return [];
    return [key, wanted.length ? el('div', { class: 'map' }, el('div', { class: 'me' }, el('div', {}, face(moodOf(s, false, answer(s)[1])), 'Your computer')), el('div', { class: 'rows' }, rows)) : el('p', { class: 'empty', text: 'No server matches.' })];
  }

  // --- what got out -----------------------------------------------------------

  // The same facts as the map, told thing by thing, worst first.
  function groups(s) {
    const active = s.leaks.filter((l) => l.active);
    const asked = s.prompts.filter((p) => !p.redacted);
    return [
      ['leaked', 'Keys and passwords', 'Whoever holds one of these can act as you.', active.filter((l) => l.kind === 'secret')],
      ['leaked', 'Details about you', 'These say who you are, and let records about you be joined up.', active.filter((l) => l.kind !== 'secret' && l.severity === 'high')],
      ['ident', 'What identifies this computer', 'Sets this computer apart from every other one, so it can be recognised again.', active.filter((l) => l.severity === 'medium')],
      ['prompt', 'Inside AI questions', 'Part of what was asked, so the AI service could read it. AI tools often do this.', asked],
      ['minor', 'Small details', 'Less serious, but still about you.', active.filter((l) => l.severity === 'low')],
      ['stopped', 'Stopped before it left', 'Found in time and hidden or blocked, so no server got it.', [...s.leaks.filter((l) => !l.active), ...s.prompts.filter((p) => p.redacted)]],
    ].filter((g) => g[3].length);
  }

  function thing(stateName, item, n) {
    const id = `${stateName}:${n}:${item.label}`;
    const open = state.openThings.has(id);
    const all = item.destinations || (item.hosts || []).map((host) => ({ host, places: [], clients: [] }));
    const going = stateName === 'stopped' ? all : all.filter((d) => d.active !== false);
    const details = item.destinations ? item.destinations.map((d) => el('li', {}, el('b', { text: d.host }), ' ', el('span', { class: 'how', text: [
      ...d.places.map(inWords), d.clients.length ? `sent by ${d.clients.map(program).join('; ')}` : '',
      d.redacted === d.count ? 'hidden before sending' : d.blocked === d.count ? 'blocked' : d.stopped ? `${d.stopped} of ${d.count} stopped` : ''].filter(Boolean).join('; ') }))) : [];
    return el('li', {},
      el('div', { class: 'row' },
        el('div', { class: 'what' }, mark(stateName, sentence(easy(item.label))), item.belongs ? el('span', { class: 'how', text: `belongs to ${item.belongs}` }) : null),
        el('div', { class: 'to' }, el('span', { class: 'how', text: stateName === 'stopped' ? 'was going to' : 'went to' }), going.slice(0, 4).map((d) => hostLink(d.host)), going.length > 4 ? el('span', { class: 'how', text: `and ${plural(going.length - 4, 'other server')}` }) : null),
        details.length ? el('button', { type: 'button', class: 'link', 'data-k': `thing:${id}`, 'aria-expanded': String(open), onclick: () => { open ? state.openThings.delete(id) : state.openThings.add(id); renderView(); }, text: open ? 'Less' : 'Details' }) : el('span')),
      open ? el('div', { class: 'extra' }, WHY[item.kind] ? el('p', { text: WHY[item.kind] }) : null, el('ul', { class: 'where' }, details)) : null);
  }

  function renderGot() {
    const s = shown.summary;
    const found = groups(s);
    const group = (stateName, title, why, items) => el('div', { class: `group ${stateName}` }, el('h2', {}, el('span', { class: 'dot', 'aria-hidden': 'true' }), title), el('p', { class: 'why', text: why }), el('ul', { class: 'things' }, items));
    const out = found.map(([stateName, title, why, items]) => group(stateName, title, why, items.map((item, n) => thing(stateName, item, n))));
    if (s.credentials.length) {
      out.push(group('key', 'Keys used to sign in', 'Sent the way keys are meant to be sent.', s.credentials.map((c) => el('li', {}, el('div', { class: 'row' },
        el('div', { class: 'what' }, mark('key', easy(c.label)), c.leaked ? el('span', { class: 'how', text: 'also leaked, see above' }) : null),
        el('div', { class: 'to' }, el('span', { class: 'how', text: 'used at' }), c.hosts.slice(0, 4).map((h) => [hostLink(h.host), el('span', { class: 'how', text: h.verified ? 'its own service' : 'owner unknown' })]), c.hosts.length > 4 ? el('span', { class: 'how', text: `and ${plural(c.hosts.length - 4, 'other server')}` }) : null), el('span'))))));
    }
    const got = found.some(([stateName]) => stateName !== 'stopped');
    return [el('h1', { text: 'Your data' }), el('p', { class: 'lead', text: out.length ? (got ? 'What of yours was sent out, the most serious first.' : 'What of yours was found.') : shown.running ? 'Nothing of yours has been found yet.' : !s.totals.requests ? 'Nothing was sent, so there was nothing to find.' : s.totals.opaque === s.totals.requests ? 'Nothing could be read, so this is not known.' : 'Nothing of yours was found in what was read.' }), ...out];
  }

  // --- what to do -------------------------------------------------------------

  function stepsOf(s) {
    const active = s.leaks.filter((l) => l.active);
    const steps = [];
    const short = (items) => easy(andList(items.length > 4 ? [...items.slice(0, 3), `${items.length - 3} more`] : items));
    const add = (title, text, flags) => steps.push({ title, text, command: flags ? `blabbermouth ${flags} -- <your command>` : '' });
    const keys = [...new Set(active.filter((l) => l.kind === 'secret').map((l) => l.label))];
    if (keys.length) add(`Replace ${keys.length === 1 ? 'this key' : 'these keys'}.`, `${short(keys)} reached a server that had no need for ${keys.length === 1 ? 'it' : 'them'}. Make new ones and switch the old ones off.`);
    const coded = (places) => (places || []).length > 0 && places.every((p) => /\((base64|md5|sha1|sha256)\)$/.test(p));
    const hideable = [...new Set([...active.filter((l) => KINDS_REDACTED.includes(l.kind) && l.destinations.some((d) => d.active && !coded(d.places))), ...s.prompts.filter((p) => !p.redacted && KINDS_REDACTED.includes(p.kind))].map((x) => x.label))];
    if (hideable.length) add('Hide your details.', `This replaces ${short(hideable)} before anything leaves.`, '--redact');
    if (active.some((l) => l.severity !== 'low')) add(steps.length ? 'Or stop the leak completely.' : 'Stop the leak completely.', 'Messages that would leak are refused. The program may complain.', '--block');
    const bare = (hosts) => hosts.slice(0, 3).map((h) => h.replace(/:\d+$/, '')).join(',');
    const trackers = s.telemetry.map((t) => t.host).filter((host) => { const h = s.hosts.find((x) => x.host === host); return h && h.blocked < h.requests; });
    if (trackers.length) add('Cut off usage tracking.', `${short(trackers)} ${trackers.length === 1 ? 'looks' : 'look'} like usage tracking.`, `--deny ${bare(trackers)}`);
    const unknown = [...new Set(s.credentials.flatMap((c) => c.hosts.filter((h) => !h.verified).map((h) => h.host)))];
    if (unknown.length) add('Check who got a key.', `blabbermouth does not know whether ${short(unknown)} should have one. If you trust ${unknown.length === 1 ? 'it' : 'them'}, say so and it will be treated as the key’s own service.`, `--trust ${bare(unknown)}`);
    return steps;
  }
  const copied = { text: '', failed: false };
  async function copy(text) {
    copied.text = text;
    copied.failed = false;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // The older way, where the newer one is not allowed.
      const box = el('textarea', { style: 'position:fixed;top:0;opacity:0' });
      box.value = text;
      document.body.append(box);
      box.select();
      copied.failed = !document.execCommand('copy');
      box.remove();
    }
    renderView();
    setTimeout(() => { if (copied.text === text) { copied.text = ''; renderView(); } }, 2500);
  }
  function renderDo() {
    const steps = stepsOf(shown.summary);
    return [el('h1', { text: 'Fix it' }), el('p', { class: 'lead', text: steps.length ? 'In order of importance. Put your own command where it says so.' : 'Nothing to do for this run.' }),
      steps.length ? el('ol', { class: 'steps' }, steps.map((step) => el('li', {}, el('h2', { text: step.title }), el('p', { text: step.text }),
        step.command ? el('div', { class: 'cmd' }, el('code', { text: step.command }), el('button', { type: 'button', class: 'btn', 'data-k': `copy:${step.command}`, onclick: () => copy(step.command), text: copied.text !== step.command ? 'Copy' : copied.failed ? 'Select it to copy' : 'Copied' })) : null))) : null];
  }

  // --- all messages ---------------------------------------------------------

  const leaksIn = (r) => (r.findings || []).filter((f) => f.class === 'leak');

  function messageTable(list, withHost) {
    const first = shown.summary.startedAt ? Date.parse(shown.summary.startedAt) : null;
    const head = ['When', ...(withHost ? ['Server'] : []), 'What', 'Reply', 'Out', 'Back'];
    const rows = [];
    for (const r of list) {
      const found = r.findings || [];
      const reply = r.blocked ? 'blocked' : r.error && !r.status ? 'failed' : r.status === null || r.status === undefined ? (r.inspected ? '…' : '') : String(r.status);
      const open = state.openMessages.has(r.id);
      const labels = new Map();
      for (const f of found) if (f.class !== 'credential') labels.set(f.label, f.redacted || r.blocked ? 'stopped' : f.class === 'prompt' ? 'prompt' : f.severity === 'high' ? 'leaked' : f.severity === 'medium' ? 'ident' : 'minor');
      rows.push(el('tr', {},
        el('td', { text: first && r.t0 ? `+${((r.t0 - first) / 1000).toFixed(2)} s` : `${r.id}` }),
        withHost ? el('td', {}, el('div', { text: hostOf(r) }), r.client && !r.client.root ? el('div', { class: 'how', text: `by ${r.client.name}` }) : null) : null,
        el('td', {}, el('div', { class: 'path', title: r.path || '' }, el('button', { type: 'button', 'data-k': `msg:${withHost}:${r.id}`, 'aria-expanded': String(open), onclick: () => { open ? state.openMessages.delete(r.id) : state.openMessages.add(r.id); renderView(); }, text: r.inspected ? r.method : 'sealed' }), ' ', r.inspected ? r.path || '' : r.note || r.error || 'not read'),
          labels.size ? el('div', { class: 'things' }, [...labels].slice(0, 6).map(([label, c]) => el('span', { class: `thing ${c}`, text: easy(label) }))) : null),
        el('td', { class: r.blocked || r.status >= 400 || (r.error && !r.status) ? 'bad-status' : '', text: reply }),
        el('td', { class: 'num', text: bytes(r.reqBytes || 0) }), el('td', { class: 'num', text: bytes(r.resBytes || 0) })));
      if (open) {
        const kv = el('dl', { class: 'kv' });
        const add = (k, v) => { if (v !== undefined && v !== null && v !== '') kv.append(el('dt', { text: k }), el('dd', { text: String(v) })); };
        add('address', `${r.protocol}://${hostOf(r)}${r.path || ''}`);
        add('sent by', r.client ? `${program((r.client.chain || [r.client.name]).join(' ← '))} (process ${r.client.pid})` : '');
        add('took', duration(r.dur));
        add('sent as', r.reqContentType);
        add('reply as', r.resContentType);
        add('protocol', r.inspected ? `HTTP/${r.httpVersion}` : 'sealed connection');
        add('identifier fields', (r.ids || []).join(', '));
        add('note', r.note);
        add('error', r.error);
        for (const f of found) add(f.class === 'leak' ? 'found' : f.class === 'prompt' ? 'in the question' : 'key', `${easy(f.label)}, ${placeOf(f)}${f.count > 1 ? `, ${f.count} times` : ''}${f.redacted ? ', hidden before sending' : ''}`);
        rows.push(el('tr', { class: 'detail' }, el('td', { colspan: head.length }, kv)));
      }
    }
    return el('div', { class: 'scroll' }, el('table', {}, el('thead', {}, el('tr', {}, head.map((h) => el('th', { class: h === 'Out' || h === 'Back' ? 'num' : '', text: h })))), el('tbody', {}, rows)));
  }

  function renderMessages() {
    const needle = state.filter.toLowerCase();
    const all = [...shown.records.values()].sort((a, b) => a.id - b.id);
    const list = all.filter((r) => {
      if (state.flagged && !leaksIn(r).length && !r.blocked) return false;
      return !needle || [hostOf(r), r.path, r.method, r.client && r.client.name, ...(r.findings || []).flatMap((f) => [f.label, easy(f.label)])].some((v) => v && String(v).toLowerCase().includes(needle));
    });
    const total = shown.summary.totals.requests;
    const shownList = list.slice(-MAX_MESSAGES);
    $('count').textContent = `${shownList.length} of ${total}${total > all.length ? ` (the last ${all.length} are kept)` : ''}`;
    return list.length ? [messageTable(shownList, true)] : [el('p', { class: 'empty', text: all.length ? 'No message matches.' : 'No message yet.' })];
  }

  // --- saved runs -----------------------------------------------------------

  async function ask(route, options) {
    const res = await fetch(route, options);
    if (!res.ok) throw new Error((await res.text()).trim() || `error ${res.status}`);
    return res.json();
  }
  async function loadRuns() {
    try {
      runs.list = await ask('runs');
      runs.error = '';
    } catch (err) {
      runs.error = `The saved runs could not be read (${err.message}).`;
    }
    renderRuns();
  }
  async function openRun(id) {
    try {
      const run = await ask(`run?id=${encodeURIComponent(id)}`);
      show({ id, summary: run.summary, records: new Map(run.records.map((r) => [r.id, r])), running: false });
      go('overview');
    } catch (err) {
      runs.error = `That run could not be opened (${err.message}).`;
      loadRuns();
    }
  }
  async function remove(id) {
    runs.busy = true;
    renderRuns();
    let failed = '';
    try {
      await ask('delete', { method: 'POST', headers: { 'content-type': 'application/json', 'x-blabbermouth': 'delete' }, body: JSON.stringify({ id }) });
      if (shown !== own && (id === 'all' || shown.id === id)) show(own);
    } catch (err) {
      failed = `Not deleted (${err.message}).`;
    }
    runs.busy = false;
    runs.confirm = null;
    await loadRuns();
    if (failed) {
      runs.error = failed;
      renderRuns();
    }
  }
  // Deleting is two clicks: the first turns the buttons into a question.
  function deleting(id, question) {
    const focusOn = () => { const b = document.querySelector('[data-k="keep"]'); if (b) b.focus(); };
    if (runs.confirm !== id) return [el('button', { class: 'btn red', 'data-k': `del:${id}`, onclick: () => { runs.confirm = id; renderRuns(); focusOn(); }, text: id === 'all' ? 'Delete all' : 'Delete' })];
    return [el('span', { class: 'ask', text: question }),
      el('button', { class: 'btn red solid', disabled: runs.busy, onclick: () => remove(id), text: id === 'all' ? 'Yes, delete all' : 'Yes, delete' }),
      el('button', { class: 'btn', 'data-k': 'keep', disabled: runs.busy, onclick: () => { runs.confirm = null; renderRuns(); }, text: 'Keep' })];
  }
  const VERDICT_WIRE = { blabbermouth: 'leaked', chatty: 'ident', unseen: 'dark', 'tight-lipped': 'clean', silent: 'clean' };
  function renderRuns() {
    const box = $('page-runs');
    if (state.page !== 'runs') return;
    const list = runs.list || [];
    box.replaceChildren(el('div', { class: 'runs' },
      el('h1', { text: 'Saved runs' }),
      el('p', { class: 'lead', text: 'Reports kept on this computer, the last 20. They hold where things went and what kind of thing it was, never the things themselves.' }),
      runs.error ? el('p', { class: 'err', role: 'alert', text: runs.error }) : null,
      runs.list === null && !runs.error ? el('p', { class: 'empty', text: 'Reading…' }) : null,
      runs.list !== null && !list.length ? el('p', { class: 'empty', text: 'None saved yet. Watch a command and it will be kept here.' }) : null,
      list.map((run) => el('div', { class: 'run' }, wire(run.verdict === 'tight-lipped' && !run.quiet ? 'minor' : VERDICT_WIRE[run.verdict] || 'dark'),
        el('div', {}, el('div', { class: 'c', text: run.command || 'unreadable run' }), el('div', { class: 'd', text: [when(run.startedAt), answer(run)[0].toLowerCase(), run.requests === null ? '' : plural(run.requests, 'message')].filter(Boolean).join(', ') })),
        el('div', { class: 'acts' }, runs.confirm === run.id ? null : el('button', { class: 'btn', disabled: run.requests === null, onclick: () => openRun(run.id), text: 'Open' }), deleting(run.id, 'Delete for good?')))),
      list.length > 1 ? el('div', { class: 'foot' }, deleting('all', `Delete all ${list.length} for good?`)) : null));
  }

  // --- putting it together --------------------------------------------------

  function renderView() {
    const focused = document.activeElement && document.activeElement.getAttribute('data-k');
    document.body.classList.toggle('running', !!shown.running);
    renderNav();
    for (const [id] of PAGES) $(`page-${id}`).hidden = id !== state.page;
    if (state.page === 'runs') renderRuns();
    else if (shown.summary) {
      const page = { overview: renderOverview, data: renderGot, fix: renderDo }[state.page];
      if (page) $(`page-${state.page}`).replaceChildren(...page().filter(Boolean));
      else if (state.page === 'servers') $('server-list').replaceChildren(...renderMap().filter(Boolean));
      else $('list').replaceChildren(...renderMessages());
    }
    if (focused) for (const b of document.querySelectorAll('[data-k]')) if (b.getAttribute('data-k') === focused) b.focus({ preventScroll: true });
  }
  function render() {
    renderTop();
    renderView();
  }
  function show(run) {
    shown = run;
    state.open.clear();
    state.openThings.clear();
    state.openMessages.clear();
    state.only = null;
    render();
  }

  $('filter').addEventListener('input', (e) => { state.filter = e.target.value; renderView(); });
  $('find').addEventListener('input', (e) => { state.find = e.target.value; renderView(); });
  $('flagged').addEventListener('change', (e) => { state.flagged = e.target.checked; renderView(); });

  $('bell').addEventListener('click', () => openNotes($('notes-panel').hidden));
  const closeNotes = () => { if (!$('notes-panel').hidden) { openNotes(false); $('bell').focus(); } };
  $('notes-close').addEventListener('click', closeNotes);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeNotes(); });

  const root = document.documentElement;
  // Light unless dark was asked for.
  const isDark = () => root.dataset.theme === 'dark';
  const themeLabel = () => { $('theme').replaceChildren(isDark() ? 'Light' : 'Dark', el('span', { class: 'wide', text: ' theme' })); };
  try {
    const kept = localStorage.getItem('blabbermouth-theme');
    if (kept === 'light' || kept === 'dark') root.dataset.theme = kept;
  } catch { /* no storage here */ }
  $('theme').addEventListener('click', () => {
    root.dataset.theme = isDark() ? 'light' : 'dark';
    try { localStorage.setItem('blabbermouth-theme', root.dataset.theme); } catch { /* not kept */ }
    themeLabel();
  });
  themeLabel();

  $('logo').replaceChildren(logo());
  window.addEventListener('hashchange', followHash);
  if (available().includes(location.hash.slice(1))) state.page = location.hash.slice(1);
  render();
  if (state.page === 'runs') loadRuns();

  if (data.live) {
    const source = new EventSource('events');
    source.addEventListener('update', (event) => {
      const update = JSON.parse(event.data);
      own.summary = update.summary;
      own.running = update.running;
      for (const r of update.records || []) own.records.set(r.id, r);
      // A dashboard left open all day keeps the recent messages, like the proxy does.
      if (own.records.size > 6000) {
        const ids = [...own.records.keys()].sort((a, b) => a - b);
        for (const id of ids.slice(0, ids.length - 5000)) own.records.delete(id);
      }
      if (shown === own) render();
      if (!update.running) document.title = `${update.summary.verdictWord} · blabbermouth`;
    });
    source.onerror = () => {
      if (!own.running) return source.close();
      own.running = false;
      own.lost = true;
      if (shown === own) render();
    };
  }
})(function layoutGraph(stops, { narrow = false, max = 12 } = {}) {
  const many = stops.length > max;
  const picked = many ? stops.slice(0, max - 1) : stops.slice();
  const rest = stops.slice(picked.length);
  const nodes = picked.map((stop) => ({ host: stop.host, state: stop.state, sent: stop.sent || 0, requests: stop.requests || 0, blocked: stop.blocked || 0, more: 0 }));
  if (rest.length) {
    nodes.push({
      host: null, more: rest.length, state: rest[0].state,
      sent: rest.reduce((n, s) => n + (s.sent || 0), 0), requests: rest.reduce((n, s) => n + (s.requests || 0), 0), blocked: rest.reduce((n, s) => n + (s.blocked || 0), 0),
    });
  }
  const most = Math.max(1, ...nodes.map((n) => n.sent));
  const busiest = Math.max(1, ...nodes.map((n) => n.requests));
  // Thickness by bytes sent, on a log scale so a small leak still shows.
  const thickness = (sent) => Math.round((2 + 12 * (Math.log(1 + sent) / Math.log(1 + most))) * 10) / 10;
  // A blocked message sent nothing, but the line to its wall should still show.
  const width = (node) => (node.state === 'stopped' ? Math.max(5, thickness(node.sent)) : thickness(node.sent));
  const radius = (requests) => Math.round((7 + 7 * Math.sqrt(requests / busiest)) * 10) / 10;
  const round = (n) => Math.round(n * 10) / 10;
  // Too long: keep both ends, since the start tells servers apart and the end says whose they are.
  const cut = (text, room) => (text.length > room ? `${text.slice(0, Math.ceil((room - 1) / 2))}…${text.slice(text.length - Math.floor((room - 1) / 2))}` : text);
  const label = (node, room) => (node.more ? `${node.more} more server${node.more === 1 ? '' : 's'}` : cut(node.host, room));
  // A stopped message ends at a wall short of the server.
  const STOP_AT = 0.62;

  if (narrow) {
    const row = 46;
    const wide = 360;
    const height = Math.max(150, nodes.length * row + 30);
    const me = { x: 48, y: height / 2, r: 34 };
    const nx = 156;
    for (const [i, node] of nodes.entries()) {
      node.r = radius(node.requests);
      node.x = nx;
      node.y = round(15 + row / 2 + i * row);
      node.w = width(node);
      node.label = label(node, 23);
      node.lx = nx + node.r + 9;
      node.ly = node.y;
      node.anchor = 'start';
      const sx = me.x + me.r;
      const ex = node.state === 'stopped' ? round(nx - node.r - 30) : round(nx - node.r);
      const mid = round((sx + ex) / 2);
      node.d = `M${sx} ${round(me.y)} C${mid} ${round(me.y)} ${mid} ${node.y} ${ex} ${node.y}`;
      node.wall = node.state === 'stopped' ? { x1: ex + 6, y1: round(node.y - 11), x2: ex + 6, y2: round(node.y + 11) } : null;
    }
    return { width: wide, height, me, nodes };
  }

  const wide = 920;
  const height = nodes.length > 8 ? 520 : 440;
  const me = { x: wide / 2, y: height / 2, r: 54 };
  const rx = wide / 2 - 232;
  const ry = height / 2 - 52;
  for (const [i, node] of nodes.entries()) {
    // From the top, clockwise, the worst first. One server sits to the right.
    const angle = nodes.length === 1 ? 0 : -Math.PI / 2 + (2 * Math.PI * i) / nodes.length;
    const cos = Math.cos(angle);
    const sin = Math.sin(angle);
    node.r = radius(node.requests);
    node.x = round(me.x + rx * cos);
    node.y = round(me.y + ry * sin);
    node.w = width(node);
    node.label = label(node, 28);
    const side = Math.abs(cos) < 0.25 ? 0 : Math.sign(cos);
    node.anchor = side > 0 ? 'start' : side < 0 ? 'end' : 'middle';
    node.lx = round(node.x + side * (node.r + 10));
    node.ly = round(side ? node.y : node.y + Math.sign(sin || -1) * (node.r + 16));
    const len = Math.hypot(node.x - me.x, node.y - me.y);
    const ux = (node.x - me.x) / len;
    const uy = (node.y - me.y) / len;
    const from = me.r + 4;
    const to = node.state === 'stopped' ? from + (len - from - node.r) * STOP_AT : len - node.r;
    node.d = `M${round(me.x + ux * from)} ${round(me.y + uy * from)} L${round(me.x + ux * to)} ${round(me.y + uy * to)}`;
    node.wall = node.state === 'stopped' ? { x1: round(me.x + ux * (to + 6) - uy * 12), y1: round(me.y + uy * (to + 6) + ux * 12), x2: round(me.x + ux * (to + 6) + uy * 12), y2: round(me.y + uy * (to + 6) - ux * 12) } : null;
  }
  return { width: wide, height, me, nodes };
}, function layoutTimeline(messages, order, { narrow = false, lanes: most = 8, start } = {}) {
  const timed = messages.filter((m) => typeof m.t0 === 'number' && Number.isFinite(m.t0));
  if (timed.length < 2) return null;
  const first = typeof start === 'number' && start <= Math.min(...timed.map((m) => m.t0)) ? start : Math.min(...timed.map((m) => m.t0));
  const span = Math.max(1, Math.max(...timed.map((m) => m.t0)) - first);
  const seen = new Set(timed.map((m) => m.host));
  const hosts = order.filter((h) => seen.has(h));
  for (const m of timed) if (!hosts.includes(m.host)) hosts.push(m.host);
  const own = hosts.length > most ? hosts.slice(0, most - 1) : hosts;
  const others = hosts.length > own.length;
  const names = [...own, ...(others ? [null] : [])];
  const width = narrow ? 360 : 920;
  // On a phone each server's name sits above its row, so it keeps its room.
  const left = narrow ? 14 : 230;
  const right = narrow ? 14 : 18;
  const lane = narrow ? 46 : 34;
  const top = narrow ? 4 : 12;
  const height = top + names.length * lane + 34;
  const round = (n) => Math.round(n * 10) / 10;
  const x = (t) => round(left + ((t - first) / span) * (width - left - right));
  const dotY = (i) => round(top + lane * i + (narrow ? 32 : lane / 2));
  const laneOf = (host) => { const i = own.indexOf(host); return i === -1 ? own.length : i; };
  const cut = (text, room) => (text.length > room ? `${text.slice(0, Math.ceil((room - 1) / 2))}…${text.slice(text.length - Math.floor((room - 1) / 2))}` : text);
  return {
    width, height, left, right, span,
    lanes: names.map((host, i) => ({
      host, label: host === null ? `${hosts.length - own.length} other servers` : cut(host, narrow ? 40 : 30), y: dotY(i),
      lx: narrow ? left : left - 12, ly: narrow ? round(dotY(i) - 17) : dotY(i), anchor: narrow ? 'start' : 'end',
    })),
    dots: timed.map((m) => ({ id: m.id, host: m.host, state: m.state, at: m.t0 - first, x: x(m.t0), y: dotY(laneOf(m.host)) })),
    ticks: [0, 0.5, 1].map((f) => ({ at: Math.round(span * f), x: round(left + f * (width - left - right)) })),
    axis: round(top + names.length * lane + 6),
  };
}, function stateOfMessage(r) {
  const found = (r.findings || []).filter((f) => f.class !== 'credential');
  if (r.blocked || (found.length && found.every((f) => f.redacted))) return found.length || r.blocked ? 'stopped' : 'clean';
  const live = found.filter((f) => !f.redacted);
  if (live.some((f) => f.class === 'leak' && f.severity === 'high')) return 'leaked';
  if (live.some((f) => f.class === 'leak' && f.severity === 'medium')) return 'ident';
  if (live.some((f) => f.class === 'prompt')) return 'prompt';
  if (live.some((f) => f.class === 'leak')) return 'minor';
  if ((r.findings || []).some((f) => f.class === 'credential' && !f.verified)) return 'key';
  if (found.length) return 'stopped';
  return r.inspected === false ? 'dark' : 'clean';
});