// <perm-manager api="/api/perm" login="/auth/login" refresh="/auth/api/refresh" tab="users|roles" theme="auto|light|dark"></perm-manager>
// <script type="module" src="/api/perm/ui/perm-manager.js"></script>
// Theme: perm-manager { --pm-primary: #0969da; --pm-accent: #0969da; --pm-radius: 4px; }

const BASE = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const CSS = new URL('perm-manager.css', import.meta.url).href;
const ACTIONS = ['view', 'create', 'edit', 'delete'];
const ROOT_ACTIONS = ['manage', '*'];
const PAGE = 25;

const PATHS = {
  search: '<circle cx="7" cy="7" r="4.25"/><path d="m10.25 10.25 3.5 3.5"/>',
  pencil: '<path d="M10.5 2.75 13.25 5.5 6 12.75l-3.25.5.5-3.25z"/>',
  key: '<circle cx="5.25" cy="10.75" r="2.5"/><path d="m7 9 6-6m-2 2 1.5 1.5M9.5 4.5 11 6"/>',
  trash: '<path d="M2.75 4.25h10.5M6.25 4.25v-1.5h3.5v1.5M4.25 4.25l.6 9h6.3l.6-9M6.75 6.75v4M9.25 6.75v4"/>',
  lock: '<rect x="3.25" y="7" width="9.5" height="6.75" rx="1.25"/><path d="M5.25 7V5a2.75 2.75 0 0 1 5.5 0v2"/>',
  down: '<path d="m4.5 6.25 3.5 3.5 3.5-3.5"/>',
  x: '<path d="m4.25 4.25 7.5 7.5m0-7.5-7.5 7.5"/>',
  check: '<path d="m3.25 8.5 3 3 6.5-6.5"/>',
  people: '<circle cx="6" cy="5.25" r="2.5"/><path d="M1.75 13.25a4.25 4.25 0 0 1 8.5 0M10.5 2.9a2.5 2.5 0 0 1 0 4.7M12 9.4a4.25 4.25 0 0 1 2.25 3.85"/>',
  shield: '<path d="M8 1.75 13.25 3.5v4.1c0 3.1-2.2 5.5-5.25 6.65C4.95 13.1 2.75 10.7 2.75 7.6V3.5z"/>',
  right: '<path d="m6.25 4.5 3.5 3.5-3.5 3.5"/>',
};
const icon = (name, size = 16) => `<svg class="ic" viewBox="0 0 16 16" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PATHS[name]}</svg>`;
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const initials = u => (u.username || u.email || '?').replace(/[^a-z0-9]/gi, '').slice(0, 2) || '?';
const avatar = (u, cls = '') => `<span class="avatar ${cls}" aria-hidden="true">${esc(initials(u))}</span>`;
const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
const genPassword = () => {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%';
  return [...crypto.getRandomValues(new Uint32Array(16))].map(n => a[n % a.length]).join('');
};

class PermManager extends HTMLElement {
  constructor() {
    super();
    this.sr = this.attachShadow({ mode: 'open' });
    this.s = {
      status: 'loading', tab: this.getAttribute('tab') === 'roles' ? 'roles' : 'users',
      me: null, roles: [], users: [], q: '', roleFilter: '', pageNum: 0,
      sel: new Set(), pop: null, role: null, extra: {}, overlay: null, flash: null,
    };
    this.sr.addEventListener('click', e => this.onClick(e));
    this.sr.addEventListener('submit', e => this.onSubmit(e));
    this.sr.addEventListener('change', e => this.onChange(e));
    this.sr.addEventListener('input', e => {
      if (e.target.dataset.bind === 'q') { this.s.q = e.target.value; this.s.pageNum = 0; this.renderMain(); }
    });
    this.sr.addEventListener('keydown', e => {
      if (e.key !== 'Escape') return;
      if (this.s.overlay) this.closeDialog();
      else if (this.s.pop) { this.s.pop = null; this.renderMain(); }
    });
  }

  get api() { return (this.getAttribute('api') || BASE).replace(/\/$/, ''); }
  connectedCallback() { this.load(); }

  async req(method, path, body, retried) {
    const res = await fetch(this.api + path, {
      method, credentials: 'same-origin',
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401 && !retried && await this.renew()) return this.req(method, path, body, true);
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && this.s.status === 'ready') throw Object.assign(new Error('Your session expired. Sign in again.'), { status: 401 });
    if (!res.ok) throw Object.assign(new Error(data.error || res.statusText), { status: res.status });
    return data;
  }

  renew() {
    const url = this.getAttribute('refresh');
    if (!url) return Promise.resolve(false);
    this.renewing ||= fetch(url, { method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(r => r.ok, () => false)
      .finally(() => setTimeout(() => { this.renewing = null; }, 1000));
    return this.renewing;
  }

  async load() {
    try {
      this.s.me = await this.req('GET', '/me');
      if (this.s.me.manage) { await this.refresh(); this.s.status = 'ready'; } else this.s.status = 'forbidden';
    } catch (err) {
      this.s.status = err.status === 401 ? 'login' : 'error';
      this.s.error = err.message;
    }
    this.render();
  }

  async refresh() {
    const [r, u] = await Promise.all([this.req('GET', '/roles'), this.req('GET', '/users')]);
    const order = this.me.builtin || [];
    const rank = n => (order.includes(n) ? order.indexOf(n) : order.length);
    this.s.roles = (r.roles || []).sort((a, b) => rank(a.name) - rank(b.name) || a.name.localeCompare(b.name));
    this.s.users = (u.users || []).sort((a, b) => (a.email || '').localeCompare(b.email || ''));
    const ids = new Set(this.s.users.map(x => x.id));
    this.s.sel = new Set([...this.s.sel].filter(id => ids.has(id)));
    if (!this.roleByName(this.s.role)) this.s.role = null;
  }

  // rules (server enforces the same)
  get me() { return this.s.me; }
  isRoot() { return !!this.me?.root; }
  rootRole() { return this.me?.protected?.[0] || 'root'; }
  builtin(n) { return (this.me?.builtin || []).includes(n); }
  protectedRole(n) { return (this.me?.protected || []).includes(n); }
  dynamicRole(n) { return (this.me?.dynamic || []).includes(n); }
  roleLocked(n) { return n === this.rootRole() || (!this.isRoot() && this.builtin(n)); }
  isSelf(u) { return u.id === this.me.user?.id; }
  strongRole(n, seen = new Set()) {
    if (seen.has(n)) return false;
    seen.add(n);
    const r = this.roleByName(n);
    return this.protectedRole(n) || (r?.permissions || []).some(p => !ACTIONS.includes(p.action)) || (r?.inherits || []).some(p => this.strongRole(p, seen));
  }
  userLocked(u) { return !this.isRoot() && !this.isSelf(u) && (u.roles || []).some(r => this.strongRole(r)); }
  selectable(u) { return !this.userLocked(u) && !this.isSelf(u); }
  canAssign(n) { return !this.dynamicRole(n) && (this.isRoot() || !this.strongRole(n)); }
  assignableRoles() { return this.s.roles.filter(r => !this.dynamicRole(r.name)); }
  actions() { return this.isRoot() ? [...ACTIONS, ...ROOT_ACTIONS] : ACTIONS; }
  roleByName(n) { return this.s.roles.find(r => r.name === n); }
  userById(id) { return this.s.users.find(u => u.id === id); }
  members(n) { return this.s.users.filter(u => (u.roles || []).includes(n)); }

  effective(name, seen = new Set()) {
    if (seen.has(name)) return [];
    seen.add(name);
    const r = this.roleByName(name);
    if (!r) return [];
    const out = (r.permissions || []).map(p => ({ ...p, from: name }));
    for (const parent of r.inherits || []) out.push(...this.effective(parent, seen));
    return out;
  }

  // mutations
  async run(fn, ok, { keepPop = false } = {}) {
    try {
      await fn();
      await this.refresh();
      this.s.overlay = null;
      if (!keepPop) this.s.pop = null;
      this.s.flash = ok ? { text: ok, kind: 'ok' } : null;
      this.render();
      return true;
    } catch (err) {
      await this.refresh().catch(() => {});
      this.s.flash = { text: err.message, kind: 'err' };
      if (this.s.overlay) { this.renderMain(); this.renderDialog(); } else this.render();
      return false;
    }
  }

  async each(ids, fn) {
    const failed = [];
    for (const id of ids) {
      try { await fn(id); } catch (err) { failed.push(`${this.userById(id)?.email || id}: ${err.message}`); }
    }
    if (failed.length) throw new Error(failed.join('; '));
  }

  openDialog(o) { this.s.overlay = o; this.s.pop = null; this.renderMain(); this.renderDialog(); }
  closeDialog() { this.s.overlay = null; this.renderDialog(); }

  onClick(e) {
    if (e.target.classList.contains('backdrop')) return this.closeDialog();
    const b = e.target.closest('[data-do]');
    if (this.s.pop && !e.target.closest('.popover') && b?.dataset.do !== 'pop') {
      this.s.pop = null;
      if (!['INPUT', 'SELECT'].includes(e.target.tagName)) this.renderMain();
    }
    if (!b || b.tagName === 'INPUT' || b.tagName === 'SELECT') return;
    const d = b.dataset, s = this.s;
    const user = d.user && this.userById(d.user);
    switch (d.do) {
      case 'tab': s.tab = d.tab; s.q = ''; s.pageNum = 0; s.pop = null; s.flash = null; return this.render();
      case 'dismiss': s.flash = null; return this.renderMain();
      case 'close': return this.closeDialog();
      case 'page': s.pageNum += Number(d.dir); return this.renderMain();
      case 'pop': s.pop = s.pop === d.user ? null : d.user; return this.renderMain();
      case 'toggle-role': {
        const has = (user.roles || []).includes(d.role), id = encodeURIComponent(user.id);
        return this.run(() => has ? this.req('DELETE', `/users/${id}/roles/${encodeURIComponent(d.role)}`) : this.req('POST', `/users/${id}/roles`, { role: d.role }),
          `${has ? 'Removed' : 'Added'} ${d.role} ${has ? 'from' : 'to'} ${user.email}`, { keepPop: true });
      }
      case 'add-user': return this.openDialog({ type: 'user' });
      case 'edit-user': return this.openDialog({ type: 'user', id: d.user });
      case 'password': return this.openDialog({ type: 'password', id: d.user });
      case 'remove-user': return this.openDialog({ type: 'remove', ids: [d.user] });
      case 'bulk-remove': return this.openDialog({ type: 'remove', ids: [...s.sel] });
      case 'clear-sel': s.sel.clear(); return this.renderMain();
      case 'gen': { const i = b.closest('.pw').querySelector('input'); i.type = 'text'; i.value = genPassword(); i.select(); return; }
      case 'peek': { const i = b.closest('.pw').querySelector('input'); i.type = i.type === 'password' ? 'text' : 'password'; b.textContent = i.type === 'password' ? 'Show' : 'Hide'; return; }
      case 'confirm-remove': {
        const ids = s.overlay.ids;
        b.disabled = true;
        return this.run(() => this.each(ids, id => this.req('DELETE', `/users/${encodeURIComponent(id)}`)).finally(() => ids.forEach(id => s.sel.delete(id))),
          ids.length === 1 ? `Removed ${this.userById(ids[0])?.email}` : `Removed ${plural(ids.length, 'user')}`);
      }
      case 'open-role': s.role = d.role; s.flash = null; return this.renderMain();
      case 'back': s.role = null; return this.renderMain();
      case 'new-role': return this.openDialog({ type: 'role' });
      case 'delete-role': return this.openDialog({ type: 'delete-role', role: d.role });
      case 'confirm-delete-role': b.disabled = true; return this.run(() => this.req('DELETE', `/roles/${encodeURIComponent(s.overlay.role)}`), `Deleted role ${s.overlay.role}`);
      case 'remove-member':
        return this.run(() => this.req('DELETE', `/users/${encodeURIComponent(d.user)}/roles/${encodeURIComponent(d.role)}`), `Removed ${user?.email} from ${d.role}`);
    }
  }

  onChange(e) {
    const t = e.target, d = t.dataset, s = this.s;
    if (d.bind === 'roleFilter') { s.roleFilter = t.value; s.pageNum = 0; return this.renderMain(); }
    if (d.do === 'sel') { t.checked ? s.sel.add(d.user) : s.sel.delete(d.user); return this.renderMain(); }
    if (d.do === 'sel-all') {
      for (const u of this.pageUsers().filter(u => this.selectable(u))) t.checked ? s.sel.add(u.id) : s.sel.delete(u.id);
      return this.renderMain();
    }
    if (d.do === 'bulk-add' || d.do === 'bulk-drop') {
      const role = t.value, add = d.do === 'bulk-add';
      if (!role) return;
      const ids = [...s.sel].filter(id => add !== (this.userById(id)?.roles || []).includes(role));
      return this.run(() => this.each(ids, id => add
        ? this.req('POST', `/users/${encodeURIComponent(id)}/roles`, { role })
        : this.req('DELETE', `/users/${encodeURIComponent(id)}/roles/${encodeURIComponent(role)}`)),
      `${add ? 'Added' : 'Removed'} ${role} ${add ? 'to' : 'from'} ${plural(ids.length, 'user')}`);
    }
    if (d.do === 'cell') {
      const body = { subject: d.role, object: d.obj, action: d.act };
      return this.run(() => this.req(t.checked ? 'POST' : 'DELETE', '/policies', body), `${t.checked ? 'Granted' : 'Revoked'} ${d.obj}:${d.act} on ${d.role}`);
    }
  }

  async onSubmit(e) {
    e.preventDefault();
    const f = e.target, d = new FormData(f), s = this.s, kind = f.dataset.form;
    const btn = f.querySelector('[type=submit]');
    const busy = async job => { if (btn) btn.disabled = true; if (!(await job()) && btn) btn.disabled = false; };
    if (kind === 'user') {
      const id = f.dataset.id, email = d.get('email').trim(), username = d.get('username').trim(), want = d.getAll('roles');
      return busy(() => this.run(async () => {
        if (!id) return this.req('POST', '/users', { email, username, password: d.get('password'), roles: want });
        const u = this.userById(id), uid = encodeURIComponent(id);
        if (this.me.users_admin && (email !== u.email || username !== u.username)) await this.req('PATCH', `/users/${uid}`, { email, username });
        const have = u.roles || [];
        for (const r of want.filter(r => !have.includes(r))) await this.req('POST', `/users/${uid}/roles`, { role: r });
        for (const r of have.filter(r => !want.includes(r) && this.canAssign(r))) await this.req('DELETE', `/users/${uid}/roles/${encodeURIComponent(r)}`);
      }, id ? `Saved ${email}` : `Added ${email}`));
    }
    if (kind === 'password') {
      return busy(() => this.run(() => this.req('PUT', `/users/${encodeURIComponent(f.dataset.id)}/password`, { password: d.get('password') }),
        `Password changed for ${this.userById(f.dataset.id)?.email}. Their sessions were signed out.`));
    }
    if (kind === 'role') {
      const name = d.get('name').trim();
      return busy(() => this.run(async () => {
        await this.req('POST', '/roles', { name, description: d.get('description').trim(), inherits: d.getAll('inherits'), permissions: [] });
        s.tab = 'roles'; s.role = name;
      }, `Created role ${name}. Add permissions below.`));
    }
    if (kind === 'object') {
      const obj = d.get('object').trim();
      if (obj) { (s.extra[f.dataset.role] ||= []).push(obj); this.renderMain(); }
      return;
    }
    if (kind === 'member') {
      const id = d.get('user');
      if (id) return this.run(() => this.req('POST', `/users/${encodeURIComponent(id)}/roles`, { role: f.dataset.role }), `Added ${this.userById(id)?.email} to ${f.dataset.role}`);
    }
  }

  // render
  render() {
    const s = this.s, me = this.me;
    if (s.status !== 'ready') {
      const login = this.getAttribute('login');
      const body = {
        loading: '<div class="empty">Loading…</div>',
        login: `<div class="empty"><strong>Sign in required</strong>${login ? `<a href="${esc(login)}">Sign in</a> with an admin account.` : 'Sign in with an admin account.'}</div>`,
        forbidden: `<div class="empty"><strong>You don't have access</strong>Signed in as ${esc(me?.user?.email || '')}. Ask an admin or root user.</div>`,
        error: `<div class="empty"><strong>Couldn't load</strong>${esc(s.error)}</div>`,
      }[s.status];
      this.sr.innerHTML = `<link rel="stylesheet" href="${CSS}"><div class="box">${body}</div>`;
      return;
    }
    const tab = (id, ic, label, n) => `<button class="tab" role="tab" data-do="tab" data-tab="${id}" aria-selected="${s.tab === id}">${icon(ic)}${label}<span class="counter">${n}</span></button>`;
    this.sr.innerHTML = `<link rel="stylesheet" href="${CSS}">
      <div class="head"><h1>Access</h1>
        <div class="whoami">${avatar(me.user || {}, 'sm')}${esc(me.user?.email)}<span class="label">${me.root ? 'root' : 'admin'}</span></div></div>
      <nav class="tabs" role="tablist">${tab('users', 'people', 'Users', s.users.length)}${tab('roles', 'shield', 'Roles', s.roles.length)}</nav>
      <div class="main"></div><div class="layer"></div>`;
    this.renderMain();
    this.renderDialog();
  }

  renderMain() {
    const main = this.sr.querySelector('.main');
    if (!main) return;
    const focused = this.sr.activeElement?.dataset?.bind === 'q';
    const f = this.s.flash;
    const flash = f ? `<div class="flash ${f.kind}" role="status"><div class="grow">${esc(f.text)}</div><button class="btn-icon btn" data-do="dismiss" aria-label="Dismiss">${icon('x')}</button></div>` : '';
    main.innerHTML = flash + (this.s.tab === 'users' ? this.usersView() : this.s.role ? this.roleView(this.roleByName(this.s.role)) : this.rolesView());
    for (const [k, n] of [['users', this.s.users.length], ['roles', this.s.roles.length]]) {
      const c = this.sr.querySelector(`[data-tab=${k}] .counter`);
      if (c) c.textContent = n;
    }
    const all = main.querySelector('[data-do=sel-all]');
    if (all && this.s.sel.size && !all.checked) all.indeterminate = true;
    if (focused) {
      const q = main.querySelector('[data-bind=q]');
      if (q) { q.focus(); q.setSelectionRange(q.value.length, q.value.length); }
    }
  }

  match(...fields) {
    const q = this.s.q.trim().toLowerCase();
    return !q || fields.some(f => String(f || '').toLowerCase().includes(q));
  }

  filteredUsers() {
    const s = this.s;
    return s.users.filter(u => this.match(u.email, u.username, u.id, ...(u.roles || []))
      && (!s.roleFilter || (u.roles || []).includes(s.roleFilter) || (s.roleFilter === this.me.default && !(u.roles || []).length)));
  }

  pageUsers() {
    const list = this.filteredUsers(), s = this.s;
    s.pageNum = Math.max(0, Math.min(s.pageNum, Math.ceil(list.length / PAGE) - 1));
    return list.slice(s.pageNum * PAGE, s.pageNum * PAGE + PAGE);
  }

  usersView() {
    const s = this.s, me = this.me;
    const list = this.filteredUsers(), rows = this.pageUsers();
    const pages = Math.max(1, Math.ceil(list.length / PAGE));
    const pickable = rows.filter(u => this.selectable(u));
    const allOn = pickable.length > 0 && pickable.every(u => s.sel.has(u.id));
    const n = s.sel.size;
    const opts = (filter) => this.assignableRoles().filter(r => this.canAssign(r.name)).filter(filter).map(r => `<option value="${esc(r.name)}">${esc(r.name)}</option>`).join('');
    const head = n
      ? `<div class="box-head selecting">
          <input type="checkbox" data-do="sel-all" aria-label="Select all" ${allOn ? 'checked' : ''}>
          <strong>${n} selected</strong>
          <select data-do="bulk-add" aria-label="Add role"><option value="">Add role…</option>${opts(() => true)}</select>
          <select data-do="bulk-drop" aria-label="Remove role"><option value="">Remove role…</option>${opts(r => [...s.sel].some(id => (this.userById(id)?.roles || []).includes(r.name)))}</select>
          <span class="grow"></span>
          ${me.users_admin ? `<button class="btn btn-sm btn-danger" data-do="bulk-remove">${icon('trash')}Remove ${plural(n, 'user')}</button>` : ''}
          <button class="btn btn-sm" data-do="clear-sel">Clear</button>
        </div>`
      : `<div class="box-head">
          <input type="checkbox" data-do="sel-all" aria-label="Select all" ${pickable.length ? '' : 'disabled'}>
          <strong class="grow">${plural(list.length, 'user')}</strong>
        </div>`;
    const row = u => {
      const locked = this.userLocked(u), self = this.isSelf(u), roles = u.roles || [];
      const roleText = roles.length ? esc(roles.join(', ')) : `<span class="muted">${esc(me.default || 'No role')}</span>`;
      const pop = s.pop === u.id ? `<div class="popover" role="menu">
          <header><span>Roles for ${esc(u.username || u.email)}</span><button class="btn btn-icon btn-sm" data-do="pop" data-user="${esc(u.id)}" aria-label="Close">${icon('x')}</button></header>
          <div class="items">${this.assignableRoles().map(r => {
            const has = roles.includes(r.name), off = !this.canAssign(r.name) || (r.name === this.rootRole() && self);
            return `<button class="item" role="menuitemcheckbox" aria-checked="${has}" data-do="toggle-role" data-user="${esc(u.id)}" data-role="${esc(r.name)}" ${off ? 'disabled' : ''}>
              <span class="tick">${has ? icon('check') : ''}</span>
              <span><span class="t">${esc(r.name)}${off ? icon('lock', 12) : ''}</span><span class="d">${esc(r.description || '')}</span></span></button>`;
          }).join('')}</div></div>` : '';
      return `<li class="row ${s.sel.has(u.id) ? 'selected' : ''}">
        <input type="checkbox" data-do="sel" data-user="${esc(u.id)}" aria-label="Select ${esc(u.email)}" ${s.sel.has(u.id) ? 'checked' : ''} ${this.selectable(u) ? '' : 'disabled'}>
        ${avatar(u)}
        <div class="who">
          <div class="line">${locked ? `<strong>${esc(u.username || u.email)}</strong>` : `<button class="link" data-do="edit-user" data-user="${esc(u.id)}">${esc(u.username || u.email)}</button>`}${self ? '<span class="label">You</span>' : ''}</div>
          <div class="sub">${esc(u.email)}</div>
        </div>
        <div class="roles">${locked
          ? `<span class="locked">${roleText}</span>`
          : `<button class="rolebtn" data-do="pop" data-user="${esc(u.id)}" aria-haspopup="menu" aria-expanded="${s.pop === u.id}"><span>${roleText}</span>${icon('down')}</button>${pop}`}</div>
        <div class="actions">${locked
          ? `<span class="locked" title="Only root can change admin and root users">${icon('lock')}Root only</span>`
          : `<button class="btn btn-icon" data-do="edit-user" data-user="${esc(u.id)}" title="Edit" aria-label="Edit ${esc(u.email)}">${icon('pencil')}</button>
             ${me.users_admin ? `<button class="btn btn-icon" data-do="password" data-user="${esc(u.id)}" title="Reset password" aria-label="Reset password for ${esc(u.email)}">${icon('key')}</button>
             <button class="btn btn-icon danger" data-do="remove-user" data-user="${esc(u.id)}" title="${self ? "You can't remove yourself" : 'Remove user'}" aria-label="Remove ${esc(u.email)}" ${self ? 'disabled' : ''}>${icon('trash')}</button>` : ''}`}</div>
      </li>`;
    };
    return `
      <div class="toolbar">
        <label class="search">${icon('search')}<input data-bind="q" type="search" placeholder="Find a user…" value="${esc(s.q)}" aria-label="Find a user"></label>
        <select data-bind="roleFilter" aria-label="Filter by role"><option value="">Role: All</option>${s.roles.filter(r => !this.dynamicRole(r.name)).map(r => `<option value="${esc(r.name)}" ${s.roleFilter === r.name ? 'selected' : ''}>Role: ${esc(r.name)}</option>`).join('')}</select>
        ${me.users_admin ? '<button class="btn btn-primary" data-do="add-user">Add user</button>' : ''}
      </div>
      <div class="box">${head}
        <ul class="list">${rows.map(row).join('') || `<li class="empty"><strong>No users found</strong>${s.q || s.roleFilter ? 'Try a different search or role.' : ''}</li>`}</ul>
      </div>
      ${pages > 1 ? `<div class="pager"><span>${s.pageNum * PAGE + 1}–${s.pageNum * PAGE + rows.length} of ${list.length}</span>
        <span><button class="btn btn-sm" data-do="page" data-dir="-1" ${s.pageNum === 0 ? 'disabled' : ''}>Previous</button>
        <button class="btn btn-sm" data-do="page" data-dir="1" ${s.pageNum >= pages - 1 ? 'disabled' : ''}>Next</button></span></div>` : ''}`;
  }

  rolesView() {
    const s = this.s;
    const list = s.roles.filter(r => this.match(r.name, r.description));
    return `
      <div class="toolbar">
        <label class="search">${icon('search')}<input data-bind="q" type="search" placeholder="Find a role…" value="${esc(s.q)}" aria-label="Find a role"></label>
        <button class="btn btn-primary" data-do="new-role">New role</button>
      </div>
      <div class="box">
        <div class="box-head"><strong class="grow">${plural(list.length, 'role')}</strong></div>
        <ul class="list">${list.map(r => {
          const count = this.dynamicRole(r.name) ? 'automatic' : r.name === this.me.default ? 'everyone' : plural(this.members(r.name).length, 'member');
          return `<li class="row clickable role-row" data-do="open-role" data-role="${esc(r.name)}">
            <div class="who"><div class="line"><button class="link" data-do="open-role" data-role="${esc(r.name)}">${esc(r.name)}</button>
              ${this.builtin(r.name) ? '<span class="label">Built-in</span>' : ''}${this.roleLocked(r.name) ? `<span class="locked" title="Root only">${icon('lock', 12)}</span>` : ''}</div>
              <div class="sub">${esc(r.description || 'No description')}</div></div>
            <span class="meta">${icon('people')}${count}</span>
            <span class="meta">${plural((r.permissions || []).length, 'permission')}</span>
            <span class="muted">${icon('right')}</span>
          </li>`;
        }).join('') || '<li class="empty"><strong>No roles found</strong></li>'}</ul>
      </div>`;
  }

  roleView(r) {
    const s = this.s, me = this.me, locked = this.roleLocked(r.name);
    const own = r.permissions || [], all = this.effective(r.name), acts = this.actions();
    const cols = [...acts, ...new Set(all.map(p => p.action).filter(a => !acts.includes(a)))];
    const objects = [...new Set([...all.map(p => p.object), ...(s.extra[r.name] || [])])].sort((a, b) => (a === '*' ? -1 : b === '*' ? 1 : a.localeCompare(b)));
    const cell = (obj, act) => {
      const mine = own.some(p => p.object === obj && p.action === act);
      const via = all.find(p => !(p.from === r.name && p.object === obj && p.action === act) && (p.object === obj || p.object === '*') && (p.action === act || p.action === '*'));
      const editable = !locked && acts.includes(act) && (mine || !via);
      const title = mine ? 'Granted' : via ? `From ${via.from === r.name ? `${via.object}:${via.action}` : via.from}` : 'Not granted';
      return `<td class="${!mine && via ? 'via' : ''}" title="${esc(title)}"><input type="checkbox" aria-label="${esc(obj)} ${esc(act)}" data-do="cell" data-role="${esc(r.name)}" data-obj="${esc(obj)}" data-act="${esc(act)}" ${mine || via ? 'checked' : ''} ${editable ? '' : 'disabled'}></td>`;
    };
    const members = this.members(r.name);
    const candidates = s.users.filter(u => !(u.roles || []).includes(r.name) && !this.userLocked(u));
    const assignable = this.canAssign(r.name);
    let membersBody;
    if (this.dynamicRole(r.name)) {
      membersBody = `<p class="muted">${r.name === me.dynamic?.[0] ? 'Applied automatically to the owner of a resource. Not assigned to users.' : 'Applied to visitors who are not signed in. Not assigned to users.'}</p>`;
    } else {
      membersBody = `${r.name === me.default ? '<p class="note">Every signed-in user has this role. Members below have it assigned explicitly.</p>' : ''}
        <div class="box"><ul class="list">${members.map(u => `<li class="row">${avatar(u)}
          <div class="who"><div class="line"><strong>${esc(u.username || u.email)}</strong></div><div class="sub">${esc(u.email)}</div></div>
          ${assignable && !this.userLocked(u) && !(r.name === this.rootRole() && this.isSelf(u)) ? `<button class="btn btn-sm" data-do="remove-member" data-user="${esc(u.id)}" data-role="${esc(r.name)}">Remove</button>` : ''}</li>`).join('')
          || '<li class="empty">No members yet.</li>'}</ul></div>
        ${assignable && candidates.length ? `<form class="inline-form" data-form="member" data-role="${esc(r.name)}">
          <select name="user" aria-label="User"><option value="">Choose a user…</option>${candidates.map(u => `<option value="${esc(u.id)}">${esc(u.email)}</option>`).join('')}</select>
          <button class="btn" type="submit">Add member</button></form>` : ''}`;
    }
    return `
      <div class="crumbs"><button class="link accent" data-do="back">Roles</button><span class="sep">/</span><strong>${esc(r.name)}</strong></div>
      <div class="title-row"><div class="grow"><h2>${esc(r.name)}${this.builtin(r.name) ? '<span class="label">Built-in</span>' : ''}</h2>
        <div class="muted">${esc(r.description || 'No description')}</div></div>
        ${locked ? '' : `<button class="btn btn-danger" data-do="delete-role" data-role="${esc(r.name)}">Delete role</button>`}</div>
      ${locked ? `<div class="flash warn">${icon('lock')}<div class="grow">${r.name === this.rootRole() ? 'The root role has every permission and cannot be changed or deleted.' : 'Built-in role. Only root can change it.'}</div></div>` : ''}
      ${(r.inherits || []).length ? `<div class="subhead"><h3>Inherits from</h3></div>
        <p>${r.inherits.map(i => `<button class="link accent" data-do="open-role" data-role="${esc(i)}">${esc(i)}</button>`).join(', ')}</p>` : ''}
      <div class="subhead"><h3>Permissions</h3></div>
      <p class="note">Check an action to grant it on an object. Faded checks come from an inherited role or a wildcard.</p>
      ${objects.length ? `<div class="table"><table><thead><tr><th>Object</th>${cols.map(a => `<th>${esc(a)}</th>`).join('')}</tr></thead>
        <tbody>${objects.map(o => `<tr><td class="mono">${esc(o)}</td>${cols.map(a => cell(o, a)).join('')}</tr>`).join('')}</tbody></table></div>`
        : '<div class="box"><div class="empty">No permissions yet. Add an object to start.</div></div>'}
      ${locked ? '' : `<form class="inline-form" data-form="object" data-role="${esc(r.name)}"><input type="text" name="object" placeholder="Object name, e.g. posts" aria-label="Object"><button class="btn" type="submit">Add object</button></form>`}
      <div class="subhead"><h3>Members</h3><span class="counter">${this.dynamicRole(r.name) ? '–' : members.length}</span></div>
      ${membersBody}`;
  }

  renderDialog() {
    const layer = this.sr.querySelector('.layer');
    if (!layer) return;
    const o = this.s.overlay, me = this.me;
    if (!o) { layer.innerHTML = ''; return; }
    const frame = (title, body, foot, form = '') => `<div class="backdrop">
      <${form ? `form ${form}` : 'div'} class="dialog" role="dialog" aria-modal="true" aria-label="${esc(title)}">
        <div class="dialog-head"><h2>${esc(title)}</h2><button type="button" class="btn btn-icon" data-do="close" aria-label="Close">${icon('x')}</button></div>
        <div class="dialog-body">${body}</div>
        <div class="dialog-foot"><button type="button" class="btn" data-do="close">Cancel</button>${foot}</div>
      </${form ? 'form' : 'div'}></div>`;
    const pw = `<div class="pw"><input name="password" type="password" minlength="8" maxlength="1024" required autocomplete="new-password"><button type="button" class="btn" data-do="peek">Show</button><button type="button" class="btn" data-do="gen">Generate</button></div>`;
    const roleChecks = (name, checked, isOff) => `<div class="checklist">${this.assignableRoles().map(r => {
      const off = isOff(r.name);
      return `<label class="${off ? 'off' : ''}"><input type="checkbox" name="${name}" value="${esc(r.name)}" ${checked(r.name) ? 'checked' : ''} ${off ? 'disabled' : ''}>
        <span><span class="t">${esc(r.name)}${off ? icon('lock', 12) : ''}</span><span class="d">${esc(r.description || '')}</span></span></label>`;
    }).join('')}</div>`;
    let html = '';
    if (o.type === 'user') {
      const u = o.id ? this.userById(o.id) : null, have = u?.roles || [];
      const ro = me.users_admin ? '' : 'readonly';
      html = frame(u ? `Edit ${u.email}` : 'Add user', `
        <div class="field"><label for="f-email">Email</label><input id="f-email" name="email" type="email" required value="${esc(u?.email)}" ${ro}></div>
        <div class="field"><label for="f-user">Username</label><input id="f-user" name="username" type="text" required minlength="3" maxlength="30" value="${esc(u?.username)}" ${ro}></div>
        ${u ? '' : `<div class="field"><label>Password</label>${pw}<div class="hint">At least 8 characters. Share it with the user securely.</div></div>`}
        <div class="field"><span class="lbl">Roles</span>${roleChecks('roles', n => have.includes(n), n => !this.canAssign(n) || (u && this.isSelf(u) && n === this.rootRole()))}
          ${me.default ? `<div class="hint">Every signed-in user already has ${esc(me.default)}.</div>` : ''}</div>`,
        `<button type="submit" class="btn btn-primary">${u ? 'Save' : 'Add user'}</button>`, `data-form="user" data-id="${esc(o.id || '')}"`);
    } else if (o.type === 'password') {
      const u = this.userById(o.id);
      html = frame('Reset password', `<p style="margin:0">Set a new password for <strong>${esc(u?.email)}</strong>. They will be signed out of every session.</p>
        <div class="field"><label>New password</label>${pw}<div class="hint">At least 8 characters.</div></div>`,
        '<button type="submit" class="btn btn-primary">Reset password</button>', `data-form="password" data-id="${esc(o.id)}"`);
    } else if (o.type === 'remove') {
      const users = o.ids.map(id => this.userById(id)).filter(Boolean);
      html = frame(users.length === 1 ? 'Remove user' : `Remove ${users.length} users`,
        `<p style="margin:0">This permanently deletes ${users.length === 1 ? 'this account' : 'these accounts'}, with their roles and sessions. This can't be undone.</p>
         <ul class="confirm-list">${users.map(u => `<li><strong>${esc(u.username || u.email)}</strong> <span class="muted">${esc(u.email)}</span></li>`).join('')}</ul>`,
        `<button type="button" class="btn btn-danger-solid" data-do="confirm-remove">${users.length === 1 ? 'Remove user' : `Remove ${users.length} users`}</button>`);
    } else if (o.type === 'delete-role') {
      html = frame('Delete role', `<p style="margin:0">Delete <strong>${esc(o.role)}</strong>? ${plural(this.members(o.role).length, 'user')} will lose its permissions.</p>`,
        '<button type="button" class="btn btn-danger-solid" data-do="confirm-delete-role">Delete role</button>');
    } else if (o.type === 'role') {
      html = frame('New role', `
        <div class="field"><label for="f-name">Name</label><input id="f-name" name="name" type="text" required placeholder="editor"><div class="hint">Lowercase, no spaces.</div></div>
        <div class="field"><label for="f-desc">Description</label><input id="f-desc" name="description" type="text" placeholder="Can edit any post"></div>
        <div class="field"><span class="lbl">Inherits from</span>${roleChecks('inherits', n => n === me.default, n => !this.isRoot() && this.protectedRole(n))}
          <div class="hint">You can set permissions after creating the role.</div></div>`,
        '<button type="submit" class="btn btn-primary">Create role</button>', 'data-form="role"');
    }
    layer.innerHTML = html;
    (layer.querySelector('input:not([readonly]):not([type=checkbox])') || layer.querySelector('.dialog-foot button:last-child'))?.focus();
  }
}

if (!customElements.get('perm-manager')) customElements.define('perm-manager', PermManager);
