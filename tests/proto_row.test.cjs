// Поведенческий тест видимости строки протоколов (U8):
// show = protoRowOpen; toggleProtoRow() переключает безусловно (override из любого режима).
// При входе в CUSTOM / VULNS / ADM CREDS строка авто-сворачивается, но PROTOCOLS всегда открывает.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const CODE = fs.readFileSync(path.join(__dirname, '..', 'static', 'shell-nxc-filters.js'), 'utf8');

function makeElem() {
  return {
    style: {},
    classList: {
      _s: new Set(),
      toggle(c, on) { on ? this._s.add(c) : this._s.delete(c); },
      contains(c) { return this._s.has(c); },
    },
  };
}

function makeCtx() {
  const elems = {};
  for (const id of ['protoRow', 'protocolsBtn', 'customBtn', 'uniqBtn', 'subPills']) elems[id] = makeElem();
  const ctx = vm.createContext({
    document: {
      getElementById(id) { return elems[id] || null; },
      querySelectorAll() { return []; },
      querySelector() { return null; },
    },
    proto: 'ALL', sub: 'all', acredMode: false, protoRowOpen: true,
    globalSearchMode: false, andMode: false, andVulns: new Set(),
    vulnFilter: 'all', acredSub: 'creds', page: 1,
    sortBy: 'username', sortDir: 'asc',
    // Стабы кросс-файловых зависимостей (в браузере из shell-core.js / shell-nxc-shell.js):
    renderSidebar() {},
    PROTO_SUBS: {ALL: ['all'], SMB: ['loggedin', 'admin', 'dpapi', 'shares', 'samlsa', 'conf_checks']},
    SUB_LABELS: {all: 'ALL', loggedin: '[+]', admin: 'PWN3D!', dpapi: 'DPAPI',
                 shares: 'SHARES', samlsa: 'LSA+SAM', conf_checks: 'CONF CHECKS'},
  });
  vm.runInContext(CODE, ctx);
  // function declarations становятся глобалами vm-контекста — достаём явно
  const fns = vm.runInContext('({updateProtoVisibility, toggleProtoRow})', ctx);
  return {ctx, elems, ...fns};
}

function state(elems) {
  return {
    display: elems.protoRow.style.display,
    protoActive: elems.protocolsBtn.classList.contains('active'),
    customActive: elems.customBtn.classList.contains('active'),
  };
}

test('1. protoRowOpen=true → row shown, PROTOCOLS active', () => {
  const {elems, updateProtoVisibility} = makeCtx();
  updateProtoVisibility();
  const s = state(elems);
  assert.equal(s.display, '');
  assert.equal(s.protoActive, true);
});

test('2. protoRowOpen=false → row hidden, PROTOCOLS inactive', () => {
  const {ctx, elems, updateProtoVisibility} = makeCtx();
  ctx.protoRowOpen = false;
  updateProtoVisibility();
  const s = state(elems);
  assert.equal(s.display, 'none');
  assert.equal(s.protoActive, false);
});

test('3. toggleProtoRow: open → closed → open', () => {
  const {ctx, elems, toggleProtoRow} = makeCtx();
  toggleProtoRow();
  assert.equal(ctx.protoRowOpen, false);
  assert.equal(state(elems).display, 'none');
  assert.equal(state(elems).protoActive, false);
  toggleProtoRow();
  assert.equal(ctx.protoRowOpen, true);
  assert.equal(state(elems).display, '');
  assert.equal(state(elems).protoActive, true);
});

test('4. PROTOCOLS из CUSTOM выходит в протокольный вид', () => {
  const {ctx, elems, toggleProtoRow, updateProtoVisibility} = makeCtx();
  ctx.proto = 'CUSTOM'; ctx.protoRowOpen = false;
  updateProtoVisibility();
  assert.equal(state(elems).display, 'none');
  toggleProtoRow();
  assert.equal(ctx.proto, 'ALL');
  assert.equal(ctx.protoRowOpen, true);
  assert.equal(state(elems).display, '');
  assert.equal(state(elems).protoActive, true);
  assert.equal(state(elems).customActive, false);
  toggleProtoRow();
  assert.equal(ctx.protoRowOpen, false);
  assert.equal(state(elems).display, 'none');
});

test('5. PROTOCOLS из VULNS выходит из вулн-фильтров', () => {
  const {ctx, elems, toggleProtoRow, updateProtoVisibility} = makeCtx();
  ctx.sub = 'vulns'; ctx.proto = 'ALL'; ctx.protoRowOpen = false; ctx.vulnFilter = 'smbv1';
  updateProtoVisibility();
  assert.equal(state(elems).display, 'none');
  toggleProtoRow();
  assert.notEqual(ctx.sub, 'vulns');
  assert.equal(ctx.vulnFilter, 'all');
  assert.equal(ctx.protoRowOpen, true);
  assert.equal(state(elems).display, '');
});
