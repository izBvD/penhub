const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function loadScript(context, name) {
  const file = path.join(__dirname, '..', 'static', name);
  vm.runInContext(fs.readFileSync(file, 'utf8'), context);
}

test('opening page two requests only page two across the combined view', async () => {
  const requests = [];
  const ctx = vm.createContext({
    ws: {id: 1}, proto: 'ALL', sub: 'all', globalSearchMode: false, acredMode: false,
    page: 2, pageSize: 100, hideGuest: true, srch: '', hkBrutedMode: true, uniqMode: true,
    sortBy: 'username', sortDir: 'asc', URLSearchParams, total: 0,
    apiFetch: async url => {
      requests.push(new URL(url, 'http://localhost'));
      return {ok: true, json: async () => ({rows: [], total: 70000})};
    },
    renderPager() {}, deduplicateRows: rows => rows, _sortRows: rows => rows
  });
  loadScript(ctx, 'shell-nxc-loaders.js');
  vm.runInContext('renderAll = () => {}', ctx);
  await ctx.loadData();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].pathname, '/api/all-view');
  assert.equal(requests[0].searchParams.get('page'), '2');
  assert.equal(requests[0].searchParams.get('limit'), '100');
  assert.equal(ctx.total, 70000);
});

test('LIVE waits for both reads, skips hidden tabs and respects the off switch', async () => {
  let tick, calls = 0, finish;
  const ctx = vm.createContext({
    ws: {id: 1}, liveOn: true, liveTimer: null, LIVE_MS: 5000, _keepScroll: false,
    window: {addEventListener() {}}, document: {hidden: false}, pendingTableLoads: 0,
    Shell: {isActive: () => true},
    setInterval(fn) { tick = fn; return 1; }, clearInterval() {},
    loadData() { calls++; return new Promise(resolve => { finish = resolve; }); },
    loadStats: async () => { throw Error('temporary failure'); },
  });
  loadScript(ctx, 'shell-projects.js');
  ctx.startLive();
  const pending = tick();
  await Promise.resolve();
  await tick();
  assert.equal(calls, 1);
  finish();
  await pending;
  ctx.document.hidden = true;
  await tick();
  assert.equal(calls, 1);
  ctx.document.hidden = false;
  ctx.pendingTableLoads = 1;
  // loadData is still busy with a user-initiated page change.
  const skipped = tick();
  assert.equal(calls, 1);
  await skipped;
  ctx.pendingTableLoads = 0;
  const resumed = tick();
  assert.equal(calls, 2);
  finish();
  await resumed;
  ctx.stopLive();
  tick = null;
  ctx.liveOn = false;
  ctx.startLive();
  assert.equal(tick, null);
});
