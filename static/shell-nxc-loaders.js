// ── Data loading ───────────────────────────────────────────────────────────

// Protocol-specific views still sort locally. The combined ALL table is server-paginated.
const _ALL_LIMIT = 999999;
let viewRequest = 0;
let pendingTableLoads = 0;

// Sort the full result set, then return the current page slice. Sets the global `total`
// to the full count so the pager is correct. GUARD: every server-fetched loader must route
// its rows through this (or _paginate) so sorting spans all pages, not just the current one.
function _sortPaginate(rows) {
  const sorted = _sortRows(rows);
  total = sorted.length;
  return pageSize > 0 ? sorted.slice((page - 1) * pageSize, page * pageSize) : sorted;
}

// Paginate a pre-arranged list WITHOUT re-sorting (e.g. ACRED: sorted real rows followed by
// trailing ghost rows that must stay last). Sets the global `total`.
function _paginate(rows) {
  total = rows.length;
  return pageSize > 0 ? rows.slice((page - 1) * pageSize, page * pageSize) : rows;
}

async function loadData() {
  viewRequest++;
  pendingTableLoads++;
  try {
    return await loadCurrentView();
  } finally {
    pendingTableLoads--;
  }
}

function loadCurrentView() {
  if (!ws) return;
  if (globalSearchMode) return loadGlobalSearch();
  if (proto === 'HIDDEN')       return loadHidden();
  if (proto === 'HIDDEN_HOSTS') return loadHiddenHosts();
  if (acredMode) return loadAcredCreds();
  if (proto === 'CUSTOM')   return loadCustomCreds();
  if (sub === 'all')        return loadAll();
  if (sub === 'vulns')      return loadVulns();
  if (sub === 'dpapi')      return loadDpapi();
  if (sub === 'samlsa')     return loadSamLsa();
  if (sub === 'sam' || sub === 'lsa') return loadSamLsa();
  if (sub === 'creds')      return loadProtoCreds();
  if (sub === 'hosts')      return loadProtoHosts();
  if (sub === 'shares')     return loadShares();
  if (sub === 'dirs')       return loadDirectoryListings('FTP');
  if (sub === 'conf_checks') return loadConfChecks();
  return loadResults();
}

async function loadAll() {
  const request = viewRequest;
  const workspaceId = ws.id;
  const params = new URLSearchParams({
    workspace_id: workspaceId, page, limit: pageSize, hide_guest: hideGuest,
    uniq: uniqMode, sort: sortBy || '', direction: sortDir, show_brutforced: hkBrutedMode,
  });
  if (srch) params.set('search', srch);
  const response = await apiFetch('/api/all-view?' + params);
  if (!response.ok) return;
  const data = await response.json();
  if (request !== viewRequest || ws?.id !== workspaceId) return;
  total = data.total;
  renderAll(data.rows);
  renderPager();
}

function renderAll(rows) {
  if (!rows.length) { empty('No data for current filter'); return; }
  const hdr = [
    ['',''], ['Proto','proto'], ['IP','ip'], ['Hostname','hostname'], ['Domain','domain'],
    ['OS','os'], ['Username','username'], ['Password','password'],
    ['Type','type'], ['Rel','rel'], ['',''],
  ];
  let h = '<table><thead><tr>' + hdr.map(([l,k]) => _thSort(l,k)).join('') + '</tr></thead><tbody>';
  for (const r of rows) {
    const dispPw    = _dispPass(r);
    const dispBadge = _dispBadge(r);
    const dispCtype = _dispCredtype(r);
    const domain    = r.cred_domain || r.domain || '';
    const isCustom  = r._src === 'custom';
    const isDpapi   = r._src === 'dpapi';
    const rowCls    = isCustom ? ' class="row-custom"'
                    : isDpapi  ? ' class="row-dpapi"'
                    : _rowClass(r);
    const protoCell = r.proto
      ? `<td><span class="${pClass(r.proto)}">${esc(r.proto)}</span></td>`
      : '<td></td>';
    if (isCustom) {
      const delCell = manageMod
        ? `<td class="skull-col"><button class="del-custom-btn" onclick="_deleteCustomCred(${r.id})" title="Delete">✕</button></td>`
        : '<td class="skull-col"></td>';
      h += `<tr${rowCls}>
        ${delCell}
        ${protoCell}
        <td class="copyable" onclick="copyField(this)">${esc(r.ip || '')}</td>
        <td></td>
        <td class="copyable" onclick="copyField(this)">${esc(domain)}</td>
        <td></td>
        <td class="copyable" onclick="copyField(this)"><b>${esc(r.username || '')}</b></td>
        <td class="copyable" onclick="copyField(this)">${esc(dispPw)}</td>
        <td>${dispBadge}</td>
        <td></td>
        ${_copyTd(r, domain, dispPw, dispCtype, false)}
      </tr>`;
    } else {
      const os = r.os || '';
      h += `<tr${rowCls}>
        ${_skullTd(r, domain)}
        ${protoCell}
        ${_ipTd(r.ip)}
        <td class="copyable" onclick="copyField(this)">${esc(r.hostname || '')}</td>
        <td class="copyable" onclick="copyField(this)">${esc(domain)}</td>
        <td title="${esc(os)}">${esc(os.substring(0,28))}</td>
        <td class="copyable" onclick="copyField(this)"><b>${esc(r.username || '')}</b></td>
        <td class="copyable" onclick="copyField(this)">${esc(dispPw)}</td>
        <td>${dispBadge}</td>
        <td>${r.relation_type ? relBadge(r.relation_type) : ''}</td>
        ${_copyTd(r, domain, dispPw, dispCtype)}
      </tr>`;
    }
  }
  h += '</tbody></table>';
  document.getElementById('tableWrap').innerHTML = h;
}

function onGlobalSearch() {
  clearTimeout(debTimer);
  debTimer = setTimeout(() => {
    const val = (document.getElementById('globalSearchIn').value || '').trim();
    if (val.length >= 2) {
      globalSearchQ = val;
      globalSearchMode = true;
      srch = ''; document.getElementById('searchIn').value = '';
      proto = 'ALL'; sub = 'all'; acredMode = false;
      syncProtoUI(); updateSubRow();
    } else {
      globalSearchMode = false;
      globalSearchQ = '';
      if (!val) updateSubRow();
    }
    page = 1;
    if (ws) loadData();
  }, 350);
}

async function _deleteCustomCred(id) {
  if (!ws) return;
  await apiFetch(`/api/custom_creds/${id}?workspace_id=${ws.id}`, {method: 'DELETE'});
  loadData();
}

async function loadCustomCreds() {
  const p = new URLSearchParams({workspace_id: ws.id, page: 1, limit: _ALL_LIMIT});
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/custom_creds?' + p);
  if (!r.ok) return;
  const d = await r.json();
  _renderCustomCreds(_sortPaginate(d.rows));
  renderPager();
}

async function loadGlobalSearch() {
  if (!globalSearchQ || globalSearchQ.length < 2) { empty('Enter at least 2 characters to search'); return; }
  // limit=0 → server returns all (deduped, capped per table); client sorts + paginates.
  const p = new URLSearchParams({workspace_id:ws.id, q:globalSearchQ, page:1, limit:0, hide_guest:hideGuest});
  const r = await apiFetch('/api/search?' + p);
  if (!r.ok) return;
  const d = await r.json();
  renderGlobalSearch(_sortPaginate(d.rows));
  renderPager();
}

function renderGlobalSearch(rows) {
  if (!rows.length) { empty(`No results for "${globalSearchQ}"`); return; }
  // GUARD: custom render path — must use all global display helpers just like other render* functions.
  // When adding a new global display feature (_thSort / _ipTd / _skullTd / _copyTd / _hostActionTd /
  // _rowClass / copyable), update this function too and notify the user of the gap.
  const hdr = [
    ['',''],           // skull slot
    ['Protocol',''],   // mixed types — not sortable
    ['',''],           // type label — internal metadata
    ['IP','ip'],
    ['Login','username'],
    ['Password','password'],
    ['Matched in',''],
    ['Details',''],
    ['',''],           // act-col
  ];
  let h = '<table><thead><tr>' + hdr.map(([l,k]) => _thSort(l,k)).join('') + '</tr></thead><tbody>';
  for (const r of rows) {
    const dispPw    = _dispPass(r);
    const dispCtype = _dispCredtype(r);
    const domain    = r.cred_domain || r.domain || '';
    const matched   = (r.matched_in || []).join(', ');
    const details   = [];
    if (r.hostname)      details.push(`hostname: ${r.hostname}`);
    if (r.os)            details.push(`os: ${r.os}`);
    if (r.banner)        details.push(`banner: ${r.banner}`);
    if (r.url)           details.push(`url: ${r.url}`);
    if (r.relation_type) details.push(`rel: ${r.relation_type}`);
    if (r.credtype)      details.push(`type: ${r.credtype}`);
    const hasCred  = r._type === 'auth' || r._type === 'cred';
    const isCustom = r._type === 'custom';
    const isHost   = r._type === 'host';
    if (r.source) details.push(`source: ${r.source}`);
    h += `<tr${hasCred ? _rowClass(r) : (isCustom ? ' class="row-custom"' : '')}>
      ${hasCred ? _skullTd(r, domain) : '<td class="skull-col"></td>'}
      <td><span class="${pClass(r.proto)}">${esc(r.proto||'—')}</span></td>
      <td style="color:var(--fg2);font-size:10px">${esc(r._type||'')}</td>
      ${isCustom ? `<td class="copyable" onclick="copyField(this)">${esc(r.ip||'')}</td>` : _ipTd(r.ip)}
      <td class="copyable" onclick="copyField(this)"><b>${esc(r.username||'')}</b></td>
      <td class="copyable" onclick="copyField(this)">${esc(dispPw)}</td>
      <td style="color:var(--a3);font-size:10px">${esc(matched)}</td>
      <td style="color:var(--fg2);font-size:10px" title="${escAttr(details.join(' · '))}">${esc(details.slice(0,3).join(' · '))}</td>
      ${(hasCred || isCustom) ? _copyTd(r, domain, dispPw, dispCtype, !isCustom) : isHost ? _hostActionTd(r) : '<td class="act-col"></td>'}
    </tr>`;
  }
  h += '</tbody></table>';
  document.getElementById('tableWrap').innerHTML = h;
}

async function loadResults() {
  const p = new URLSearchParams({workspace_id:ws.id, hide_guest:hideGuest});
  if (proto !== 'ALL') p.set('proto', proto);
  if (sub === 'admin' || sub === 'loggedin') {
    p.set('relation', sub);
  }
  if (srch) p.set('search', srch);

  // Fetch the whole set (server dedups first when uniqMode), then sort + paginate on the client.
  if (uniqMode) p.set('dedup', 'true');
  p.set('page', 1);
  p.set('limit', _ALL_LIMIT);
  const r = await apiFetch('/api/results?' + p);
  if (!r.ok) return;
  const d = await r.json();
  renderResults(_sortPaginate(d.rows)); renderPager();
}

async function loadSamLsa() {
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hide_guest:hideGuest});
  p.set('proto', proto !== 'ALL' ? proto : 'SMB');
  // pillaged_from_ip IS NOT NULL  OR  not linked to any auth_relation
  p.set('samlsa', 'true');
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/credentials?' + p);
  if (!r.ok) return;
  const d = await r.json();
  renderCreds(_sortPaginate(d.rows)); renderPager();
}

async function loadProtoCreds() {
  // VNC/WMI need host IP — fetch from auth_relations
  if (proto === 'VNC' || proto === 'WMI') {
    const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hide_guest:hideGuest, proto});
    if (srch) p.set('search', srch);
    const r = await apiFetch('/api/results?' + p);
    if (!r.ok) return;
    const d = await r.json();
    renderCreds(_sortPaginate(d.rows)); renderPager();
    return;
  }
  // LDAP CREDS uses credentials table (no host IP needed)
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hide_guest:hideGuest});
  if (proto !== 'ALL') p.set('proto', proto);
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/credentials?' + p);
  if (!r.ok) return;
  const d = await r.json();
  renderCreds(_sortPaginate(d.rows)); renderPager();
}

async function loadProtoHosts() {
  // For protocols with "hosts" sub (RDP, LDAP HOSTS)
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT});
  if (proto) p.set('proto', proto);
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/hosts?' + p);
  if (!r.ok) return;
  const d = await r.json();
  const rows = _sortPaginate(d.rows);
  if (proto === 'RDP') renderRdpHosts(rows);
  else if (proto === 'LDAP') renderLdapHosts(rows);
  else renderProtoHosts(rows);
  renderPager();
}

async function loadShares() {
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT});
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/shares?' + p);
  if (!r.ok) return;
  const d = await r.json();
  const rows = _sortPaginate(d.rows);
  if (proto === 'NFS') renderNfsShares(rows);
  else renderSmbShares(rows);
  renderPager();
}

async function loadDirectoryListings(protoFilter) {
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, proto:protoFilter});
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/directory_listings?' + p);
  if (!r.ok) return;
  const d = await r.json();
  renderDirectoryListings(_sortPaginate(d.rows), protoFilter); renderPager();
}

async function loadConfChecks() {
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT});
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/conf_checks?' + p);
  if (!r.ok) return;
  const d = await r.json();
  renderConfChecks(_sortPaginate(d.rows)); renderPager();
}

async function loadAcredCreds() {
  if (acredSub === 'local') {
    // LOCAL ADMIN tab: use results endpoint (has ip + cred_domain per host).
    // proto forced to SMB — local admin only applies to SMB admin relations.
    const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hide_guest:hideGuest});
    p.set('local_admin_cred', 'true');
    p.set('relation', 'admin');
    p.set('proto', 'SMB');
    if (srch) p.set('search', srch);
    const r = await apiFetch('/api/results?' + p);
    if (!r.ok) return;
    const d = await r.json();
    renderCreds(_sortPaginate(d.rows));
    renderPager();
    return;
  }

  // CREDS tab: domain admin credentials (admin_cred=1) + pending ghost rows
  // Domain admin creds are protocol-agnostic — proto filter must not apply here.
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hide_guest:hideGuest});
  p.set('admin_cred', 'true');
  if (srch) p.set('search', srch);
  const [r, rp] = await Promise.all([
    apiFetch('/api/credentials?' + p),
    apiFetch(`/api/domain_admin_list/pending?workspace_id=${ws.id}`),
  ]);
  if (!r.ok) return;
  const d = await r.json();
  const pending = rp.ok ? (await rp.json()).rows : [];
  // Pending rows: synthetic fields for rendering; placed after real sorted creds
  const pendingRows = pending.map(pr => ({
    ...pr, _pending: true, proto: '', password: '', credtype: '',
    admin_cred: 1, brutforced: null, pkey: null, operator: null,
  }));
  // Sort real creds across all pages, keep ghosts trailing, then paginate the combined list.
  renderCreds(_paginate([..._sortRows(d.rows), ...pendingRows]));
  renderPager();
}

// ── Manage-mod: hidden credentials + DPAPI view ────────────────────────────
async function loadHidden() {
  const pc = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hide_guest:'false', hidden:'true'});
  if (srch) pc.set('search', srch);
  const pd = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hidden:'true'});
  if (srch) pd.set('search', srch);
  const [rc, rd] = await Promise.all([
    apiFetch('/api/credentials?' + pc).then(r => r.ok ? r.json() : {rows:[],total:0}),
    apiFetch('/api/dpapi?'       + pd).then(r => r.ok ? r.json() : {rows:[],total:0}),
  ]);
  const credRows  = rc.rows.map(r => ({...r, _src:'cred'}));
  const dpapiRows = rd.rows.map(d => ({...d, _src:'dpapi', proto:'DPAPI',
    username:d.username||'', password:d.password||'', domain:'', credtype:'plaintext', brutforced:null}));
  renderHiddenItems(_sortPaginate([...credRows, ...dpapiRows]));
  renderPager();
}

async function loadHiddenHosts() {
  const p = new URLSearchParams({workspace_id:ws.id, page:1, limit:_ALL_LIMIT, hidden:'true'});
  if (srch) p.set('search', srch);
  const r = await apiFetch('/api/hosts?' + p);
  if (!r.ok) return;
  const d = await r.json();
  renderHiddenHosts(_sortPaginate(d.rows)); renderPager();
}

