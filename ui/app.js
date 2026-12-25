(() => {
  const pending = new Map();
  let reqId = 1;

  function rpc(method, params = {}) {
    return new Promise((resolve, reject) => {
      if (!window.chrome || !window.chrome.webview) {
        reject(new Error('WebView2 bridge unavailable'));
        return;
      }
      const id = reqId++;
      pending.set(id, { resolve, reject });
      window.chrome.webview.postMessage({ type: 'rpc', id, method, params });
    });
  }

  const tr = (k, v) => (window.GhostI18n ? window.GhostI18n.tr(k, v) : k);

  let appState = null;
  let selectedTargetId = null;
  let selectedGroupId = null;
  let selectedTerminalCard = false;
  let contextTargetId = null;
  let contextGroupId = null;
  let editingTargetId = null;
  let pendingNewTargetPath = '';
  let editingUpstreamId = null;
  let taskProcesses = [];
  let onboardingOpen = false;
  let onboardingAutoChecked = false;
  let obStep = 1;
  let obProxies = [];
  let obSelectedProxyAddr = '';
  let obApps = [];
  let obSelectedAppKeys = new Set();

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.background = isError ? '#b91c1c' : '#1c243b';
    el.classList.remove('hidden');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add('hidden'), 2800);
  }

  function splitBytes(bytes) {
    if (!bytes || bytes <= 0) return { num: '0', unit: 'B' };
    if (bytes >= 1073741824) return { num: (bytes / 1073741824).toFixed(2), unit: 'GB' };
    if (bytes >= 1048576) return { num: (bytes / 1048576).toFixed(2), unit: 'MB' };
    if (bytes >= 1024) return { num: (bytes / 1024).toFixed(2), unit: 'KB' };
    return { num: String(bytes), unit: 'B' };
  }

  function formatBytes(bytes) {
    const p = splitBytes(bytes);
    return `${p.num} ${p.unit}`;
  }

  function escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // ---- Navigation & Sidebar ----
  function switchPage(pageName) {
    document.querySelectorAll('.nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.page === pageName);
    });
    document.querySelectorAll('.page').forEach(pg => {
      pg.classList.toggle('active', pg.id === 'page-' + pageName);
    });
    hideContextMenu();
    // Hidden pages are not refreshed by ticks (G-09); bring this one up to date.
    if (appState) renderPage(pageName);
  }

  document.getElementById('btnToggleSidebar').addEventListener('click', () => {
    const sb = document.getElementById('sidebar');
    const btn = document.getElementById('btnToggleSidebar');
    sb.classList.toggle('collapsed');
    btn.textContent = sb.classList.contains('collapsed') ? '›' : '‹';
  });

  document.getElementById('navList').addEventListener('click', e => {
    const btn = e.target.closest('.nav-item');
    if (btn) switchPage(btn.dataset.page);
  });

  document.querySelectorAll('[data-goto]').forEach(btn => {
    btn.addEventListener('click', () => switchPage(btn.dataset.goto));
  });

  // ---- Renderers ----
  function renderSidebarAndPill() {
    if (!appState) return;
    const up = appState.activeUpstream;
    const canImport = !!(appState.features && appState.features.officialImport);
    const editionLabel = tr('sidebar.editionPrefix');
    document.getElementById('sidebarNodeInfo').textContent = up ? `${up.addr} (${up.name})` : tr('sidebar.noNode');
    document.getElementById('sidebarVersion').textContent = `${editionLabel} · v${appState.version || '1.0.0'}`;
    const updBadge = document.getElementById('updStatusBadge');
    if (updBadge && !pendingUpdateUrl) {
      updBadge.textContent = `v${appState.version || '1.0.0'}`;
    }
    document.getElementById('topPillNode').textContent = up ? up.name : tr('home.pill.noConfig');
    document.getElementById('btnHomeImportOfficial').classList.toggle('hidden', !canImport);
    document.getElementById('btnUpImportOfficial').classList.toggle('hidden', !canImport);
    document.getElementById('settingsMigrationTitle').classList.toggle('hidden', !canImport);
    document.getElementById('settingsMigrationCard').classList.toggle('hidden', !canImport);

    const langBtn = document.getElementById('btnToggleLang');
    if (langBtn && window.GhostI18n) {
      langBtn.textContent = window.GhostI18n.getLang() === 'en' ? '中文' : 'EN';
    }

    const dot = document.getElementById('topPillDot');
    const st = document.getElementById('topPillStatus');
    const sbBadge = document.getElementById('sidebarStatusBadge');
    const sbDot = document.getElementById('sidebarStatusDot');
    const sb = document.getElementById('sidebarStatusText');

    if (up) {
      dot.className = 'dot dot-green';
      st.textContent = tr('home.pill.active');
      sbDot.className = 'dot dot-green';
      sbBadge.style.color = '#16a34a';
      sb.textContent = tr('sidebar.connected');
    } else {
      dot.className = 'dot dot-gray';
      st.textContent = tr('home.pill.none');
      sbDot.className = 'dot dot-gray';
      sbBadge.style.color = '#6c7284';
      sb.textContent = tr('sidebar.unconfigured');
    }
  }

  function renderIconHtml(iconUri, name) {
    if (iconUri) {
      return `<img src="${iconUri}" alt="" />`;
    }
    const letter = (name || '?').trim().charAt(0).toUpperCase();
    return escapeHtml(letter);
  }

  function renderTargets() {
    if (!appState) return;
    const targets = appState.targets || [];
    const groups = appState.groups || [];
    const targetMap = new Map(targets.map(t => [t.id, t]));
    const groupedIds = new Set();
    groups.forEach(g => (g.targetIds || []).forEach(id => {
      if (targetMap.has(id)) groupedIds.add(id);
    }));

    const grpSuffix = groups.length ? tr('home.groupsSuffix', { g: groups.length }) : '';
    document.getElementById('targetsCountLabel').textContent =
      tr('home.targetsCount', { n: targets.length, grp: grpSuffix });
    const grid = document.getElementById('targetsGrid');

    if (targets.length === 0) {
      grid.innerHTML = `<div class="empty-box">${escapeHtml(tr('home.targetsEmpty'))}</div>`;
    } else {
      const groupCardsHtml = groups.map(g => {
        const members = (g.targetIds || []).map(id => targetMap.get(id)).filter(Boolean);
        if (members.length === 0) return '';
        let totalInj = 0;
        members.forEach(m => { totalInj += (m.injectedPids || []).length; });
        const isRunning = totalInj > 0;
        const isSelected = selectedGroupId === g.id;
        const miniCells = members.slice(0, 4).map(m =>
          `<div class="group-mini-cell">${renderIconHtml(m.icon, m.name)}</div>`
        ).join('');
        const countBadge = totalInj > 0 ? `<span class="app-count-badge">${totalInj}</span>` : '';
        return `
          <div class="app-card ${isRunning ? 'running' : ''} ${isSelected ? 'selected' : ''}" data-group-id="${escapeHtml(g.id)}">
            <span class="dot ${isRunning ? 'dot-green' : 'dot-gray'} app-card-dot"></span>
            <button class="app-menu-btn" data-menu-group="${escapeHtml(g.id)}" title="卡片组菜单">⋮</button>
            <div style="position:relative;">
              <div class="group-icon-grid">${miniCells}</div>
              ${countBadge}
            </div>
            <div class="app-card-name" title="${escapeHtml(g.name)}">${escapeHtml(g.name)}</div>
            <div class="group-subline">${escapeHtml(tr('home.groupSubline', { members: members.length, inj: totalInj }))}</div>
          </div>
        `;
      }).join('');

      const ungroupedCardsHtml = targets.filter(t => !groupedIds.has(t.id)).map(t => {
        const injCount = (t.injectedPids || []).length;
        const isRunning = injCount > 0;
        const isSelected = t.id === selectedTargetId;
        const countBadge = injCount > 0 ? `<span class="app-count-badge">${injCount}</span>` : '';
        const autoLaunchBadge = t.autoLaunch
          ? `<span class="app-autolaunch-badge" title="${escapeHtml(tr('card.autoLaunchBadge'))}"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="M12 15l-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/></svg></span>`
          : '';
        return `
          <div class="app-card ${isRunning ? 'running' : ''} ${isSelected ? 'selected' : ''}" draggable="true" data-target-id="${escapeHtml(t.id)}">
            <span class="dot ${isRunning ? 'dot-green' : 'dot-gray'} app-card-dot"></span>
            ${autoLaunchBadge}
            <button class="app-menu-btn" data-menu-target="${escapeHtml(t.id)}" title="快捷操作">⋮</button>
            <div class="app-icon-wrap">
              ${renderIconHtml(t.icon, t.name)}
              ${countBadge}
            </div>
            <div class="app-card-name" title="${escapeHtml(t.path)}">${escapeHtml(t.name)}</div>
          </div>
        `;
      }).join('');

      grid.innerHTML = groupCardsHtml + ungroupedCardsHtml;
    }

    renderTerminalsCard();
    renderDetailPanel();
    renderActiveInjectedList();
  }

  function renderTerminalsCard() {
    const terms = appState?.terminals || [];
    const injCount = terms.filter(t => t.injected).length;
    document.getElementById('terminalsCountLabel').textContent = tr('home.terminalsCount', { n: terms.length });
    const grid = document.getElementById('terminalsGrid');
    const isSelected = selectedTerminalCard;
    grid.innerHTML = `
      <div class="app-card ${injCount > 0 ? 'running' : ''} ${isSelected ? 'selected' : ''}" data-terminal-card="1">
        <span class="dot ${injCount > 0 ? 'dot-green' : 'dot-gray'} app-card-dot"></span>
        <div style="position:relative;">
          <div class="terminal-preview-box">
            <span class="term-mini-badge">&gt;_</span>
            <span class="term-mini-badge">PS</span>
          </div>
          ${injCount > 0 ? `<span class="app-count-badge">${injCount}</span>` : ''}
        </div>
        <div class="app-card-name">${escapeHtml(tr('home.termCardName'))}</div>
        <div class="group-subline">${escapeHtml(tr('home.termSubline', { active: injCount, total: terms.length }))}</div>
      </div>
    `;
  }

  // Only use kernel events received during this process lifetime. Old hosts
  // without timestamps can still report injection, but not handshake results.
  function recentProcessEvents(state) {
    const starts = new Map((state.injectedProcesses || []).map(p => [p.pid, p.createdMs]));
    const events = new Map();
    for (const log of state.logs || []) {
      const match = /^\[\d+\.\d+\] \[(\d+):\d+\] (.+)$/.exec(log.text);
      if (!match) continue;
      const pid = Number(match[1]);
      const start = starts.get(pid);
      if (!start || !(log.receivedMs > start)) continue;
      const body = match[2];
      let key;
      if (body.startsWith('[Init] stable core initialized.')) key = 'initialized';
      else if (body.startsWith('[Proxy] Handshake OK:')) key = 'handshakeOk';
      else if (body.startsWith('[Proxy] Handshake FAILED:')) key = 'handshakeFailed';
      else if (body.startsWith('[Proxy] Blocked socket ')) key = 'blocked';
      if (key) events.set(pid, { key, time: log.time });
    }
    return events;
  }

  let processEvents = new Map();
  function instanceBadge(pid, injected) {
    const event = injected && processEvents.get(pid);
    const key = event?.key || (injected ? 'badgeInjected' : 'badgeUninjected');
    const color = key === 'handshakeOk' ? 'green'
      : key === 'handshakeFailed' || key === 'blocked' ? 'red' : 'gray';
    const time = event?.time ? ' title="' + escapeHtml(event.time) + '"' : '';
    return `<span class="badge badge-${color}"${time}>${escapeHtml(tr('detail.' + key))}</span>`;
  }

  function renderDetailPanel() {
    const tracking = document.getElementById('homeTreePill');
    tracking.classList.add('hidden');
    const split = document.getElementById('workspaceSplit');
    const panel = document.getElementById('detailPanel');
    const cfgInteractive = document.getElementById('detailInteractiveConfig');
    const kvReadonly = document.getElementById('detailKvReadonly');
    const hdrEditBtn = document.getElementById('btnDetailHeaderEdit');
    const subStatus = document.getElementById('detailSubStatus');

    // Mode 1: Terminal Group Selected
    if (selectedTerminalCard) {
      const terms = appState?.terminals || [];
      panel.classList.remove('hidden');
      split.classList.remove('no-detail');
      cfgInteractive.classList.add('hidden');
      kvReadonly.classList.remove('hidden');
      hdrEditBtn.classList.add('hidden');
      document.getElementById('detailIcon').innerHTML = '&gt;_';
      document.getElementById('detailName').textContent = tr('home.termCardName');
      subStatus.textContent = tr('detail.termCount', { n: terms.length });
      subStatus.className = terms.length > 0 ? 'detail-sub-status running' : 'detail-sub-status';
      document.getElementById('detailPath').textContent = tr('detail.termPath', { n: terms.length });
      document.getElementById('detailNode').textContent = appState?.activeUpstream?.name || tr('detail.followGlobal');
      document.getElementById('detailDns').textContent = appState?.dns?.enabled ? tr('detail.dnsDot') : tr('detail.dnsSystem');
      document.getElementById('detailSync').textContent = tr('detail.syncOffLong');
      document.getElementById('detailTree').textContent = tr('detail.treeOffLong');
      document.getElementById('detailInstCount').textContent = String(terms.length);

      const listEl = document.getElementById('detailInstList');
      listEl.innerHTML = terms.length === 0
        ? `<div class="muted small">${escapeHtml(tr('detail.termEmpty'))}</div>`
        : terms.map(tm => `
          <div class="inst-item">
            <span>${escapeHtml(tm.name)} (PID ${tm.pid})</span>
            ${instanceBadge(tm.pid, tm.injected)}
            <button class="btn danger-ghost small-btn" data-kill-pid="${tm.pid}">${escapeHtml(tr('common.kill'))}</button>
          </div>
        `).join('');

      document.querySelector('.detail-actions').innerHTML = `
        <button class="btn primary" id="btnTermOpenCmd">${escapeHtml(tr('detail.termOpenCmd'))}</button>
        <button class="btn secondary" id="btnTermOpenPs">${escapeHtml(tr('detail.termOpenPs'))}</button>
        <button class="btn danger-ghost" id="btnTermStopAll">${escapeHtml(tr('detail.termStopAll'))}</button>
      `;
      return;
    }

    // Mode 2: Card Group Selected
    const grp = (appState?.groups || []).find(g => g.id === selectedGroupId);
    if (grp) {
      const targetMap = new Map((appState?.targets || []).map(t => [t.id, t]));
      const members = (grp.targetIds || []).map(id => targetMap.get(id)).filter(Boolean);
      let totalInj = 0;
      members.forEach(m => { totalInj += (m.injectedPids || []).length; });

      panel.classList.remove('hidden');
      split.classList.remove('no-detail');
      cfgInteractive.classList.add('hidden');
      kvReadonly.classList.remove('hidden');
      hdrEditBtn.classList.add('hidden');
      document.getElementById('detailIcon').innerHTML = '📁';
      document.getElementById('detailName').textContent = grp.name;
      subStatus.textContent = tr('detail.grpSub', { m: members.length, i: totalInj });
      subStatus.className = totalInj > 0 ? 'detail-sub-status running' : 'detail-sub-status';
      document.getElementById('detailPath').textContent = tr('detail.grpPath', { m: members.length });
      document.getElementById('detailNode').textContent = tr('detail.grpFollow');
      document.getElementById('detailDns').textContent = tr('detail.grpFollow');
      document.getElementById('detailSync').textContent = tr('detail.grpBatch');
      document.getElementById('detailTree').textContent = tr('detail.grpMemberFollow');
      document.getElementById('detailInstCount').textContent = String(totalInj);

      const listEl = document.getElementById('detailInstList');
      listEl.innerHTML = members.map(m => {
        const inj = (m.injectedPids || []).length;
        return `
          <div class="inst-item">
            <span title="${escapeHtml(m.path)}">${escapeHtml(m.name)} ${inj > 0 ? `<b class="text-green">(${inj})</b>` : ''}</span>
            <div class="inline-form">
              <button class="btn ghost small-btn" data-grp-launch-one="${escapeHtml(m.id)}">${escapeHtml(tr('detail.grpLaunchBtn'))}</button>
              <button class="btn danger-ghost small-btn" data-grp-remove-one="${escapeHtml(m.id)}">${escapeHtml(tr('detail.grpOutBtn'))}</button>
            </div>
          </div>
        `;
      }).join('');

      document.querySelector('.detail-actions').innerHTML = `
        <button class="btn primary" id="btnGrpDetailLaunchAll">${escapeHtml(tr('detail.grpLaunchAll'))}</button>
        <div class="btn-row">
          <button class="btn ghost" id="btnGrpDetailRename">${escapeHtml(tr('detail.grpRename'))}</button>
          <button class="btn danger-ghost" id="btnGrpDetailStopAll">${escapeHtml(tr('detail.grpStopAll'))}</button>
          <button class="btn danger-ghost" id="btnGrpDetailDissolve">${escapeHtml(tr('detail.grpDissolve'))}</button>
        </div>
      `;
      return;
    }

    // Mode 3: Single Target App Selected
    const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
    if (!t) {
      panel.classList.add('hidden');
      split.classList.add('no-detail');
      return;
    }
    tracking.textContent = tr(t.autoTree ? 'home.treePill' : 'detail.treeOffLong');
    tracking.classList.toggle('neutral', !t.autoTree);
    tracking.classList.remove('hidden');
    panel.classList.remove('hidden');
    split.classList.remove('no-detail');
    cfgInteractive.classList.add('hidden');
    kvReadonly.classList.add('hidden');
    cfgInteractive.classList.remove('hidden');
    hdrEditBtn.classList.remove('hidden');

    document.getElementById('detailIcon').innerHTML = renderIconHtml(t.icon, t.name);
    document.getElementById('detailName').textContent = t.name;
    const fullPathTxt = t.path + (t.args ? ` ${t.args}` : '');
    const pathBarEl = document.getElementById('detailPath');
    pathBarEl.textContent = fullPathTxt;
    pathBarEl.title = fullPathTxt;

    const injSet = new Set(t.injectedPids || []);
    const allPids = t.runningPids || [];
    const exeBase = String(t.path || '').split(/[\\/]/).pop() || t.name;
    if (injSet.size > 0) {
      subStatus.textContent = tr('detail.subRunning', { exe: exeBase });
      subStatus.className = 'detail-sub-status running';
    } else if (allPids.length > 0) {
      subStatus.textContent = tr('detail.subUninjected', { exe: exeBase, n: allPids.length });
      subStatus.className = 'detail-sub-status';
    } else {
      subStatus.textContent = tr('detail.subStopped', { exe: exeBase });
      subStatus.className = 'detail-sub-status';
    }

    const treeSel = document.getElementById('detailTreeSelect');
    const nodeSel = document.getElementById('detailNodeSelect');
    const dnsSel = document.getElementById('detailDnsSelect');
    const syncSel = document.getElementById('detailSyncSelect');
    const udpSel = document.getElementById('detailUdpSelect');
    const autoLaunchSel = document.getElementById('detailAutoLaunchSelect');

    if (document.activeElement !== treeSel) treeSel.value = t.autoTree ? '1' : '0';
    if (document.activeElement !== dnsSel) dnsSel.value = t.dnsMode === 'system' ? 'system' : 'dot';
    if (document.activeElement !== syncSel) {
      syncSel.value = t.syncHandshake ? '1' : '0';
      syncSel.classList.toggle('neutral', !t.syncHandshake);
    }
    if (udpSel && document.activeElement !== udpSel) {
      const um = (t.udpMode === 'socks5_udp' || t.udpMode === 'direct') ? t.udpMode : 'block_quic';
      udpSel.value = um;
      udpSel.classList.toggle('neutral', um === 'block_quic');
    }
    if (autoLaunchSel && document.activeElement !== autoLaunchSel) {
      autoLaunchSel.value = t.autoLaunch ? '1' : '0';
      autoLaunchSel.classList.toggle('neutral', !t.autoLaunch);
    }

    const routesWrap = document.getElementById('detailRouteGroups');
    if (routesWrap) {
      const routeSig = JSON.stringify([
        t.id,
        t.routeProcesses || [],
        t.routeDomains || [],
        t.directProcesses || [],
        t.directDomains || [],
        window.GhostI18n ? window.GhostI18n.getLang() : 'zh-CN'
      ]);
      if (routesWrap.dataset.lastSig !== routeSig &&
          !routesWrap.contains(document.activeElement)) {
        routesWrap.dataset.lastSig = routeSig;
        const fields = [
          { key: 'routeProcesses', ph: tr('route.phProc') },
          { key: 'routeDomains', ph: tr('route.phDom') },
          { key: 'directProcesses', ph: tr('route.phProc') },
          { key: 'directDomains', ph: tr('route.phDom') }
        ];
        routesWrap.innerHTML = fields.map(f => {
          const items = Array.isArray(t[f.key]) ? t[f.key] : [];
          const tagsHtml = items.length > 0
            ? `<div class="route-tags">${items.map((val, idx) => `
                <span class="route-tag">${escapeHtml(val)}<button type="button" data-route-del="${f.key}" data-route-idx="${idx}" title="×">×</button></span>
              `).join('')}</div>`
            : '';
          return `
            <div class="route-box">
              <div class="route-box-head">
                <span>${escapeHtml(tr('route.' + f.key))} (${items.length})</span>
              </div>
              ${tagsHtml}
              <div class="route-add-row">
                <input type="text" class="route-add-input" data-route-input="${f.key}" placeholder="${escapeHtml(f.ph)}" />
                <button type="button" class="btn ghost small-btn" data-route-add="${f.key}">${escapeHtml(tr('route.addBtn'))}</button>
              </div>
            </div>
          `;
        }).join('');
      }
    }

    if (document.activeElement !== nodeSel) {
      const upstreams = appState.upstreams || [];
      const optsHtml = `<option value="">${escapeHtml(tr('detail.followGlobal'))}</option>` +
        upstreams.map(u => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.name)}</option>`).join('');
      if (nodeSel.dataset.lastOpts !== optsHtml) {
        nodeSel.innerHTML = optsHtml;
        nodeSel.dataset.lastOpts = optsHtml;
      }
      nodeSel.value = t.nodeId || '';
    }
    document.getElementById('detailInstCount').textContent = `${injSet.size} / ${allPids.length}`;

    const listEl = document.getElementById('detailInstList');
    if (allPids.length === 0) {
      listEl.innerHTML = `<div class="muted small">${escapeHtml(tr('detail.noRunning'))}</div>`;
    } else {
      listEl.innerHTML = allPids.map(pid => {
        const isInj = injSet.has(pid);
        return `
          <div class="inst-item">
            <span>PID ${pid}</span>
            ${instanceBadge(pid, isInj)}
          </div>
        `;
      }).join('');
    }

    document.querySelector('.detail-actions').innerHTML = `
      <button class="btn primary" id="btnDetailLaunch">${escapeHtml(tr('detail.btnLaunch'))}</button>
      <button class="btn secondary" id="btnDetailInjectRunning">${escapeHtml(tr('detail.btnInjectRunning'))}</button>
      <div class="btn-row">
        <button class="btn ghost" id="btnDetailEdit">${escapeHtml(tr('detail.btnEdit'))}</button>
        <button class="btn danger-ghost" id="btnDetailStop">${escapeHtml(tr('detail.btnStop'))}</button>
        <button class="btn danger-ghost" id="btnDetailRemove">${escapeHtml(tr('detail.btnRemove'))}</button>
      </div>
    `;
  }

  function renderActiveInjectedList() {
    const procs = appState?.injectedProcesses || [];
    document.getElementById('activeProcsCountLabel').textContent = tr('home.activeProcsCount', { n: procs.length });
    const listEl = document.getElementById('activeProcsList');
    if (procs.length === 0) {
      listEl.innerHTML = `<div class="empty-box" style="padding:16px;">${escapeHtml(tr('home.activeProcsEmpty'))}</div>`;
      return;
    }
    listEl.innerHTML = procs.map(p => `
      <div class="active-proc-row">
        <div class="active-proc-main">
          <span class="dot dot-green"></span>
          <strong>${escapeHtml(p.name)}</strong>
          ${instanceBadge(p.pid, true)}
          <span class="active-proc-meta">${escapeHtml(tr('home.procMeta', { pid: p.pid, arch: p.arch, down: formatBytes(p.down), up: formatBytes(p.up), conns: p.conns }))}</span>
        </div>
        <div class="inline-form">
          <button class="btn ghost small-btn" data-eject-pid="${p.pid}">${escapeHtml(tr('common.eject'))}</button>
          <button class="btn danger-ghost small-btn" data-kill-pid="${p.pid}">${escapeHtml(tr('common.kill'))}</button>
        </div>
      </div>
    `).join('');
  }

  function renderNodeIconHtml(node) {
    const name = String(node?.name || '').toLowerCase();
    const type = String(node?.type || '').toUpperCase();
    if (name.includes('verge')) {
      return `<img src="icons/clash-verge.png" alt="Clash Verge" />`;
    }
    if (name.includes('clash')) {
      return `<img src="icons/clash-win.png" alt="Clash" />`;
    }
    if (name.includes('v2ray')) {
      return `<img src="icons/v2rayn.png" alt="v2rayN" />`;
    }
    if (name.includes('neko')) {
      return `<img src="icons/nekobox.png" alt="NekoBox" />`;
    }
    if (type === 'SOCKS5') {
      return `<svg viewBox="0 0 32 32" fill="none"><rect width="32" height="32" rx="8" fill="#e8effd"/><path d="M16 7l7 3v5.5c0 4.4-3 8.1-7 9.5-4-1.4-7-5.1-7-9.5V10l7-3z" fill="#0f54c7" fill-opacity=".16" stroke="#0f54c7" stroke-width="1.8"/><path d="M13 16l2 2 4-4" stroke="#0f54c7" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    }
    return `<svg viewBox="0 0 32 32" fill="none"><rect width="32" height="32" rx="8" fill="#ecfdf5"/><circle cx="16" cy="16" r="7.5" stroke="#059669" stroke-width="1.8"/><path d="M8.5 16h15M16 8.5c2.2 2.1 3.3 4.6 3.3 7.5s-1.1 5.4-3.3 7.5c-2.2-2.1-3.3-4.6-3.3-7.5s1.1-5.4 3.3-7.5z" stroke="#059669" stroke-width="1.5"/></svg>`;
  }

  function renderUpstreams() {
    if (!appState) return;
    const list = document.getElementById('upstreamList');
    const upstreams = appState.upstreams || [];
    let latestCheck = '';

    list.innerHTML = upstreams.map(u => {
      if (u.lastCheck && u.lastCheck > latestCheck) latestCheck = u.lastCheck;
      let statusLine = `<span class="upstream-status-line">${escapeHtml(tr('up.statusUntested'))}</span>`;
      if (u.latencyMs >= 0) {
        statusLine = `<span class="upstream-status-line ok">${tr('up.statusOk', { ms: u.latencyMs })}</span>`;
      } else if (u.latencyMs === -2) {
        statusLine = `<span class="upstream-status-line fail">${tr('up.statusFail')}</span>`;
      }
      const hasAuth = !!(u.username && u.username.length > 0);
      const authTag = hasAuth ? `<span class="upstream-mini-tag">${escapeHtml(tr('up.tagAuth'))}</span>` : '';
      const autoTag = (!u.active && u.autoCheck) ? `<span class="upstream-mini-tag">${escapeHtml(tr('up.tagAuto'))}</span>` : '';
      const primaryOpBtn = u.active
        ? `<button class="btn-node-pill test" data-up-test="${escapeHtml(u.id)}">${escapeHtml(tr('up.btnTest'))}</button>`
        : `<button class="btn-node-pill select" data-up-select="${escapeHtml(u.id)}">${escapeHtml(tr('up.btnSelect'))}</button>`;

      return `
        <div class="upstream-card ${u.active ? 'active' : ''}" data-up-id="${escapeHtml(u.id)}">
          <div class="upstream-left">
            <div class="upstream-avatar">${renderNodeIconHtml(u)}</div>
            <div style="min-width:0;">
              <div class="upstream-name-row">
                <div class="upstream-name">${escapeHtml(u.name)}</div>
                ${authTag}
                ${autoTag}
              </div>
              <div class="upstream-addr">${escapeHtml(u.type)} - ${escapeHtml(u.addr)}</div>
            </div>
          </div>
          <div class="upstream-right">
            <div class="upstream-meta-col">
              ${u.active ? `<div><span class="badge badge-green">${escapeHtml(tr('up.badgeActive'))}</span></div>` : ''}
              ${statusLine}
            </div>
            <div class="upstream-card-ops">
              ${primaryOpBtn}
              <button class="btn-node-pill edit" data-up-edit="${escapeHtml(u.id)}">${escapeHtml(tr('up.btnEdit'))}</button>
            </div>
          </div>
        </div>
      `;
    }).join('');

    document.getElementById('upstreamSyncNote').textContent = latestCheck
      ? tr('up.syncAt', { time: latestCheck })
      : tr('up.syncNone');

    const act = appState.activeUpstream;
    if (!act || act.latencyMs === -1) {
      document.getElementById('upPanelAvail').textContent = tr('up.panelUntested');
      document.getElementById('upPanelAvail').className = 'muted';
      document.getElementById('upPanelBar').style.width = '0%';
      document.getElementById('upPanelLatency').textContent = 'URL · -';
    } else if (act.latencyMs >= 0) {
      document.getElementById('upPanelAvail').textContent = '100.0%';
      document.getElementById('upPanelAvail').className = 'text-green';
      document.getElementById('upPanelBar').style.width = '100%';
      document.getElementById('upPanelBar').style.background = '#16a34a';
      document.getElementById('upPanelLatency').textContent = `URL · ${act.latencyMs}ms`;
    } else {
      document.getElementById('upPanelAvail').textContent = '0%';
      document.getElementById('upPanelAvail').className = 'text-red';
      document.getElementById('upPanelBar').style.width = '100%';
      document.getElementById('upPanelBar').style.background = '#dc2626';
      document.getElementById('upPanelLatency').textContent = tr('up.panelTimeout');
    }
  }

  function renderDnsPage() {
    if (!appState) return;
    const dns = appState.dns || {};
    document.getElementById('dnsEnabledSwitch').checked = !!dns.enabled;
    document.getElementById('dnsIpDisplay').textContent = dns.server || '8.8.8.8';
    document.getElementById('dnsPortDisplay').textContent = `PORT ${dns.port || 53}`;
    const badge = document.getElementById('dnsModeBadge');
    if (dns.enabled) {
      badge.textContent = tr('dns.modeTunnel');
      badge.className = 'badge badge-green';
    } else {
      badge.textContent = tr('dns.modeDirect');
      badge.className = 'badge badge-gray';
    }

    const records = appState.dnsLogs || [];
    document.getElementById('dnsLogCount').textContent = tr('dns.logsCount', { n: records.length });
    const body = document.getElementById('dnsLogsBody');
    if (records.length === 0) {
      body.innerHTML = `<tr><td colspan="5" class="muted" style="text-align:center;padding:24px;">${escapeHtml(tr('dns.logsEmpty'))}</td></tr>`;
    } else {
      body.innerHTML = records.map(r => `
        <tr>
          <td>${escapeHtml(r.time)}</td>
          <td><strong>${escapeHtml(r.domain)}</strong></td>
          <td class="muted">${escapeHtml(r.ips)}</td>
          <td><span class="badge badge-gray">${escapeHtml(r.kind)}</span></td>
          <td><span class="badge badge-green">${escapeHtml(tr('dns.tunneled'))}</span></td>
        </tr>
      `).join('');
    }
  }

  function renderTrafficPage() {
    if (!appState) return;
    const sum = appState.summary || {};
    const d = splitBytes(sum.totalDown);
    const u = splitBytes(sum.totalUp);
    document.getElementById('kpiTotalDown').innerHTML = `${d.num} <span class="kpi-unit">${d.unit}</span>`;
    document.getElementById('kpiTotalUp').innerHTML = `${u.num} <span class="kpi-unit">${u.unit}</span>`;
    document.getElementById('kpiTotalConns').textContent = String(sum.totalConns || 0);
    document.getElementById('kpiAvgLat').textContent = (sum.avgLatency >= 0) ? `${sum.avgLatency} ms` : '-';
    document.getElementById('diagInjectedCount').textContent = String(sum.injectedCount || 0);
    document.getElementById('chartPeakLabel').textContent = formatBytes(sum.peakBps || 0) + '/s';

    // Chart Y-axis ticks & SVG bars
    const pts = appState.throughput || [];
    const maxVal = Math.max(1024, ...pts.map(p => p.total || 0));
    const yAxis = document.getElementById('chartYAxis');
    yAxis.innerHTML = `<span>${formatBytes(maxVal)}/s</span><span>${formatBytes(Math.round(maxVal / 2))}/s</span><span>0 B/s</span>`;

    const svg = document.getElementById('throughputChart');
    const W = 680, H = 170, padB = 14;
    const barSlot = W / Math.max(1, pts.length);
    const barW = Math.max(4, barSlot - 3);
    const usableH = H - padB - 6;

    let barsSvg = '';
    for (let i = 1; i <= 3; i++) {
      const y = 6 + (usableH * i) / 4;
      barsSvg += `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="#eceef5" stroke-dasharray="4 4" stroke-width="1" />`;
    }
    pts.forEach((p, idx) => {
      const h = Math.max(3, Math.round(((p.total || 0) / maxVal) * usableH));
      const x = idx * barSlot;
      const y = 6 + usableH - h;
      const color = (p.total > 0) ? '#15803d' : '#15803d33';
      barsSvg += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h}" rx="2" fill="${color}" />`;
    });
    svg.innerHTML = barsSvg;

    // Ranking table
    const procs = [...(appState.injectedProcesses || [])].sort((a, b) => (b.up + b.down) - (a.up + a.down));
    document.getElementById('trafficProcCount').textContent = tr('home.activeProcsCount', { n: procs.length });
    const body = document.getElementById('trafficRankingBody');
    if (procs.length === 0) {
      body.innerHTML = `<tr><td colspan="5" class="muted" style="text-align:center;padding:24px;">${escapeHtml(tr('tf.rankEmpty'))}</td></tr>`;
    } else {
      body.innerHTML = procs.map(p => `
        <tr>
          <td><strong>${escapeHtml(p.name)}</strong> <span class="muted small">(${p.pid})</span></td>
          <td class="text-green">${formatBytes(p.down)}</td>
          <td class="text-primary">${formatBytes(p.up)}</td>
          <td>${p.conns}</td>
          <td>${escapeHtml(p.node)}</td>
        </tr>
      `).join('');
    }

    // Live logs
    const tagFilter = document.getElementById('logFilterTag').value;
    const textFilter = document.getElementById('logFilterText').value.trim().toLowerCase();
    const box = document.getElementById('liveLogBox');
    const wasAtBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 30;

    const logs = (appState.logs || []).filter(l => {
      if (tagFilter && !String(l.tag || '').toUpperCase().includes(tagFilter.toUpperCase()) && !String(l.text || '').toUpperCase().includes(tagFilter.toUpperCase())) {
        return false;
      }
      if (textFilter && !String(l.text || '').toLowerCase().includes(textFilter)) {
        return false;
      }
      return true;
    });

    box.innerHTML = logs.map(l => {
      let cls = '';
      const upTag = (l.tag || '').toUpperCase();
      if (l.text.includes('FAILED') || l.text.includes('Error') || l.text.includes('fail')) cls = 'tag-fail';
      else if (upTag.includes('DNS')) cls = 'tag-dns';
      else if (upTag.includes('PROXY')) cls = 'tag-proxy';
      else if (upTag.includes('INIT') || upTag.includes('LAUNCH')) cls = 'tag-init';
      return `<div class="log-line ${cls}">${escapeHtml(l.time)} ${escapeHtml(l.text)}</div>`;
    }).join('');

    if (wasAtBottom) box.scrollTop = box.scrollHeight;
  }

  function renderSettingsPage() {
    if (!appState) return;
    const s = appState.settings || {};
    document.getElementById('setLanguage').value = (s.language === 'en') ? 'en' : 'zh-CN';
    document.getElementById('setStrictDns').checked = !!s.strictDns;
    const autoStartEl = document.getElementById('setAutoStart');
    if (autoStartEl) autoStartEl.checked = !!s.autoStart;
    document.getElementById('setMinimizeTray').checked = !!s.minimizeToTray;
    const urlInput = document.getElementById('setCheckUrl');
    if (document.activeElement !== urlInput) urlInput.value = s.checkUrl || 'http://www.google.com/generate_204';
    document.getElementById('setCheckInterval').value = String(s.checkIntervalSec ?? 60);
    document.getElementById('setLogLevel').value = s.logLevel || 'info';

    const svc = appState.service || {};
    const svcBadge = document.getElementById('svcStatusBadge');
    const btnInst = document.getElementById('btnSvcInstall');
    const btnStart = document.getElementById('btnSvcStart');
    const btnUninst = document.getElementById('btnSvcUninstall');
    if (svcBadge && btnInst && btnStart && btnUninst) {
      if (!svc.installed) {
        svcBadge.textContent = tr('set.svcNotInstalled');
        svcBadge.className = 'badge badge-gray';
        btnInst.classList.remove('hidden');
        btnStart.classList.add('hidden');
        btnUninst.classList.add('hidden');
      } else if (!svc.running) {
        svcBadge.textContent = tr('set.svcStopped');
        svcBadge.className = 'badge badge-red';
        btnInst.classList.add('hidden');
        btnStart.classList.remove('hidden');
        btnUninst.classList.remove('hidden');
      } else {
        svcBadge.textContent = tr(svc.brokerConnected ? 'set.svcRunning' : 'set.svcRunningNoPipe');
        svcBadge.className = 'badge badge-green';
        btnInst.classList.add('hidden');
        btnStart.classList.add('hidden');
        btnUninst.classList.remove('hidden');
      }
    }
  }

  // G-09: per-second ticks only re-render what is on screen. Hidden pages are
  // rendered when the user switches to them (see switchPage).
  let lastStaticDomLang = null;

  function activePageName() {
    const pg = document.querySelector('.page.active');
    return pg ? pg.id.replace(/^page-/, '') : 'processes';
  }

  function renderPage(name) {
    switch (name) {
      case 'processes': renderTargets(); break;
      case 'upstream': renderUpstreams(); break;
      case 'dns': renderDnsPage(); break;
      case 'traffic': renderTrafficPage(); break;
      case 'settings': renderSettingsPage(); break;
      default: break;
    }
  }

  function applyStaticDomIfNeeded(force) {
    if (!window.GhostI18n) return;
    const lang = window.GhostI18n.getLang();
    if (force || lang !== lastStaticDomLang) {
      window.GhostI18n.applyStaticDom();
      lastStaticDomLang = lang;
    }
  }

  function renderAll() {
    applyStaticDomIfNeeded(true);
    renderSidebarAndPill();
    renderTargets();
    renderUpstreams();
    renderDnsPage();
    renderTrafficPage();
    renderSettingsPage();
  }

  function renderVisible() {
    applyStaticDomIfNeeded(false);
    renderSidebarAndPill();
    renderPage(activePageName());
  }

  function applyState(state) {
    if (!state) return;
    // G-08: responses and ticks can arrive out of order; never let an older
    // snapshot overwrite a newer one.
    if (appState && typeof appState.rev === 'number' && typeof state.rev === 'number' &&
        state.rev < appState.rev) {
      return;
    }
    appState = state;
    processEvents = recentProcessEvents(state);
    if (window.GhostI18n && state.settings && state.settings.language) {
      window.GhostI18n.setLang(state.settings.language);
    }
    renderVisible();
  }

  // ---- Context Menu & Submenus ----
  function hideSubmenus() {
    document.getElementById('ctxSubUpstreamList').classList.add('hidden');
    document.getElementById('ctxSubDnsList').classList.add('hidden');
    document.getElementById('ctxSubGroupList').classList.add('hidden');
  }

  function hideContextMenu() {
    document.getElementById('cardContextMenu').classList.add('hidden');
    document.getElementById('groupContextMenu').classList.add('hidden');
    hideSubmenus();
    contextTargetId = null;
    contextGroupId = null;
  }

  function populateSubmenus(target) {
    const autoBtn = document.getElementById('ctxBtnAutoLaunch');
    const autoTxt = document.getElementById('ctxAutoLaunchText');
    if (autoBtn && autoTxt) {
      autoBtn.classList.toggle('active-item', !!target.autoLaunch);
      autoTxt.textContent = tr(target.autoLaunch ? 'ctx.autoLaunchUnset' : 'ctx.autoLaunchSet');
    }
    const upList = document.getElementById('ctxSubUpstreamList');
    const upstreams = appState?.upstreams || [];
    const curNodeId = target.nodeId || '';
    const items = [
      { id: '', label: tr('detail.followGlobal') },
      ...upstreams.map(u => ({ id: u.id, label: `${u.name} (${u.addr})` }))
    ];
    upList.innerHTML = items.map(it => `
      <button type="button" class="ctx-sub-item" data-sub-node="${escapeHtml(it.id)}">
        <span>${escapeHtml(it.label)}</span>
        <span class="ctx-check">${it.id === curNodeId ? '✓' : ''}</span>
      </button>
    `).join('');

    const dnsList = document.getElementById('ctxSubDnsList');
    const curDns = target.dnsMode || 'dot';
    dnsList.innerHTML = [
      { mode: 'dot', label: tr('detail.dnsDot') },
      { mode: 'system', label: tr('modal.target.dnsSystem') }
    ].map(it => `
      <button type="button" class="ctx-sub-item" data-sub-dns="${it.mode}">
        <span>${escapeHtml(it.label)}</span>
        <span class="ctx-check">${it.mode === curDns ? '✓' : ''}</span>
      </button>
    `).join('');

    const grpList = document.getElementById('ctxSubGroupList');
    const groups = appState?.groups || [];
    grpList.innerHTML = `
      <button type="button" class="ctx-sub-item" data-sub-new-group="1">
        <span>${escapeHtml(tr('ctx.newGroup'))}</span>
        <span class="ctx-check"></span>
      </button>
      ${groups.map(g => `
        <button type="button" class="ctx-sub-item" data-sub-group="${escapeHtml(g.id)}">
          <span>📁 ${escapeHtml(g.name)}</span>
          <span class="ctx-check"></span>
        </button>
      `).join('')}
    `;
  }

  function positionSubmenu(triggerEl, submenuEl) {
    hideSubmenus();
    submenuEl.classList.remove('flip-left');
    submenuEl.classList.remove('hidden');
    const rect = submenuEl.getBoundingClientRect();
    if (rect.right > window.innerWidth - 10) {
      submenuEl.classList.add('flip-left');
    }
  }

  document.getElementById('ctxSubUpstream').addEventListener('mouseenter', () => {
    positionSubmenu(document.getElementById('ctxSubUpstream'), document.getElementById('ctxSubUpstreamList'));
  });
  document.getElementById('ctxSubDns').addEventListener('mouseenter', () => {
    positionSubmenu(document.getElementById('ctxSubDns'), document.getElementById('ctxSubDnsList'));
  });
  document.getElementById('ctxSubGroup').addEventListener('mouseenter', () => {
    positionSubmenu(document.getElementById('ctxSubGroup'), document.getElementById('ctxSubGroupList'));
  });

  document.addEventListener('click', e => {
    if (!e.target.closest('#cardContextMenu') &&
        !e.target.closest('#groupContextMenu') &&
        !e.target.closest('[data-menu-target]') &&
        !e.target.closest('[data-menu-group]')) {
      hideContextMenu();
    }
  });

  let renamingMode = 'target'; // 'target' | 'group'
  let renamingEntityId = null;

  function openRenameModal(mode, id, title, subtitle, currentName) {
    renamingMode = mode;
    renamingEntityId = id;
    document.getElementById('renameModalTitle').textContent = title;
    document.getElementById('renameModalPath').textContent = subtitle;
    document.getElementById('renameInput').value = currentName;
    document.getElementById('renameModalBackdrop').classList.remove('hidden');
    setTimeout(() => document.getElementById('renameInput').focus(), 20);
  }

  document.getElementById('btnRenameCancel').addEventListener('click', () => {
    document.getElementById('renameModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnRenameSave').addEventListener('click', async () => {
    const name = document.getElementById('renameInput').value.trim();
    if (!name || !renamingEntityId) return;
    const method = renamingMode === 'group' ? 'groups/rename' : 'targets/update';
    const res = await rpc(method, { id: renamingEntityId, name });
    if (res.state) applyState(res.state);
    document.getElementById('renameModalBackdrop').classList.add('hidden');
    showToast(res.ok ? tr('toast.renamed') : (res.error || tr('toast.renameFail')), !res.ok);
  });

  document.getElementById('cardContextMenu').addEventListener('click', async e => {
    const subNode = e.target.closest('[data-sub-node]');
    const subDns = e.target.closest('[data-sub-dns]');
    const subNewGrp = e.target.closest('[data-sub-new-group]');
    const subGrp = e.target.closest('[data-sub-group]');
    if (subNode && contextTargetId) {
      const id = contextTargetId;
      const nodeId = subNode.dataset.subNode;
      hideContextMenu();
      const res = await rpc('targets/update', { id, nodeId });
      if (res.state) applyState(res.state);
      showToast(tr('toast.swNode'));
      return;
    }
    if (subDns && contextTargetId) {
      const id = contextTargetId;
      const dnsMode = subDns.dataset.subDns;
      hideContextMenu();
      const res = await rpc('targets/update', { id, dnsMode });
      if (res.state) applyState(res.state);
      showToast(tr('toast.swDns'));
      return;
    }
    if (subNewGrp && contextTargetId) {
      const id = contextTargetId;
      hideContextMenu();
      const res = await rpc('groups/create', { name: window.GhostI18n?.getLang() === 'en' ? 'New Group' : '新建卡片组', targetIds: [id] });
      if (res.state) applyState(res.state);
      if (res.ok && res.id) { selectedTargetId = null; selectedTerminalCard = false; selectedGroupId = res.id; renderTargets(); }
      showToast(res.ok ? tr('toast.grpCreated') : (res.error || tr('toast.opFail')), !res.ok);
      return;
    }
    if (subGrp && contextTargetId) {
      const targetId = contextTargetId;
      const groupId = subGrp.dataset.subGroup;
      hideContextMenu();
      const res = await rpc('groups/addMember', { groupId, targetId });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.grpJoined') : (res.error || tr('toast.opFail')), !res.ok);
      return;
    }

    const btn = e.target.closest('[data-ctx]');
    if (!btn || !contextTargetId) return;
    const action = btn.dataset.ctx;
    const id = contextTargetId;
    hideContextMenu();

    if (action === 'launch') {
      const res = await rpc('targets/launch', { id });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.launchedPid', { pid: res.pid }) : (res.error || tr('toast.launchFail')), !res.ok);
    } else if (action === 'autoLaunch') {
      const t = (appState?.targets || []).find(x => x.id === id);
      if (!t) return;
      const nextVal = !t.autoLaunch;
      const res = await rpc('targets/update', { id, autoLaunch: nextVal });
      if (res.state) applyState(res.state);
      if (res.ok) {
        showToast(tr(nextVal ? 'toast.autoLaunchOn' : 'toast.autoLaunchOff'));
        if (nextVal) showAutoLaunchNotice(t.name);
      } else {
        showToast(res.error || tr('toast.opFail'), true);
      }
    } else if (action === 'inject') {
      const res = await rpc('targets/injectRunning', { id });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.injectedCnt', { n: res.count }) : (res.error || tr('toast.noInjInst')), !res.ok);
    } else if (action === 'pinTop') {
      const res = await rpc('targets/pinTop', { id });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.pinned') : (res.error || tr('toast.opFail')), !res.ok);
    } else if (action === 'rename') {
      const t = (appState?.targets || []).find(x => x.id === id);
      if (t) openRenameModal('target', t.id, tr('modal.rename.titleApp'), t.path, t.name);
    } else if (action === 'edit') {
      const t = (appState?.targets || []).find(x => x.id === id);
      if (t) openTargetModal(t, t);
    } else if (action === 'stop') {
      const res = await rpc('targets/stop', { id });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.stoppedCnt', { n: res.killed }) : tr('toast.noRunInst'), !res.ok);
    } else if (action === 'remove') {
      const res = await rpc('targets/remove', { id });
      if (selectedTargetId === id) selectedTargetId = null;
      if (res.state) applyState(res.state);
      showToast(tr('toast.removedApp'));
    }
  });

  document.getElementById('groupContextMenu').addEventListener('click', async e => {
    const btn = e.target.closest('[data-grp-ctx]');
    if (!btn || !contextGroupId) return;
    const action = btn.dataset.grpCtx;
    const id = contextGroupId;
    hideContextMenu();

    if (action === 'launchAll') {
      const res = await rpc('groups/launchAll', { id });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.grpLaunched', { n: res.launched }) : (res.error || tr('toast.launchFail')), !res.ok);
    } else if (action === 'stopAll') {
      const res = await rpc('groups/stopAll', { id });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.grpStopped', { n: res.killed }) : tr('toast.grpNoRun'), !res.ok);
    } else if (action === 'rename') {
      const g = (appState?.groups || []).find(x => x.id === id);
      if (g) openRenameModal('group', g.id, tr('modal.rename.titleGrp'), tr('detail.grpPath', { m: (g.targetIds || []).length }), g.name);
    } else if (action === 'dissolve') {
      const res = await rpc('groups/dissolve', { id });
      if (selectedGroupId === id) selectedGroupId = null;
      if (res.state) applyState(res.state);
      showToast(tr('toast.grpDissolved'));
    }
  });

  // ---- Modals ----
  async function refreshTargetRunningBanner() {
    const warnEl = document.getElementById('targetRunningWarn');
    const launchBtn = document.getElementById('btnTargetSaveLaunch');
    if (editingTargetId || !pendingNewTargetPath) {
      warnEl.classList.add('hidden');
      launchBtn.disabled = false;
      return;
    }
    const res = await rpc('targets/checkRunning', { path: pendingNewTargetPath });
    const count = (res && res.ok) ? (res.count || 0) : 0;
    if (count > 0) {
      document.getElementById('targetRunningWarnText').textContent =
        tr('modal.target.runningWarn', { n: count });
      warnEl.classList.remove('hidden');
      launchBtn.disabled = true;
    } else {
      warnEl.classList.add('hidden');
      launchBtn.disabled = false;
    }
  }

  function openTargetModal(item, existingTarget = null) {
    editingTargetId = existingTarget ? existingTarget.id : null;
    pendingNewTargetPath = existingTarget ? existingTarget.path : (item.path || '');

    document.getElementById('targetModalTitle').textContent = tr(existingTarget ? 'modal.target.titleEdit' : 'modal.target.titleNew');
    document.getElementById('targetModalPath').textContent = pendingNewTargetPath;
    document.getElementById('targetNameInput').value = existingTarget ? existingTarget.name : (item.name || '');
    document.getElementById('targetArgsInput').value = existingTarget ? (existingTarget.args || '') : (item.args || '');

    const sel = document.getElementById('targetNodeSelect');
    const upstreams = appState?.upstreams || [];
    sel.innerHTML = `<option value="">${escapeHtml(tr('modal.target.nodeGlobal'))}</option>` +
      upstreams.map(u => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.name)} (${escapeHtml(u.addr)})</option>`).join('');
    sel.value = existingTarget ? (existingTarget.nodeId || '') : '';

    document.getElementById('targetDnsSelect').value = existingTarget ? (existingTarget.dnsMode || 'dot') : 'dot';
    document.getElementById('targetSyncSelect').value = (existingTarget && existingTarget.syncHandshake) ? '1' : '0';
    document.getElementById('targetUdpSelect').value = existingTarget ? (existingTarget.udpMode || 'block_quic') : 'block_quic';
    document.getElementById('targetTreeCheck').checked = existingTarget ? !!existingTarget.autoTree : true;
    const autoCheck = document.getElementById('targetAutoLaunchCheck');
    if (autoCheck) autoCheck.checked = existingTarget ? !!existingTarget.autoLaunch : false;

    document.getElementById('targetRunningWarn').classList.add('hidden');
    document.getElementById('btnTargetSaveLaunch').disabled = false;
    document.getElementById('targetModalBackdrop').classList.remove('hidden');
    refreshTargetRunningBanner();
  }

  function closeTargetModal() {
    document.getElementById('targetModalBackdrop').classList.add('hidden');
  }

  async function saveTarget(launchNow) {
    const autoCheck = document.getElementById('targetAutoLaunchCheck');
    const prevTarget = editingTargetId ? (appState?.targets || []).find(x => x.id === editingTargetId) : null;
    const wantAutoLaunch = autoCheck ? autoCheck.checked : false;
    const payload = {
      name: document.getElementById('targetNameInput').value.trim(),
      args: document.getElementById('targetArgsInput').value.trim(),
      nodeId: document.getElementById('targetNodeSelect').value,
      dnsMode: document.getElementById('targetDnsSelect').value,
      syncHandshake: document.getElementById('targetSyncSelect').value === '1',
      udpMode: document.getElementById('targetUdpSelect').value,
      autoTree: document.getElementById('targetTreeCheck').checked,
      autoLaunch: wantAutoLaunch
    };

    let res;
    if (editingTargetId) {
      res = await rpc('targets/update', { id: editingTargetId, ...payload });
      if (res.ok && launchNow) {
        res = await rpc('targets/launch', { id: editingTargetId });
      }
    } else {
      res = await rpc('targets/add', { path: pendingNewTargetPath, launchNow, ...payload });
      if (res.ok && res.id) selectedTargetId = res.id;
    }

    if (res.state) applyState(res.state);
    if (!res.ok) {
      showToast(res.error || tr('toast.opFail'), true);
      return;
    }
    closeTargetModal();
    showToast(tr(launchNow ? 'toast.savedLaunch' : 'toast.savedApp'));
    if (wantAutoLaunch && (!prevTarget || !prevTarget.autoLaunch)) {
      showAutoLaunchNotice(payload.name || pendingNewTargetPath);
    }
  }

  // ---- Task Manager Modal ----
  let taskAppGroups = [];

  async function loadTaskManager() {
    const injectedOnly = document.getElementById('taskInjectedOnly').checked;
    const res = await rpc('processes/list', { injectedOnly });
    if (res.ok) {
      taskProcesses = res.data || [];
      renderTaskList();
    }
  }

  function renderTaskList() {
    const q = document.getElementById('taskSearchInput').value.trim().toLowerCase();
    const listEl = document.getElementById('taskAppList');
    const groupMap = new Map();

    for (const p of taskProcesses) {
      const exeName = String(p.name || '').trim();
      if (!exeName || exeName.toLowerCase() === 'ghost-proxifier-gui.exe') continue;
      const fullPath = String(p.path || '').trim();
      const key = (fullPath || exeName).toLowerCase();
      let g = groupMap.get(key);
      if (!g) {
        g = {
          key,
          exeName,
          path: fullPath || exeName,
          displayName: exeName.replace(/\.exe$/i, ''),
          windowTitle: '',
          mainPid: p.pid,
          pids: [],
          injectedPids: [],
          arch: p.arch || 'x64',
          icon: p.icon || '',
          isWinStore: fullPath.toLowerCase().includes('\\windowsapps\\')
        };
        groupMap.set(key, g);
      }
      g.pids.push(p.pid);
      if (p.injected) g.injectedPids.push(p.pid);
      if (!g.icon && p.icon) g.icon = p.icon;
      const wt = String(p.windowTitle || '').trim();
      if (wt && (!g.windowTitle || wt.length > g.windowTitle.length)) {
        g.windowTitle = wt;
        g.displayName = wt;
        g.mainPid = p.pid;
      }
    }

    let groups = Array.from(groupMap.values()).filter(g => {
      if (!q) return true;
      return g.displayName.toLowerCase().includes(q) ||
        g.exeName.toLowerCase().includes(q) ||
        g.path.toLowerCase().includes(q) ||
        g.pids.some(pid => String(pid).includes(q));
    });

    groups.sort((a, b) => {
      const injDiff = (b.injectedPids.length > 0 ? 1 : 0) - (a.injectedPids.length > 0 ? 1 : 0);
      if (injDiff !== 0) return injDiff;
      const winDiff = (b.windowTitle ? 1 : 0) - (a.windowTitle ? 1 : 0);
      if (winDiff !== 0) return winDiff;
      return a.displayName.localeCompare(b.displayName);
    });

    taskAppGroups = groups.slice(0, 180);
    if (taskAppGroups.length === 0) {
      listEl.innerHTML = `<div class="empty-box" style="padding:24px;">${escapeHtml(tr('modal.task.empty'))}</div>`;
      return;
    }

    listEl.innerHTML = taskAppGroups.map((g, idx) => {
      const injCnt = g.injectedPids.length;
      const storeBadge = g.isWinStore ? '<span class="task-badge-store">WinStore</span>' : '';
      const injBadge = injCnt > 0 ? `<span class="badge badge-gray">${escapeHtml(tr('modal.task.injectedCount', { n: injCnt }))}</span>` : '';
      const cntBadge = g.pids.length > 1 ? `<span class="upstream-mini-tag">${escapeHtml(tr('modal.task.instCount', { n: g.pids.length }))}</span>` : '';
      return `
        <div class="task-app-row">
          <div class="task-app-left">
            <div class="task-app-icon">${renderIconHtml(g.icon, g.displayName)}</div>
            <div class="task-app-info">
              <div class="task-app-title-row">
                <div class="task-app-title" title="${escapeHtml(g.displayName)}">${escapeHtml(g.displayName)}</div>
                ${storeBadge}
                ${injBadge}
                ${cntBadge}
              </div>
              <div class="task-app-path" title="${escapeHtml(g.path)}">${escapeHtml(g.path)} (PID: ${g.mainPid})</div>
            </div>
          </div>
          <div class="task-app-ops">
            ${injCnt > 0 ? `<button class="btn ghost small-btn" data-tm-eject-idx="${idx}">${escapeHtml(tr('common.eject'))}</button>` : ''}
            <button class="btn primary small-btn" data-tm-select-idx="${idx}">${escapeHtml(tr('modal.task.chooseBtn'))}</button>
          </div>
        </div>
      `;
    }).join('');
  }

  // ---- Upstream Modal ----
  function openUpstreamModal(existing = null) {
    editingUpstreamId = existing ? existing.id : null;
    document.getElementById('upModalTitle').textContent = tr(existing ? 'modal.up.titleEdit' : 'modal.up.titleAdd');
    document.getElementById('upNameInput').value = existing ? existing.name : '';
    document.getElementById('upAddrInput').value = existing ? existing.addr : '';
    document.getElementById('upTypeSelect').value = existing ? (existing.type || 'Mixed') : 'Mixed';
    document.getElementById('upUserInput').value = existing ? (existing.username || '') : '';
    // G-10: the stored password is never sent to the UI. Leave the field empty;
    // an empty value on save means "keep the current password".
    const passInput = document.getElementById('upPassInput');
    passInput.value = '';
    const passPhKey = (existing && existing.hasPassword) ? 'modal.up.passKeepPh' : 'modal.up.credPh';
    passInput.dataset.i18nPh = passPhKey;
    passInput.placeholder = tr(passPhKey);
    document.getElementById('upAutoCheckSwitch').checked = existing ? !!existing.autoCheck : false;
    document.getElementById('btnUpDelete').classList.toggle('hidden', !existing);
    document.getElementById('upstreamModalBackdrop').classList.remove('hidden');
  }

  // ---- Discover Modal ----
  let discoveredApps = [];
  let selectedDiscoverKeys = new Set();

  function discoverKey(it) {
    return `${String(it.path).toLowerCase()}|${String(it.args || '').toLowerCase()}`;
  }

  function trDiscoverSource(src) {
    const map = {
      '桌面': 'modal.disc.srcDesktop',
      '公共桌面': 'modal.disc.srcPubDesktop',
      '开始菜单': 'modal.disc.srcStart',
      '公共开始菜单': 'modal.disc.srcPubStart',
      '本地安装': 'modal.disc.srcLocal',
      '注册表安装': 'modal.disc.srcReg',
      '微软商店': 'modal.disc.srcStore'
    };
    return map[src] ? tr(map[src]) : src;
  }

  function updateDiscoverBatchBtn() {
    const btn = document.getElementById('btnDiscoverAddBatch');
    const n = selectedDiscoverKeys.size;
    btn.disabled = n === 0;
    btn.textContent = tr('modal.disc.batchAdd', { n });
  }

  function getFilteredDiscoveredApps() {
    const q = document.getElementById('discoverSearchInput').value.trim().toLowerCase();
    const src = document.getElementById('discoverSourceFilter').value;
    const hideAdded = document.getElementById('discoverHideAdded').checked;
    return discoveredApps.filter(it => {
      if (hideAdded && it.alreadyAdded) return false;
      if (src && it.source !== src) return false;
      if (q && !String(it.name).toLowerCase().includes(q) && !String(it.path).toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function renderDiscoverList() {
    const wrap = document.getElementById('discoverListWrap');
    const list = getFilteredDiscoveredApps();
    document.getElementById('discoverCountNote').textContent = tr('modal.disc.countNote', { shown: list.length, total: discoveredApps.length });

    if (list.length === 0) {
      wrap.innerHTML = `<div class="empty-box" style="padding:28px;">${escapeHtml(tr('modal.disc.empty'))}</div>`;
      updateDiscoverBatchBtn();
      return;
    }

    wrap.innerHTML = list.map(it => {
      const k = discoverKey(it);
      const checked = selectedDiscoverKeys.has(k);
      return `
        <div class="discover-row">
          <div class="discover-left">
            <input type="checkbox" data-disc-check="${escapeHtml(k)}" ${checked ? 'checked' : ''} ${it.alreadyAdded ? 'disabled' : ''} />
            <div class="discover-icon">${renderIconHtml(it.icon, it.name)}</div>
            <div class="discover-meta">
              <div class="discover-title-row">
                <span class="discover-name">${escapeHtml(it.name)}</span>
                <span class="badge badge-gray">${escapeHtml(trDiscoverSource(it.source))}</span>
                ${it.alreadyAdded ? `<span class="badge badge-green">${escapeHtml(tr('modal.disc.already'))}</span>` : ''}
              </div>
              <div class="discover-path" title="${escapeHtml(it.path)}">${escapeHtml(it.path)}${it.args ? ' ' + escapeHtml(it.args) : ''}</div>
            </div>
          </div>
          <div class="inline-form">
            ${it.alreadyAdded
              ? `<span class="muted small">${escapeHtml(tr('modal.disc.inList'))}</span>`
              : `<button class="btn secondary small-btn" data-disc-config="${escapeHtml(k)}">${escapeHtml(tr('modal.disc.cfgAdd'))}</button>`}
          </div>
        </div>
      `;
    }).join('');
    updateDiscoverBatchBtn();
  }

  async function openDiscoverModal() {
    document.getElementById('discoverModalBackdrop').classList.remove('hidden');
    const wrap = document.getElementById('discoverListWrap');
    wrap.innerHTML = `<div class="empty-box" style="padding:28px;">${escapeHtml(tr('modal.disc.scanning'))}</div>`;
    selectedDiscoverKeys.clear();
    updateDiscoverBatchBtn();
    const res = await rpc('targets/scanApps');
    if (!res.ok) {
      wrap.innerHTML = `<div class="empty-box" style="padding:28px;color:#dc2626;">${escapeHtml(tr('toast.opFail'))}: ${escapeHtml(res.error || '')}</div>`;
      return;
    }
    discoveredApps = res.items || [];
    renderDiscoverList();
  }

  document.getElementById('btnSmartDrop').addEventListener('click', openDiscoverModal);
  document.getElementById('btnDiscoverClose').addEventListener('click', () => {
    document.getElementById('discoverModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnDiscoverRescan').addEventListener('click', openDiscoverModal);
  document.getElementById('btnDiscoverBrowse').addEventListener('click', async () => {
    document.getElementById('discoverModalBackdrop').classList.add('hidden');
    await pickTargetFile();
  });
  document.getElementById('discoverSearchInput').addEventListener('input', renderDiscoverList);
  document.getElementById('discoverSourceFilter').addEventListener('change', renderDiscoverList);
  document.getElementById('discoverHideAdded').addEventListener('change', renderDiscoverList);

  document.getElementById('discoverListWrap').addEventListener('change', e => {
    const cb = e.target.closest('[data-disc-check]');
    if (!cb) return;
    const k = cb.dataset.discCheck;
    if (cb.checked) selectedDiscoverKeys.add(k);
    else selectedDiscoverKeys.delete(k);
    updateDiscoverBatchBtn();
  });

  document.getElementById('discoverListWrap').addEventListener('click', e => {
    const cfgBtn = e.target.closest('[data-disc-config]');
    if (!cfgBtn) return;
    const k = cfgBtn.dataset.discConfig;
    const found = discoveredApps.find(it => discoverKey(it) === k);
    if (found) {
      document.getElementById('discoverModalBackdrop').classList.add('hidden');
      openTargetModal(found);
    }
  });

  document.getElementById('btnDiscoverSelectAll').addEventListener('click', () => {
    const list = getFilteredDiscoveredApps().filter(it => !it.alreadyAdded);
    const allSelected = list.length > 0 && list.every(it => selectedDiscoverKeys.has(discoverKey(it)));
    list.forEach(it => {
      const k = discoverKey(it);
      if (allSelected) selectedDiscoverKeys.delete(k);
      else selectedDiscoverKeys.add(k);
    });
    renderDiscoverList();
  });

  document.getElementById('btnDiscoverAddBatch').addEventListener('click', async () => {
    const items = discoveredApps.filter(it => !it.alreadyAdded && selectedDiscoverKeys.has(discoverKey(it)));
    if (items.length === 0) return;
    const res = await rpc('targets/addBatch', { items });
    if (res.state) applyState(res.state);
    if (res.ok) {
      document.getElementById('discoverModalBackdrop').classList.add('hidden');
      showToast(tr('toast.batchAdded', { n: res.added }));
    } else {
      showToast(res.error || tr('toast.opFail'), true);
    }
  });

  // ---- Event Wiring ----
  async function pickTargetFile() {
    const res = await rpc('targets/pickFile');
    if (!res.ok) { showToast(res.error || tr('toast.opFail'), true); return; }
    if (!res.cancelled && res.item) openTargetModal(res.item);
  }
  document.getElementById('btnPickFile').addEventListener('click', pickTargetFile);

  document.getElementById('btnTaskManager').addEventListener('click', async () => {
    document.getElementById('taskModalBackdrop').classList.remove('hidden');
    await loadTaskManager();
  });
  document.getElementById('btnTaskClose').addEventListener('click', () => {
    document.getElementById('taskModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnTaskRefresh').addEventListener('click', loadTaskManager);
  document.getElementById('taskInjectedOnly').addEventListener('change', loadTaskManager);
  document.getElementById('taskSearchInput').addEventListener('input', renderTaskList);

  document.getElementById('taskAppList').addEventListener('click', async e => {
    const selBtn = e.target.closest('[data-tm-select-idx]');
    const ejBtn = e.target.closest('[data-tm-eject-idx]');
    if (selBtn) {
      const g = taskAppGroups[Number(selBtn.dataset.tmSelectIdx)];
      if (!g) return;
      document.getElementById('taskModalBackdrop').classList.add('hidden');
      const pathLow = g.path.toLowerCase();
      const existing = (appState?.targets || []).find(t => String(t.path || '').toLowerCase() === pathLow);
      if (existing) {
        openTargetModal(existing, existing);
      } else {
        openTargetModal({ name: g.displayName, path: g.path, args: '' }, null);
      }
    } else if (ejBtn) {
      const g = taskAppGroups[Number(ejBtn.dataset.tmEjectIdx)];
      if (!g || g.injectedPids.length === 0) return;
      let okCnt = 0;
      for (const pid of g.injectedPids) {
        const res = await rpc('processes/eject', { pid });
        if (res.ok) okCnt++;
        if (res.state) applyState(res.state);
      }
      showToast(okCnt > 0 ? tr('toast.ejectedCnt', { n: okCnt }) : tr('toast.opFail'), okCnt === 0);
      await loadTaskManager();
    }
  });

  document.getElementById('btnOpenCmd').addEventListener('click', async () => {
    const res = await rpc('processes/openTerminal', { powershell: false });
    if (res.state) applyState(res.state);
    showToast(res.ok ? tr('toast.termOpened', { pid: res.pid }) : (res.error || tr('toast.opFail')), !res.ok);
  });

  document.getElementById('btnOpenPs').addEventListener('click', async () => {
    const res = await rpc('processes/openTerminal', { powershell: true });
    if (res.state) applyState(res.state);
    showToast(res.ok ? tr('toast.termOpened', { pid: res.pid }) : (res.error || tr('toast.opFail')), !res.ok);
  });

  function openFloatingMenu(menuEl, x, y) {
    hideContextMenu();
    menuEl.classList.remove('hidden');
    const mRect = menuEl.getBoundingClientRect();
    const left = Math.min(window.innerWidth - mRect.width - 10, x);
    const top = Math.min(window.innerHeight - mRect.height - 10, y);
    menuEl.style.left = Math.max(8, left) + 'px';
    menuEl.style.top = Math.max(8, top) + 'px';
  }

  document.getElementById('targetsGrid').addEventListener('click', e => {
    const grpMenuBtn = e.target.closest('[data-menu-group]');
    if (grpMenuBtn) {
      e.stopPropagation();
      const id = grpMenuBtn.dataset.menuGroup;
      const rect = grpMenuBtn.getBoundingClientRect();
      openFloatingMenu(document.getElementById('groupContextMenu'), rect.left, rect.bottom + 4);
      contextGroupId = id;
      return;
    }
    const menuBtn = e.target.closest('[data-menu-target]');
    if (menuBtn) {
      e.stopPropagation();
      const id = menuBtn.dataset.menuTarget;
      const t = (appState?.targets || []).find(x => x.id === id);
      if (t) populateSubmenus(t);
      const rect = menuBtn.getBoundingClientRect();
      openFloatingMenu(document.getElementById('cardContextMenu'), rect.left, rect.bottom + 4);
      contextTargetId = id;
      return;
    }
    const grpCard = e.target.closest('[data-group-id]');
    if (grpCard) {
      selectedGroupId = grpCard.dataset.groupId;
      selectedTargetId = null;
      selectedTerminalCard = false;
      renderTargets();
      return;
    }
    const card = e.target.closest('[data-target-id]');
    if (!card) return;
    selectedTargetId = card.dataset.targetId;
    selectedGroupId = null;
    selectedTerminalCard = false;
    renderTargets();
  });

  document.getElementById('terminalsGrid').addEventListener('click', e => {
    if (e.target.closest('[data-terminal-card]')) {
      selectedTerminalCard = true;
      selectedTargetId = null;
      selectedGroupId = null;
      renderTargets();
    }
  });

  // Also support right-clicking any app card or group card directly
  document.getElementById('targetsGrid').addEventListener('contextmenu', e => {
    const grpCard = e.target.closest('[data-group-id]');
    if (grpCard) {
      e.preventDefault();
      const id = grpCard.dataset.groupId;
      openFloatingMenu(document.getElementById('groupContextMenu'), e.clientX, e.clientY);
      contextGroupId = id;
      return;
    }
    const card = e.target.closest('[data-target-id]');
    if (!card) return;
    e.preventDefault();
    const id = card.dataset.targetId;
    const t = (appState?.targets || []).find(x => x.id === id);
    if (t) populateSubmenus(t);
    openFloatingMenu(document.getElementById('cardContextMenu'), e.clientX, e.clientY);
    contextTargetId = id;
  });

  // Drag-and-drop cards onto another card or group to merge into a card group
  let draggingTargetId = null;
  document.getElementById('targetsGrid').addEventListener('dragstart', e => {
    const card = e.target.closest('[data-target-id]');
    if (!card) return;
    draggingTargetId = card.dataset.targetId;
    e.dataTransfer.setData('text/ghost-card-id', draggingTargetId);
    e.dataTransfer.effectAllowed = 'move';
  });
  document.getElementById('targetsGrid').addEventListener('dragover', e => {
    if (!draggingTargetId) return;
    const overCard = e.target.closest('[data-target-id], [data-group-id]');
    if (!overCard) return;
    if (overCard.dataset.targetId === draggingTargetId) return;
    e.preventDefault();
    overCard.classList.add('drag-over');
  });
  document.getElementById('targetsGrid').addEventListener('dragleave', e => {
    const overCard = e.target.closest('[data-target-id], [data-group-id]');
    if (overCard) overCard.classList.remove('drag-over');
  });
  document.getElementById('targetsGrid').addEventListener('drop', async e => {
    document.querySelectorAll('.app-card.drag-over').forEach(el => el.classList.remove('drag-over'));
    if (!draggingTargetId) return;
    const srcId = draggingTargetId;
    draggingTargetId = null;

    const targetGroup = e.target.closest('[data-group-id]');
    if (targetGroup) {
      e.preventDefault();
      e.stopPropagation();
      const res = await rpc('groups/addMember', { groupId: targetGroup.dataset.groupId, targetId: srcId });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.joinedGrp') : (res.error || tr('toast.opFail')), !res.ok);
      return;
    }
    const targetCard = e.target.closest('[data-target-id]');
    if (targetCard && targetCard.dataset.targetId !== srcId) {
      e.preventDefault();
      e.stopPropagation();
      const res = await rpc('groups/create', { name: window.GhostI18n?.getLang() === 'en' ? 'New Group' : '新建卡片组', targetIds: [targetCard.dataset.targetId, srcId] });
      if (res.state) applyState(res.state);
      if (res.ok && res.id) { selectedTargetId = null; selectedTerminalCard = false; selectedGroupId = res.id; renderTargets(); }
      showToast(res.ok ? tr('toast.mergedGrp') : (res.error || tr('toast.opFail')), !res.ok);
    }
  });
  document.getElementById('targetsGrid').addEventListener('dragend', () => {
    draggingTargetId = null;
    document.querySelectorAll('.app-card.drag-over').forEach(el => el.classList.remove('drag-over'));
  });

  document.getElementById('btnCloseDetail').addEventListener('click', () => {
    selectedTargetId = null;
    selectedGroupId = null;
    selectedTerminalCard = false;
    renderTargets();
  });

  document.getElementById('activeProcsList').addEventListener('click', async e => {
    const ej = e.target.closest('[data-eject-pid]');
    const kl = e.target.closest('[data-kill-pid]');
    if (ej) {
      const pid = Number(ej.dataset.ejectPid);
      const res = await rpc('processes/eject', { pid });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.ejectedOk') : (res.error || tr('toast.opFail')), !res.ok);
    } else if (kl) {
      const pid = Number(kl.dataset.killPid);
      const res = await rpc('processes/terminate', { pid });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.killedProc') : (res.error || tr('toast.opFail')), !res.ok);
    }
  });

  // Detail Panel delegated events (supports Single App, Card Group, and Terminal Group)
  document.getElementById('detailPanel').addEventListener('click', async e => {
    const btn = e.target.closest('button');
    if (!btn) return;
    const id = btn.id;
    if (id === 'btnCloseDetail') return;
    if (id === 'btnDetailHeaderEdit' && selectedTargetId) {
      const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
      if (t) openTargetModal(t, t);
      return;
    }
    if (id === 'btnDetailLaunch' && selectedTargetId) {
      const res = await rpc('targets/launch', { id: selectedTargetId });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.launchedPid', { pid: res.pid }) : (res.error || tr('toast.launchFail')), !res.ok);
    } else if (id === 'btnDetailInjectRunning' && selectedTargetId) {
      const res = await rpc('targets/injectRunning', { id: selectedTargetId });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.injectedCnt', { n: res.count }) : (res.error || tr('toast.noInjInst')), !res.ok);
    } else if (id === 'btnDetailEdit' && selectedTargetId) {
      const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
      if (t) openTargetModal(t, t);
    } else if (id === 'btnDetailStop' && selectedTargetId) {
      const res = await rpc('targets/stop', { id: selectedTargetId });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.stoppedCnt', { n: res.killed }) : tr('toast.noRunInst'), !res.ok);
    } else if (id === 'btnDetailRemove' && selectedTargetId) {
      const res = await rpc('targets/remove', { id: selectedTargetId });
      selectedTargetId = null;
      if (res.state) applyState(res.state);
      showToast(tr('toast.removedApp'));
    } else if (id === 'btnGrpDetailLaunchAll' && selectedGroupId) {
      const res = await rpc('groups/launchAll', { id: selectedGroupId });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.grpLaunched', { n: res.launched }) : (res.error || tr('toast.launchFail')), !res.ok);
    } else if (id === 'btnGrpDetailRename' && selectedGroupId) {
      const g = (appState?.groups || []).find(x => x.id === selectedGroupId);
      if (g) openRenameModal('group', g.id, tr('modal.rename.titleGrp'), tr('detail.grpPath', { m: (g.targetIds || []).length }), g.name);
    } else if (id === 'btnGrpDetailStopAll' && selectedGroupId) {
      const res = await rpc('groups/stopAll', { id: selectedGroupId });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.grpStopped', { n: res.killed }) : tr('toast.grpNoRun'), !res.ok);
    } else if (id === 'btnGrpDetailDissolve' && selectedGroupId) {
      const res = await rpc('groups/dissolve', { id: selectedGroupId });
      selectedGroupId = null;
      if (res.state) applyState(res.state);
      showToast(tr('toast.grpDissolved'));
    } else if (id === 'btnTermOpenCmd') {
      const res = await rpc('processes/openTerminal', { powershell: false });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.termOpened', { pid: res.pid }) : (res.error || tr('toast.opFail')), !res.ok);
    } else if (id === 'btnTermOpenPs') {
      const res = await rpc('processes/openTerminal', { powershell: true });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.termOpened', { pid: res.pid }) : (res.error || tr('toast.opFail')), !res.ok);
    } else if (id === 'btnTermStopAll') {
      const res = await rpc('terminals/stopAll');
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.termStopped', { n: res.killed }) : tr('toast.termNone'), !res.ok);
    } else if (btn.dataset.grpLaunchOne) {
      const res = await rpc('targets/launch', { id: btn.dataset.grpLaunchOne });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.launchedPid', { pid: res.pid }) : (res.error || tr('toast.launchFail')), !res.ok);
    } else if (btn.dataset.grpRemoveOne && selectedGroupId) {
      const res = await rpc('groups/removeMember', { groupId: selectedGroupId, targetId: btn.dataset.grpRemoveOne });
      if (res.state) applyState(res.state);
      showToast(tr('toast.grpRemovedMember'));
    } else if (btn.dataset.killPid) {
      const res = await rpc('processes/terminate', { pid: Number(btn.dataset.killPid) });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.killedProc') : (res.error || tr('toast.opFail')), !res.ok);
    }
  });

  // Inline Detail Drawer Quick Config Updates
  async function updateSelectedTargetInline(patch) {
    if (!selectedTargetId) return;
    const res = await rpc('targets/update', { id: selectedTargetId, ...patch });
    if (res.state) applyState(res.state);
    showToast(res.ok ? tr('toast.cfgUpdated') : (res.error || tr('toast.opFail')), !res.ok);
  }
  document.getElementById('detailTreeSelect').addEventListener('change', e => {
    updateSelectedTargetInline({ autoTree: e.target.value === '1' });
  });
  document.getElementById('detailNodeSelect').addEventListener('change', e => {
    updateSelectedTargetInline({ nodeId: e.target.value });
  });
  document.getElementById('detailDnsSelect').addEventListener('change', e => {
    updateSelectedTargetInline({ dnsMode: e.target.value });
  });
  document.getElementById('detailSyncSelect').addEventListener('change', e => {
    const syncHandshake = e.target.value === '1';
    e.target.classList.toggle('neutral', !syncHandshake);
    updateSelectedTargetInline({ syncHandshake });
  });
  document.getElementById('detailUdpSelect').addEventListener('change', e => {
    const udpMode = e.target.value;
    e.target.classList.toggle('neutral', udpMode === 'block_quic');
    updateSelectedTargetInline({ udpMode });
  });
  const detailAutoLaunchEl = document.getElementById('detailAutoLaunchSelect');
  if (detailAutoLaunchEl) {
    detailAutoLaunchEl.addEventListener('change', async e => {
      const autoLaunch = e.target.value === '1';
      e.target.classList.toggle('neutral', !autoLaunch);
      const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
      await updateSelectedTargetInline({ autoLaunch });
      if (autoLaunch && t) showAutoLaunchNotice(t.name);
    });
  }

  function showAutoLaunchNotice(appName) {
    const backdrop = document.getElementById('autoLaunchNoticeBackdrop');
    if (!backdrop) return;
    document.getElementById('autoLaunchNoticeDesc').textContent = tr('modal.autoLaunch.desc', { name: appName || '' });
    const hostBtn = document.getElementById('btnAutoLaunchNoticeHost');
    if (hostBtn) {
      const hostOn = !!(appState && appState.settings && appState.settings.autoStart);
      hostBtn.classList.toggle('hidden', hostOn);
    }
    backdrop.classList.remove('hidden');
  }

  const btnAutoNoticeHost = document.getElementById('btnAutoLaunchNoticeHost');
  if (btnAutoNoticeHost) {
    btnAutoNoticeHost.addEventListener('click', async () => {
      const res = await rpc('system/setAutostart', { enabled: true });
      if (res.state) applyState(res.state);
      showToast(res.ok ? tr('toast.autoStartOn') : (res.error || tr('toast.opFail')), !res.ok);
      if (res.ok) btnAutoNoticeHost.classList.add('hidden');
    });
  }
  const btnAutoNoticeOk = document.getElementById('btnAutoLaunchNoticeOk');
  if (btnAutoNoticeOk) {
    btnAutoNoticeOk.addEventListener('click', () => {
      document.getElementById('autoLaunchNoticeBackdrop').classList.add('hidden');
    });
  }

  async function addRouteRule(field, rawVal) {
    if (!selectedTargetId) return;
    const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
    if (!t) return;
    const parts = String(rawVal || '').split(/[,;\n]/).map(s => s.trim()).filter(Boolean);
    if (parts.length === 0) return;
    const cur = Array.isArray(t[field]) ? [...t[field]] : [];
    const seen = new Set(cur.map(v => v.toLowerCase()));
    let changed = false;
    for (const p of parts) {
      if (!seen.has(p.toLowerCase())) {
        cur.push(p);
        seen.add(p.toLowerCase());
        changed = true;
      }
    }
    if (!changed) return;
    await updateSelectedTargetInline({ [field]: cur });
  }

  document.getElementById('detailRouteGroups').addEventListener('click', async e => {
    const delBtn = e.target.closest('[data-route-del]');
    if (delBtn && selectedTargetId) {
      const field = delBtn.dataset.routeDel;
      const idx = Number(delBtn.dataset.routeIdx);
      const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
      if (!t || !Array.isArray(t[field])) return;
      const next = t[field].filter((_, i) => i !== idx);
      await updateSelectedTargetInline({ [field]: next });
      return;
    }
    const addBtn = e.target.closest('[data-route-add]');
    if (addBtn) {
      const field = addBtn.dataset.routeAdd;
      const inp = document.querySelector(`#detailRouteGroups [data-route-input="${field}"]`);
      if (inp) {
        const v = inp.value;
        inp.value = '';
        await addRouteRule(field, v);
      }
    }
  });

  document.getElementById('detailRouteGroups').addEventListener('keydown', async e => {
    if (e.key !== 'Enter') return;
    const inp = e.target.closest('[data-route-input]');
    if (!inp) return;
    e.preventDefault();
    const v = inp.value;
    inp.value = '';
    await addRouteRule(inp.dataset.routeInput, v);
  });

  // Target Modal
  document.getElementById('btnTargetCancel').addEventListener('click', closeTargetModal);
  document.getElementById('btnTargetSaveOnly').addEventListener('click', () => saveTarget(false));
  document.getElementById('btnTargetSaveLaunch').addEventListener('click', () => saveTarget(true));
  document.getElementById('btnTargetKillRunning').addEventListener('click', async () => {
    if (!pendingNewTargetPath) return;
    const res = await rpc('targets/stopByPath', { path: pendingNewTargetPath });
    if (res.state) applyState(res.state);
    showToast(res.ok ? tr('toast.killedBg', { n: res.killed || 0 }) : (res.error || tr('toast.opFail')), !res.ok);
    await refreshTargetRunningBanner();
  });

  // Close modal via top-right X buttons
  document.querySelectorAll('[data-close-modal]').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.closeModal);
      if (target) target.classList.add('hidden');
    });
  });

  // Upstream actions
  document.getElementById('btnAddUpstream').addEventListener('click', () => openUpstreamModal(null));
  document.getElementById('btnUpCancel').addEventListener('click', () => {
    document.getElementById('upstreamModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnUpDelete').addEventListener('click', async () => {
    if (!editingUpstreamId) return;
    const res = await rpc('upstream/remove', { id: editingUpstreamId });
    if (res.state) applyState(res.state);
    if (res.ok) {
      document.getElementById('upstreamModalBackdrop').classList.add('hidden');
      showToast(tr('toast.nodeRemoved'));
    } else {
      showToast(res.error || tr('toast.opFail'), true);
    }
  });
  document.getElementById('btnUpSave').addEventListener('click', async () => {
    const name = document.getElementById('upNameInput').value.trim();
    const addr = document.getElementById('upAddrInput').value.trim();
    const type = document.getElementById('upTypeSelect').value;
    const username = document.getElementById('upUserInput').value.trim();
    const password = document.getElementById('upPassInput').value;
    const autoCheck = document.getElementById('upAutoCheckSwitch').checked;
    if (!name || !addr) { showToast(tr('toast.needNodeFields'), true); return; }
    const payload = { name, type, addr, username, autoCheck };
    if (password) payload.password = password;  // empty = keep existing (G-10)
    const res = editingUpstreamId
      ? await rpc('upstream/update', { id: editingUpstreamId, ...payload })
      : await rpc('upstream/add', payload);
    if (res.state) applyState(res.state);
    if (res.ok) {
      document.getElementById('upstreamModalBackdrop').classList.add('hidden');
      showToast(tr('toast.nodeSaved'));
    } else {
      showToast(res.error || tr('toast.opFail'), true);
    }
  });

  async function testAllUpstreams() {
    showToast(tr('toast.testingAll'));
    const res = await rpc('upstream/testAll');
    if (res.state) applyState(res.state);
    showToast(tr('toast.testedAll'));
  }
  async function importOfficialConfig() {
    if (!(appState?.features && appState.features.officialImport)) {
      return;
    }
    showToast(tr('toast.importReading'));
    const res = await rpc('config/importOfficial', {});
    if (res.state) applyState(res.state);
    if (!res.ok) {
      showToast(res.error || tr('toast.opFail'), true);
      return;
    }
    showToast(tr('toast.importDone', {
      ua: res.upstreamAdded || 0,
      uu: res.upstreamUpdated || 0,
      ta: res.targetsAdded || 0,
      tu: res.targetsUpdated || 0
    }));
  }
  async function runDiagnosticsModal() {
    document.getElementById('diagModalBackdrop').classList.remove('hidden');
    const listEl = document.getElementById('diagResultsList');
    listEl.innerHTML = `<div class="empty-box" style="padding:20px;">${escapeHtml(tr('modal.diag.running'))}</div>`;
    const res = await rpc('diagnostics/run');
    if (!res.ok) {
      listEl.innerHTML = `<div class="empty-box" style="padding:20px;color:#dc2626;">${escapeHtml(tr('toast.opFail'))}: ${escapeHtml(res.error || '')}</div>`;
      return;
    }
    listEl.innerHTML = (res.checks || []).map(c => `
      <div class="diag-item">
        <div class="diag-left">
          <div class="diag-icon ${c.ok ? 'ok' : 'fail'}">${c.ok ? '✓' : '✕'}</div>
          <div>
            <div class="diag-title">${escapeHtml(c.name)}</div>
            <div class="diag-detail">${escapeHtml(c.detail)}</div>
          </div>
        </div>
        <span class="badge ${c.ok ? 'badge-green' : 'badge-red'}">${c.ms > 0 ? `${c.ms}ms` : escapeHtml(tr(c.ok ? 'modal.diag.ok' : 'modal.diag.fail'))}</span>
      </div>
    `).join('');
  }

  async function scanLocalProxiesFromPage() {
    showToast(tr('up.scanningLocal'));
    const res = await rpc('upstream/scanLocal');
    if (!res.ok) {
      showToast(res.error || tr('toast.opFail'), true);
      return;
    }
    const items = res.items || [];
    if (items.length === 0) {
      showToast(tr('up.scanLocalNone'));
      return;
    }
    // Add any newly discovered listening ports and test all nodes.
    const existing = new Set((appState?.upstreams || []).map(u => String(u.addr || '').toLowerCase()));
    let bestAddr = '';
    if (typeof res.bestIndex === 'number' && res.bestIndex >= 0 && items[res.bestIndex]) {
      bestAddr = items[res.bestIndex].addr;
    }
    for (const it of items) {
      if (!existing.has(String(it.addr || '').toLowerCase())) {
        await rpc('upstream/add', {
          name: it.name,
          addr: it.addr,
          type: it.type || 'Mixed',
          active: it.addr === bestAddr && !(appState?.activeUpstream && appState.activeUpstream.latencyMs >= 0)
        });
      }
    }
    const testRes = await rpc('upstream/testAll');
    if (testRes.state) applyState(testRes.state);
    showToast(tr('up.scanLocalFound', { n: items.length }));
  }

  document.getElementById('btnScanLocalProxy').addEventListener('click', scanLocalProxiesFromPage);
  document.getElementById('btnTestAllUpstreams').addEventListener('click', testAllUpstreams);
  document.getElementById('btnRunDiagTest').addEventListener('click', runDiagnosticsModal);
  document.getElementById('btnDiagClose').addEventListener('click', () => {
    document.getElementById('diagModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnDiagRerun').addEventListener('click', runDiagnosticsModal);
  document.getElementById('btnSettingsTestNow').addEventListener('click', testAllUpstreams);
  document.getElementById('btnHomeImportOfficial').addEventListener('click', importOfficialConfig);
  document.getElementById('btnUpImportOfficial').addEventListener('click', importOfficialConfig);
  document.getElementById('btnSettingsImportOfficial').addEventListener('click', importOfficialConfig);

  document.getElementById('upstreamList').addEventListener('click', async e => {
    const selectBtn = e.target.closest('[data-up-select]');
    const testBtn = e.target.closest('[data-up-test]');
    const editBtn = e.target.closest('[data-up-edit]');
    if (selectBtn) {
      e.stopPropagation();
      const res = await rpc('upstream/use', { id: selectBtn.dataset.upSelect });
      if (res.state) applyState(res.state);
      showToast(tr('toast.nodeSwitched'));
      return;
    }
    if (testBtn) {
      e.stopPropagation();
      showToast(tr('toast.testing'));
      const res = await rpc('upstream/test', { id: testBtn.dataset.upTest });
      if (res.state) applyState(res.state);
      return;
    }
    if (editBtn) {
      e.stopPropagation();
      const u = (appState?.upstreams || []).find(x => x.id === editBtn.dataset.upEdit);
      if (u) openUpstreamModal(u);
      return;
    }
    const card = e.target.closest('[data-up-id]');
    if (card) {
      const sel = window.getSelection ? window.getSelection().toString() : '';
      if (sel) return;
      const u = (appState?.upstreams || []).find(x => x.id === card.dataset.upId);
      if (u && u.active) return;
      const res = await rpc('upstream/use', { id: card.dataset.upId });
      if (res.state) applyState(res.state);
      showToast(tr('toast.nodeSwitched'));
    }
  });

  // DNS page & Modal
  document.getElementById('dnsEnabledSwitch').addEventListener('change', async e => {
    const res = await rpc('dns/update', { enabled: e.target.checked });
    if (res.state) applyState(res.state);
  });
  document.getElementById('dnsServerCard').addEventListener('click', () => {
    const dns = appState?.dns || {};
    document.getElementById('dnsModalIpInput').value = dns.server || '8.8.8.8';
    document.getElementById('dnsModalPortInput').value = dns.port || 53;
    document.getElementById('dnsModalBackdrop').classList.remove('hidden');
  });
  document.getElementById('btnDnsModalCancel').addEventListener('click', () => {
    document.getElementById('dnsModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnDnsModalSave').addEventListener('click', async () => {
    const server = document.getElementById('dnsModalIpInput').value.trim();
    const port = Number(document.getElementById('dnsModalPortInput').value) || 53;
    if (!server) { showToast(tr('toast.needDnsIp'), true); return; }
    const res = await rpc('dns/update', { server, port });
    if (res.state) applyState(res.state);
    document.getElementById('dnsModalBackdrop').classList.add('hidden');
    showToast(tr('toast.dnsSaved'));
  });
  document.getElementById('btnClearDnsLogs').addEventListener('click', async () => {
    const res = await rpc('dns/clearLogs');
    if (res.state) applyState(res.state);
  });

  // Traffic, Export & Logs
  document.getElementById('btnClearLogs').addEventListener('click', async () => {
    const res = await rpc('logs/clear');
    if (res.state) applyState(res.state);
  });
  document.getElementById('btnExportReport').addEventListener('click', () => {
    const procs = appState?.injectedProcesses || [];
    const header = 'PID,Name,Arch,DownloadBytes,UploadBytes,Conns,Node\n';
    const rows = procs.map(p => `${p.pid},"${String(p.name).replace(/"/g, '""')}",${p.arch},${p.down},${p.up},${p.conns},"${p.node}"`).join('\n');
    const blob = new Blob(['\ufeff' + header + rows], { type: 'text/csv;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `ghost-proxifier-traffic-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast(tr('toast.csvExported'));
  });
  document.getElementById('logFilterTag').addEventListener('change', renderTrafficPage);
  document.getElementById('logFilterText').addEventListener('input', renderTrafficPage);

  // Language & Settings page
  async function switchLanguage(lang) {
    const normalized = (lang === 'en') ? 'en' : 'zh-CN';
    if (window.GhostI18n) window.GhostI18n.setLang(normalized);
    if (appState) {
      appState.settings = appState.settings || {};
      appState.settings.language = normalized;
    }
    renderAll();
    const res = await rpc('settings/update', { language: normalized });
    if (res.state) applyState(res.state);
  }
  document.getElementById('setLanguage').addEventListener('change', e => switchLanguage(e.target.value));
  document.getElementById('btnToggleLang').addEventListener('click', () => {
    const next = (window.GhostI18n && window.GhostI18n.getLang() === 'en') ? 'zh-CN' : 'en';
    switchLanguage(next);
  });

  document.getElementById('setStrictDns').addEventListener('change', async e => {
    const res = await rpc('settings/update', { strictDns: e.target.checked });
    if (res.state) applyState(res.state);
  });
  const setAutoStartEl = document.getElementById('setAutoStart');
  if (setAutoStartEl) {
    setAutoStartEl.addEventListener('change', async e => {
      const want = e.target.checked;
      e.target.disabled = true;
      try {
        const res = await rpc('system/setAutostart', { enabled: want });
        if (res.state) applyState(res.state);
        if (res.ok) {
          showToast(tr(want ? 'toast.autoStartOn' : 'toast.autoStartOff'));
        } else {
          e.target.checked = !want;
          showToast(res.error || tr('toast.opFail'), true);
        }
      } finally {
        e.target.disabled = false;
      }
    });
  }
  document.getElementById('setMinimizeTray').addEventListener('change', async e => {
    const res = await rpc('settings/update', { minimizeToTray: e.target.checked });
    if (res.state) applyState(res.state);
  });
  document.getElementById('setCheckInterval').addEventListener('change', async e => {
    const res = await rpc('settings/update', { checkIntervalSec: Number(e.target.value) });
    if (res.state) applyState(res.state);
  });
  document.getElementById('setLogLevel').addEventListener('change', async e => {
    const res = await rpc('settings/update', { logLevel: e.target.value });
    if (res.state) applyState(res.state);
  });
  document.getElementById('btnSaveCheckUrl').addEventListener('click', async () => {
    const url = document.getElementById('setCheckUrl').value.trim();
    const res = await rpc('settings/update', { checkUrl: url });
    if (res.state) applyState(res.state);
    showToast(tr('toast.probeSaved'));
  });
  document.getElementById('btnResetCheckUrl').addEventListener('click', async () => {
    const url = 'http://www.google.com/generate_204';
    document.getElementById('setCheckUrl').value = url;
    const res = await rpc('settings/update', { checkUrl: url });
    if (res.state) applyState(res.state);
    showToast(tr('toast.probeReset'));
  });

  // Drag & drop support inside WebView2
  document.addEventListener('dragover', e => e.preventDefault());
  document.addEventListener('drop', e => {
    e.preventDefault();
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0 &&
        window.chrome && window.chrome.webview && window.chrome.webview.postMessageWithAdditionalObjects) {
      window.chrome.webview.postMessageWithAdditionalObjects({ type: 'dropFiles' }, e.dataTransfer.files);
    }
  });

  // ---- Onboarding Wizard ----
  function renderObStepper() {
    document.querySelectorAll('#obStepper .ob-step').forEach(el => {
      const s = Number(el.dataset.obStep);
      el.classList.toggle('active', s === obStep);
      el.classList.toggle('done', s < obStep);
    });
    for (let i = 1; i <= 3; i++) {
      document.getElementById(`obPane${i}`).classList.toggle('hidden', i !== obStep);
    }
    document.getElementById('obStepSubtitle').textContent = tr(`ob.step${obStep}Sub`);
    document.getElementById('btnObPrev').classList.toggle('hidden', obStep === 1);
    document.getElementById('btnObNext').classList.toggle('hidden', obStep === 3);
    document.getElementById('btnObFinish').classList.toggle('hidden', obStep !== 3);
  }

  function renderObProxies() {
    const el = document.getElementById('obProxyList');
    if (!obProxies.length) {
      el.innerHTML = `<div class="empty-box" style="padding:26px;">${escapeHtml(tr('ob.noProxy'))}</div>`;
      return;
    }
    el.innerHTML = obProxies.map((p, idx) => {
      const selected = p.addr === obSelectedProxyAddr;
      const latBadge = p.latencyMs >= 0
        ? `<span class="badge badge-green">${p.latencyMs}ms</span>`
        : `<span class="badge badge-gray">${escapeHtml(tr('ob.portOpenUnreach'))}</span>`;
      const recBadge = idx === 0 && p.latencyMs >= 0
        ? `<span class="badge badge-green">${escapeHtml(tr('ob.recommended'))}</span>`
        : '';
      return `
        <div class="ob-row ${selected ? 'selected' : ''}" data-ob-proxy="${escapeHtml(p.addr)}">
          <div class="ob-row-left">
            <input type="radio" name="obProxyPick" ${selected ? 'checked' : ''} />
            <div class="ob-row-meta">
              <div class="ob-row-title">${escapeHtml(p.name)} ${recBadge}</div>
              <div class="ob-row-sub">${escapeHtml(p.type)} · ${escapeHtml(p.addr)}</div>
            </div>
          </div>
          ${latBadge}
        </div>
      `;
    }).join('');
  }

  function renderObApps() {
    const q = (document.getElementById('obAppSearch').value || '').trim().toLowerCase();
    const list = obApps.filter(a => {
      if (a.alreadyAdded) return false;
      if (!q) return true;
      return String(a.name || '').toLowerCase().includes(q) || String(a.path || '').toLowerCase().includes(q);
    }).slice(0, 120);
    const el = document.getElementById('obAppList');
    if (!list.length) {
      el.innerHTML = `<div class="empty-box" style="padding:26px;">${escapeHtml(tr('ob.noApps'))}</div>`;
      return;
    }
    el.innerHTML = list.map(a => {
      const k = discoverKey(a);
      const checked = obSelectedAppKeys.has(k);
      return `
        <div class="ob-row ${checked ? 'selected' : ''}" data-ob-app="${escapeHtml(k)}">
          <div class="ob-row-left">
            <input type="checkbox" ${checked ? 'checked' : ''} />
            <div class="task-app-icon">${renderIconHtml(a.icon, a.name)}</div>
            <div class="ob-row-meta">
              <div class="ob-row-title">${escapeHtml(a.name)}</div>
              <div class="ob-row-sub">${escapeHtml(trDiscoverSource(a.source))} · ${escapeHtml(a.path)}</div>
            </div>
          </div>
        </div>
      `;
    }).join('');
  }

  async function scanObProxies() {
    const el = document.getElementById('obProxyList');
    el.innerHTML = `<div class="empty-box" style="padding:26px;">${escapeHtml(tr('ob.scanningProxy'))}</div>`;
    const res = await rpc('upstream/scanLocal');
    obProxies = (res.ok && Array.isArray(res.items)) ? res.items : [];
    if (!obSelectedProxyAddr && obProxies.length > 0) {
      const pick = (typeof res.bestIndex === 'number' && res.bestIndex >= 0 && obProxies[res.bestIndex])
        ? obProxies[res.bestIndex] : obProxies[0];
      obSelectedProxyAddr = pick.addr;
    }
    renderObProxies();
  }

  async function scanObApps() {
    const el = document.getElementById('obAppList');
    el.innerHTML = `<div class="empty-box" style="padding:26px;">${escapeHtml(tr('ob.scanningApps'))}</div>`;
    const res = await rpc('targets/scanApps');
    obApps = (res.ok && Array.isArray(res.items)) ? res.items : [];
    renderObApps();
  }

  function openOnboardingModal() {
    onboardingOpen = true;
    obStep = 1;
    obSelectedAppKeys.clear();
    document.getElementById('obPrefLang').value = appState?.settings?.language || 'zh-CN';
    document.getElementById('obPrefStrictDns').checked = appState?.settings?.strictDns !== false;
    document.getElementById('obPrefTray').checked = appState?.settings?.minimizeToTray !== false;
    document.getElementById('onboardingModalBackdrop').classList.remove('hidden');
    renderObStepper();
    scanObProxies();
    scanObApps();
  }

  async function finishOnboarding(applySelections) {
    const btn = document.getElementById('btnObFinish');
    btn.disabled = true;
    btn.textContent = tr('ob.applying');
    try {
      if (applySelections) {
        if (obSelectedProxyAddr) {
          const picked = obProxies.find(p => p.addr === obSelectedProxyAddr);
          const existing = (appState?.upstreams || []).find(u => String(u.addr || '').toLowerCase() === obSelectedProxyAddr.toLowerCase());
          if (existing) {
            await rpc('upstream/use', { id: existing.id });
          } else if (picked) {
            await rpc('upstream/add', { name: picked.name, addr: picked.addr, type: picked.type || 'Mixed', active: true });
          }
        }
        const chosenApps = obApps.filter(a => !a.alreadyAdded && obSelectedAppKeys.has(discoverKey(a)));
        if (chosenApps.length > 0) {
          await rpc('targets/addBatch', { items: chosenApps });
        }
        const lang = document.getElementById('obPrefLang').value;
        const strictDns = document.getElementById('obPrefStrictDns').checked;
        const minimizeToTray = document.getElementById('obPrefTray').checked;
        const res = await rpc('settings/update', { language: lang, strictDns, minimizeToTray, onboardingDone: true });
        if (res.state) applyState(res.state);
        showToast(tr('ob.doneToast'));
      } else {
        const res = await rpc('settings/update', { onboardingDone: true });
        if (res.state) applyState(res.state);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = tr('ob.finish');
      onboardingOpen = false;
      document.getElementById('onboardingModalBackdrop').classList.add('hidden');
    }
  }

  document.getElementById('btnOpenOnboarding').addEventListener('click', openOnboardingModal);
  document.getElementById('btnObRescanProxies').addEventListener('click', scanObProxies);
  document.getElementById('btnObRescanApps').addEventListener('click', scanObApps);
  document.getElementById('obAppSearch').addEventListener('input', renderObApps);
  document.getElementById('btnObSelectAllApps').addEventListener('click', () => {
    const q = (document.getElementById('obAppSearch').value || '').trim().toLowerCase();
    const list = obApps.filter(a => !a.alreadyAdded && (!q || String(a.name || '').toLowerCase().includes(q) || String(a.path || '').toLowerCase().includes(q))).slice(0, 120);
    const allSel = list.length > 0 && list.every(a => obSelectedAppKeys.has(discoverKey(a)));
    list.forEach(a => {
      const k = discoverKey(a);
      if (allSel) obSelectedAppKeys.delete(k);
      else obSelectedAppKeys.add(k);
    });
    renderObApps();
  });
  document.getElementById('obProxyList').addEventListener('click', e => {
    const row = e.target.closest('[data-ob-proxy]');
    if (!row) return;
    obSelectedProxyAddr = row.dataset.obProxy;
    renderObProxies();
  });
  document.getElementById('obAppList').addEventListener('click', e => {
    const row = e.target.closest('[data-ob-app]');
    if (!row) return;
    const k = row.dataset.obApp;
    if (obSelectedAppKeys.has(k)) obSelectedAppKeys.delete(k);
    else obSelectedAppKeys.add(k);
    renderObApps();
  });
  document.getElementById('btnObPrev').addEventListener('click', () => {
    if (obStep > 1) { obStep--; renderObStepper(); }
  });
  document.getElementById('btnObNext').addEventListener('click', () => {
    if (obStep < 3) { obStep++; renderObStepper(); }
  });
  document.getElementById('btnObFinish').addEventListener('click', () => finishOnboarding(true));
  document.getElementById('btnObSkipFinish').addEventListener('click', () => finishOnboarding(false));
  document.getElementById('btnObSkipTop').addEventListener('click', () => finishOnboarding(false));

  // Service Broker & Self-Update Controls
  let pendingUpdateUrl = '';
  document.getElementById('btnSvcInstall').addEventListener('click', async () => {
    const res = await rpc('service/install');
    if (res.state) applyState(res.state);
    showToast(res.ok ? tr('set.svcRunning') : (res.error || tr('toast.opFail')), !res.ok);
  });
  document.getElementById('btnSvcStart').addEventListener('click', async () => {
    const res = await rpc('service/start');
    if (res.state) applyState(res.state);
    showToast(res.ok ? tr('set.svcRunning') : (res.error || tr('toast.opFail')), !res.ok);
  });
  document.getElementById('btnSvcUninstall').addEventListener('click', async () => {
    const res = await rpc('service/uninstall');
    if (res.state) applyState(res.state);
    showToast(res.ok ? tr('set.svcNotInstalled') : (res.error || tr('toast.opFail')), !res.ok);
  });
  async function runUpdateCheck(silent) {
    const btn = document.getElementById('btnCheckUpdate');
    const badge = document.getElementById('updStatusBadge');
    const desc = document.getElementById('updDescText');
    const applyBtn = document.getElementById('btnApplyUpdate');
    const notesBox = document.getElementById('updNotesBox');
    const navDot = document.getElementById('navUpdateDot');
    if (!silent) {
      btn.disabled = true;
      btn.textContent = tr('set.updChecking');
    }
    try {
      const res = await rpc('app/checkUpdate');
      if (!res.ok) {
        if (!silent) showToast(res.error || tr('toast.opFail'), true);
        return;
      }
      if (res.hasUpdate && res.downloadUrl) {
        pendingUpdateUrl = res.downloadUrl;
        badge.textContent = res.latestVersion;
        badge.className = 'badge badge-green';
        desc.textContent = tr('set.updFound', { ver: res.latestVersion, name: res.assetName || '' });
        applyBtn.classList.remove('hidden');
        if (navDot) navDot.classList.remove('hidden');
        if (notesBox) {
          const notes = (res.notes || '').trim();
          notesBox.textContent = notes;
          notesBox.classList.toggle('hidden', !notes);
        }
        if (silent) {
          showToast(tr('set.updFoundToast', { ver: res.latestVersion }));
        }
      } else {
        pendingUpdateUrl = '';
        badge.textContent = res.latestVersion || `v${(appState && appState.version) || '1.0.0'}`;
        badge.className = 'badge badge-gray';
        desc.textContent = tr('set.updLatest');
        applyBtn.classList.add('hidden');
        if (navDot) navDot.classList.add('hidden');
        if (notesBox) {
          notesBox.textContent = '';
          notesBox.classList.add('hidden');
        }
        if (!silent) showToast(tr('set.updLatest'));
      }
    } catch (_) {
      // Silent startup check ignores transient network errors
    } finally {
      if (!silent) {
        btn.disabled = false;
        btn.textContent = tr('set.updCheck');
      }
    }
  }

  document.getElementById('btnCheckUpdate').addEventListener('click', () => runUpdateCheck(false));
  document.getElementById('btnApplyUpdate').addEventListener('click', async () => {
    if (!pendingUpdateUrl) return;
    showToast(tr('set.updApplying'));
    const res = await rpc('app/applyUpdate', { downloadUrl: pendingUpdateUrl });
    if (!res.ok) {
      showToast(res.error || tr('toast.opFail'), true);
    }
  });

  // Bridge listener
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener('message', event => {
      const msg = event.data;
      if (!msg) return;
      if (msg.type === 'rpcResponse') {
        const entry = pending.get(msg.id);
        if (entry) {
          pending.delete(msg.id);
          entry.resolve(msg.result);
        }
      } else if (msg.type === 'event') {
        if (msg.event === 'tick') {
          applyState(msg.data);
        } else if (msg.event === 'filesDropped' && msg.data && msg.data.items && msg.data.items.length > 0) {
          switchPage('processes');
          openTargetModal(msg.data.items[0]);
        } else if (msg.event === 'updateGuard' && msg.data) {
          if (msg.data.kind === 'reattached') {
            showToast(tr('ug.reattached', { name: msg.data.targetName || '', pid: msg.data.pid || '' }));
          } else if (msg.data.kind === 'escaped') {
            showToast(tr('ug.escaped', { name: msg.data.targetName || '' }), true);
          }
        } else if (msg.event === 'autoLaunch' && msg.data) {
          if (msg.data.kind === 'launched') {
            showToast(tr('toast.autoLaunchDone', { n: msg.data.count || 0 }));
          } else if (msg.data.kind === 'timeout') {
            showToast(tr('toast.autoLaunchTimeout', { n: msg.data.skipped || 0 }), true);
          }
        }
      }
    });
  }

  // Initial load
  rpc('state/get').then(res => {
    if (res.ok) {
      applyState(res.data);
      if (!onboardingAutoChecked && res.data && res.data.settings &&
          res.data.settings.onboardingDone === false &&
          Array.isArray(res.data.targets) && res.data.targets.length === 0) {
        onboardingAutoChecked = true;
        openOnboardingModal();
      }
      setTimeout(() => runUpdateCheck(true), 1500);
    }
  }).catch(() => {});
})();
