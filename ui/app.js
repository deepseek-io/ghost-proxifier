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

  let appState = null;
  let selectedTargetId = null;
  let editingTargetId = null;
  let pendingNewTargetPath = '';
  let editingUpstreamId = null;
  let taskProcesses = [];

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.background = isError ? '#b91c1c' : '#23203d';
    el.classList.remove('hidden');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add('hidden'), 2800);
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    if (bytes >= 1073741824) return (bytes / 1073741824).toFixed(2) + ' GB';
    if (bytes >= 1048576) return (bytes / 1048576).toFixed(2) + ' MB';
    if (bytes >= 1024) return (bytes / 1024).toFixed(2) + ' KB';
    return bytes + ' B';
  }

  function escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // ---- Navigation ----
  function switchPage(pageName) {
    document.querySelectorAll('.nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.page === pageName);
    });
    document.querySelectorAll('.page').forEach(pg => {
      pg.classList.toggle('active', pg.id === 'page-' + pageName);
    });
  }

  document.getElementById('btnToggleSidebar').addEventListener('click', () => {
    const sb = document.querySelector('.sidebar');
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
    document.getElementById('sidebarNodeInfo').textContent = up ? `${up.addr} (${up.name})` : '未选定节点';
    document.getElementById('sidebarVersion').textContent = `开源 GUI · v${appState.version || '1.0.0'}`;
    document.getElementById('topPillNode').textContent = up ? up.name : '未配置节点';
    const dot = document.getElementById('topPillDot');
    const st = document.getElementById('topPillStatus');
    const sbBadge = document.getElementById('sidebarStatusBadge');
    const sbDot = document.getElementById('sidebarStatusDot');
    const sb = document.getElementById('sidebarStatusText');
    if (up) {
      dot.className = 'dot dot-green';
      st.textContent = '代理已配置';
      sbDot.className = 'dot dot-green';
      sbBadge.style.color = '#16a34a';
      sb.textContent = '就绪';
    } else {
      dot.className = 'dot dot-gray';
      st.textContent = '未选择节点';
      sbDot.className = 'dot dot-gray';
      sbBadge.style.color = '#6f6e82';
      sb.textContent = '未配置';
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
    document.getElementById('targetsCountLabel').textContent = `${targets.length} 个应用`;
    const grid = document.getElementById('targetsGrid');

    if (targets.length === 0) {
      grid.innerHTML = `<div class="empty-box">还没有托管应用。点击上方「手动选择」或直接把桌面快捷方式 / .exe 拖进窗口即可开始。</div>`;
    } else {
      grid.innerHTML = targets.map(t => {
        const injCount = (t.injectedPids || []).length;
        const runCount = (t.runningPids || []).length;
        const isRunning = injCount > 0;
        const isSelected = t.id === selectedTargetId;
        const badge = isRunning
          ? `<span class="app-card-count">${injCount}</span>`
          : (runCount > 0 ? `<span class="app-card-count" style="background:#ededf4;color:#6f6e82;">未注入</span>` : '');
        return `
          <div class="app-card ${isRunning ? 'running' : ''} ${isSelected ? 'selected' : ''}" data-target-id="${escapeHtml(t.id)}">
            <span class="dot ${isRunning ? 'dot-green' : 'dot-gray'} app-card-dot"></span>
            ${badge}
            <div class="app-icon-box">${renderIconHtml(t.icon, t.name)}</div>
            <div class="app-card-name" title="${escapeHtml(t.path)}">${escapeHtml(t.name)}</div>
          </div>
        `;
      }).join('');
    }

    renderDetailPanel();
    renderActiveInjectedList();
  }

  function renderDetailPanel() {
    const emptyEl = document.getElementById('detailEmpty');
    const contentEl = document.getElementById('detailContent');
    const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
    if (!t) {
      emptyEl.classList.remove('hidden');
      contentEl.classList.add('hidden');
      return;
    }
    emptyEl.classList.add('hidden');
    contentEl.classList.remove('hidden');

    document.getElementById('detailIcon').innerHTML = renderIconHtml(t.icon, t.name);
    document.getElementById('detailName').textContent = t.name;
    document.getElementById('detailPath').textContent = t.path + (t.args ? ` ${t.args}` : '');

    const up = (appState.upstreams || []).find(u => u.id === t.nodeId);
    document.getElementById('detailNode').textContent = up ? up.name : '跟随全局';
    document.getElementById('detailDns').textContent = t.dnsMode === 'system' ? '系统 DNS' : 'DoT (安全防漏)';
    document.getElementById('detailSync').textContent = t.syncHandshake ? '开启 (Sync)' : '关闭 (Async)';
    document.getElementById('detailTree').textContent = t.autoTree ? '自动追踪' : '仅主进程';

    const injSet = new Set(t.injectedPids || []);
    const allPids = t.runningPids || [];
    document.getElementById('detailInstCount').textContent = `${injSet.size} / ${allPids.length}`;

    const listEl = document.getElementById('detailInstList');
    if (allPids.length === 0) {
      listEl.innerHTML = '<div class="muted small">当前没有运行中的实例</div>';
    } else {
      listEl.innerHTML = allPids.map(pid => {
        const isInj = injSet.has(pid);
        return `
          <div class="inst-item">
            <span>PID ${pid}</span>
            <span class="badge ${isInj ? 'badge-green' : 'badge-gray'}">${isInj ? '已代理' : '未注入'}</span>
          </div>
        `;
      }).join('');
    }
  }

  function renderActiveInjectedList() {
    const procs = appState?.injectedProcesses || [];
    document.getElementById('activeProcsCountLabel').textContent = `${procs.length} 个进程`;
    const listEl = document.getElementById('activeProcsList');
    if (procs.length === 0) {
      listEl.innerHTML = '<div class="empty-box" style="padding:16px;">暂无已注入的活跃进程</div>';
      return;
    }
    listEl.innerHTML = procs.map(p => `
      <div class="active-proc-row">
        <div class="active-proc-main">
          <span class="dot dot-green"></span>
          <strong>${escapeHtml(p.name)}</strong>
          <span class="active-proc-meta">PID ${p.pid} (${p.arch}) · ↑ ${formatBytes(p.up)} · ↓ ${formatBytes(p.down)} · 连接 ${p.conns}</span>
        </div>
        <div class="inline-form">
          <button class="btn ghost small-btn" data-eject-pid="${p.pid}">卸载</button>
          <button class="btn danger-ghost small-btn" data-kill-pid="${p.pid}">终止</button>
        </div>
      </div>
    `).join('');
  }

  function renderUpstreams() {
    if (!appState) return;
    const list = document.getElementById('upstreamList');
    const upstreams = appState.upstreams || [];
    list.innerHTML = upstreams.map(u => {
      let statusBadge = '<span class="badge badge-gray">未检测</span>';
      if (u.latencyMs >= 0) {
        statusBadge = `<span class="badge badge-green">${u.latencyMs}ms · 可用</span>`;
      } else if (u.latencyMs === -2) {
        statusBadge = `<span class="badge badge-red">不可达</span>`;
      }
      return `
        <div class="upstream-card ${u.active ? 'active' : ''}" data-up-id="${escapeHtml(u.id)}">
          <div class="upstream-left">
            <div class="upstream-avatar">${escapeHtml((u.name || 'U').charAt(0).toUpperCase())}</div>
            <div>
              <div class="upstream-name">${escapeHtml(u.name)}</div>
              <div class="upstream-addr">${escapeHtml(u.type)} - ${escapeHtml(u.addr)}</div>
            </div>
          </div>
          <div class="upstream-right">
            <div class="upstream-meta-col">
              ${u.active ? '<div class="badge badge-green" style="margin-bottom:4px;">当前使用</div><br/>' : ''}
              ${statusBadge}
            </div>
            <button class="btn ghost small-btn" data-up-test="${escapeHtml(u.id)}">测速</button>
            <button class="btn ghost small-btn" data-up-edit="${escapeHtml(u.id)}">编辑</button>
            <button class="btn danger-ghost small-btn" data-up-rm="${escapeHtml(u.id)}">删除</button>
          </div>
        </div>
      `;
    }).join('');

    const act = appState.activeUpstream;
    document.getElementById('upPanelName').textContent = act ? act.name : '-';
    if (!act || act.latencyMs === -1) {
      document.getElementById('upPanelAvail').textContent = '待检测';
      document.getElementById('upPanelAvail').className = 'muted';
      document.getElementById('upPanelBar').style.width = '0%';
      document.getElementById('upPanelLatency').textContent = '-';
    } else if (act.latencyMs >= 0) {
      document.getElementById('upPanelAvail').textContent = '可用';
      document.getElementById('upPanelAvail').className = 'text-green';
      document.getElementById('upPanelBar').style.width = '100%';
      document.getElementById('upPanelBar').style.background = '#16a34a';
      document.getElementById('upPanelLatency').textContent = `${act.latencyMs} ms`;
    } else {
      document.getElementById('upPanelAvail').textContent = '连接失败';
      document.getElementById('upPanelAvail').className = 'text-red';
      document.getElementById('upPanelBar').style.width = '100%';
      document.getElementById('upPanelBar').style.background = '#dc2626';
      document.getElementById('upPanelLatency').textContent = '超时';
    }
  }

  function renderDnsPage() {
    if (!appState) return;
    const dns = appState.dns || {};
    const sw = document.getElementById('dnsEnabledSwitch');
    sw.checked = !!dns.enabled;

    const srv = document.getElementById('dnsServerInput');
    const port = document.getElementById('dnsPortInput');
    if (document.activeElement !== srv) srv.value = dns.server || '8.8.8.8';
    if (document.activeElement !== port) port.value = dns.port || 53;

    const records = appState.dnsLogs || [];
    document.getElementById('dnsLogCount').textContent = `${records.length} 条`;
    const body = document.getElementById('dnsLogsBody');
    if (records.length === 0) {
      body.innerHTML = '<tr><td colspan="4" class="muted" style="text-align:center;padding:24px;">暂无 DNS 解析记录（当被注入进程发起域名查询时会实时显示）</td></tr>';
    } else {
      body.innerHTML = records.map(r => `
        <tr>
          <td>${escapeHtml(r.time)}</td>
          <td><span class="badge badge-gray">${escapeHtml(r.kind)}</span></td>
          <td><strong>${escapeHtml(r.domain)}</strong></td>
          <td class="muted">${escapeHtml(r.ips)}</td>
        </tr>
      `).join('');
    }
  }

  function renderTrafficPage() {
    if (!appState) return;
    const sum = appState.summary || {};
    document.getElementById('kpiTotalDown').textContent = formatBytes(sum.totalDown);
    document.getElementById('kpiTotalUp').textContent = formatBytes(sum.totalUp);
    document.getElementById('kpiTotalConns').textContent = String(sum.totalConns || 0);
    document.getElementById('kpiAvgLat').textContent = (sum.avgLatency >= 0) ? `${sum.avgLatency} ms` : '-';
    document.getElementById('chartPeakLabel').textContent = formatBytes(sum.peakBps || 0) + '/s';

    // Render 60-bar SVG throughput chart
    const pts = appState.throughput || [];
    const svg = document.getElementById('throughputChart');
    const W = 720, H = 170, padL = 4, padB = 18;
    const maxVal = Math.max(1024, ...pts.map(p => p.total || 0));
    const barSlot = (W - padL * 2) / Math.max(1, pts.length);
    const barW = Math.max(4, barSlot - 3);
    const usableH = H - padB - 10;

    let barsSvg = '';
    for (let i = 1; i <= 3; i++) {
      const y = 10 + (usableH * i) / 4;
      barsSvg += `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="#ececf5" stroke-width="1" />`;
    }
    pts.forEach((p, idx) => {
      const h = Math.max(2, Math.round(((p.total || 0) / maxVal) * usableH));
      const x = padL + idx * barSlot;
      const y = 10 + usableH - h;
      const color = (p.total > 0) ? '#15803d' : '#dfe3ea';
      barsSvg += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h}" rx="2" fill="${color}" />`;
    });
    svg.innerHTML = barsSvg;

    // Ranking table
    const procs = [...(appState.injectedProcesses || [])].sort((a, b) => (b.up + b.down) - (a.up + a.down));
    document.getElementById('trafficProcCount').textContent = `${procs.length} 个进程`;
    const body = document.getElementById('trafficRankingBody');
    if (procs.length === 0) {
      body.innerHTML = '<tr><td colspan="6" class="muted" style="text-align:center;padding:24px;">暂无流量数据</td></tr>';
    } else {
      body.innerHTML = procs.map(p => `
        <tr>
          <td><strong>${escapeHtml(p.name)}</strong></td>
          <td class="muted">${p.pid} / ${escapeHtml(p.arch)}</td>
          <td class="text-green">${formatBytes(p.down)}</td>
          <td class="text-indigo">${formatBytes(p.up)}</td>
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

    if (wasAtBottom) {
      box.scrollTop = box.scrollHeight;
    }
  }

  function renderSettingsPage() {
    if (!appState) return;
    const s = appState.settings || {};
    document.getElementById('setStrictDns').checked = !!s.strictDns;
    document.getElementById('setMinimizeTray').checked = !!s.minimizeToTray;
    const urlInput = document.getElementById('setCheckUrl');
    if (document.activeElement !== urlInput) urlInput.value = s.checkUrl || 'http://www.google.com/generate_204';
    document.getElementById('setLogLevel').value = s.logLevel || 'info';
  }

  function renderAll() {
    renderSidebarAndPill();
    renderTargets();
    renderUpstreams();
    renderDnsPage();
    renderTrafficPage();
    renderSettingsPage();
  }

  function applyState(state) {
    if (!state) return;
    appState = state;
    renderAll();
  }

  // ---- Modals ----
  function openTargetModal(item, existingTarget = null) {
    editingTargetId = existingTarget ? existingTarget.id : null;
    pendingNewTargetPath = existingTarget ? existingTarget.path : (item.path || '');

    document.getElementById('targetModalTitle').textContent = existingTarget ? '编辑应用配置' : '配置新程序';
    document.getElementById('targetModalPath').textContent = pendingNewTargetPath;
    document.getElementById('targetNameInput').value = existingTarget ? existingTarget.name : (item.name || '');
    document.getElementById('targetArgsInput').value = existingTarget ? (existingTarget.args || '') : (item.args || '');

    const sel = document.getElementById('targetNodeSelect');
    const upstreams = appState?.upstreams || [];
    sel.innerHTML = `<option value="">跟随全局当前节点</option>` +
      upstreams.map(u => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.name)} (${escapeHtml(u.addr)})</option>`).join('');
    sel.value = existingTarget ? (existingTarget.nodeId || '') : '';

    document.getElementById('targetDnsSelect').value = existingTarget ? (existingTarget.dnsMode || 'dot') : 'dot';
    document.getElementById('targetSyncSelect').value = (existingTarget && existingTarget.syncHandshake) ? '1' : '0';
    document.getElementById('targetTreeCheck').checked = existingTarget ? !!existingTarget.autoTree : true;

    document.getElementById('targetModalBackdrop').classList.remove('hidden');
  }

  function closeTargetModal() {
    document.getElementById('targetModalBackdrop').classList.add('hidden');
  }

  async function saveTarget(launchNow) {
    const payload = {
      name: document.getElementById('targetNameInput').value.trim(),
      args: document.getElementById('targetArgsInput').value.trim(),
      nodeId: document.getElementById('targetNodeSelect').value,
      dnsMode: document.getElementById('targetDnsSelect').value,
      syncHandshake: document.getElementById('targetSyncSelect').value === '1',
      autoTree: document.getElementById('targetTreeCheck').checked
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
      showToast(res.error || '操作失败', true);
      return;
    }
    closeTargetModal();
    showToast(launchNow ? '已启动并注入目标应用' : '应用配置已保存');
  }

  // ---- Task Manager Modal ----
  async function loadTaskManager() {
    const injectedOnly = document.getElementById('taskInjectedOnly').checked;
    const res = await rpc('processes/list', { injectedOnly });
    if (res.ok) {
      taskProcesses = res.data || [];
      renderTaskTable();
    }
  }

  function renderTaskTable() {
    const q = document.getElementById('taskSearchInput').value.trim().toLowerCase();
    const body = document.getElementById('taskTableBody');
    const list = taskProcesses.filter(p => {
      if (!q) return true;
      return String(p.name).toLowerCase().includes(q) || String(p.pid).includes(q);
    });
    list.sort((a, b) => (b.injected - a.injected) || a.name.localeCompare(b.name));

    body.innerHTML = list.slice(0, 200).map(p => `
      <tr>
        <td>${p.pid}</td>
        <td title="${escapeHtml(p.path)}"><strong>${escapeHtml(p.name)}</strong></td>
        <td class="muted">${escapeHtml(p.arch)}</td>
        <td><span class="badge ${p.injected ? 'badge-green' : 'badge-gray'}">${p.injected ? '已代理' : '直连'}</span></td>
        <td>
          <div class="inline-form">
            ${p.injected
              ? `<button class="btn ghost small-btn" data-tm-eject="${p.pid}">卸载</button>`
              : `<button class="btn primary small-btn" data-tm-inject="${p.pid}">注入</button>
                 <button class="btn secondary small-btn" data-tm-tree="${p.pid}">含子进程</button>`}
          </div>
        </td>
      </tr>
    `).join('');
  }

  // ---- Upstream Modal ----
  function openUpstreamModal(existing = null) {
    editingUpstreamId = existing ? existing.id : null;
    document.getElementById('upModalTitle').textContent = existing ? '编辑上游节点' : '添加上游节点';
    document.getElementById('upNameInput').value = existing ? existing.name : '';
    document.getElementById('upTypeSelect').value = existing ? existing.type : 'Mixed';
    document.getElementById('upAddrInput').value = existing ? existing.addr : '127.0.0.1:7897';
    document.getElementById('upstreamModalBackdrop').classList.remove('hidden');
  }

  // ---- Event Wiring ----
  document.getElementById('btnPickFile').addEventListener('click', async () => {
    const res = await rpc('targets/pickFile');
    if (!res.ok) { showToast(res.error || '选择文件失败', true); return; }
    if (!res.cancelled && res.item) {
      openTargetModal(res.item);
    }
  });

  document.getElementById('btnTaskManager').addEventListener('click', async () => {
    document.getElementById('taskModalBackdrop').classList.remove('hidden');
    await loadTaskManager();
  });
  document.getElementById('btnTaskClose').addEventListener('click', () => {
    document.getElementById('taskModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnTaskRefresh').addEventListener('click', loadTaskManager);
  document.getElementById('taskInjectedOnly').addEventListener('change', loadTaskManager);
  document.getElementById('taskSearchInput').addEventListener('input', renderTaskTable);

  document.getElementById('taskTableBody').addEventListener('click', async e => {
    const inj = e.target.closest('[data-tm-inject]');
    const tree = e.target.closest('[data-tm-tree]');
    const eject = e.target.closest('[data-tm-eject]');
    if (inj || tree) {
      const pid = Number((inj || tree).dataset.tmInject || (inj || tree).dataset.tmTree);
      const res = await rpc('processes/inject', { pid, tree: !!tree });
      if (res.state) applyState(res.state);
      showToast(res.ok ? `已注入 ${res.count} 个进程` : (res.error || '注入失败'), !res.ok);
      await loadTaskManager();
    } else if (eject) {
      const pid = Number(eject.dataset.tmEject);
      const res = await rpc('processes/eject', { pid });
      if (res.state) applyState(res.state);
      showToast(res.ok ? `已从 PID ${pid} 卸载` : (res.error || '卸载失败'), !res.ok);
      await loadTaskManager();
    }
  });

  document.getElementById('btnOpenCmd').addEventListener('click', async () => {
    const res = await rpc('processes/openTerminal', { powershell: false });
    if (res.state) applyState(res.state);
    showToast(res.ok ? `已打开代理 CMD (PID ${res.pid})` : (res.error || '打开失败'), !res.ok);
  });

  document.getElementById('btnOpenPs').addEventListener('click', async () => {
    const res = await rpc('processes/openTerminal', { powershell: true });
    if (res.state) applyState(res.state);
    showToast(res.ok ? `已打开代理 PowerShell (PID ${res.pid})` : (res.error || '打开失败'), !res.ok);
  });

  document.getElementById('targetsGrid').addEventListener('click', e => {
    const card = e.target.closest('[data-target-id]');
    if (!card) return;
    selectedTargetId = card.dataset.targetId;
    renderTargets();
  });

  document.getElementById('activeProcsList').addEventListener('click', async e => {
    const ej = e.target.closest('[data-eject-pid]');
    const kl = e.target.closest('[data-kill-pid]');
    if (ej) {
      const pid = Number(ej.dataset.ejectPid);
      const res = await rpc('processes/eject', { pid });
      if (res.state) applyState(res.state);
      showToast(res.ok ? '卸载成功' : (res.error || '卸载失败'), !res.ok);
    } else if (kl) {
      const pid = Number(kl.dataset.killPid);
      const res = await rpc('processes/terminate', { pid });
      if (res.state) applyState(res.state);
      showToast(res.ok ? '已终止进程' : (res.error || '终止失败'), !res.ok);
    }
  });

  // Detail Panel buttons
  document.getElementById('btnDetailLaunch').addEventListener('click', async () => {
    if (!selectedTargetId) return;
    const res = await rpc('targets/launch', { id: selectedTargetId });
    if (res.state) applyState(res.state);
    showToast(res.ok ? `已启动并注入 (PID ${res.pid})` : (res.error || '启动失败'), !res.ok);
  });

  document.getElementById('btnDetailInjectRunning').addEventListener('click', async () => {
    if (!selectedTargetId) return;
    const res = await rpc('targets/injectRunning', { id: selectedTargetId });
    if (res.state) applyState(res.state);
    showToast(res.ok ? `已注入 ${res.count} 个实例` : (res.error || '未找到可注入实例'), !res.ok);
  });

  document.getElementById('btnDetailEdit').addEventListener('click', () => {
    const t = (appState?.targets || []).find(x => x.id === selectedTargetId);
    if (t) openTargetModal(t, t);
  });

  document.getElementById('btnDetailStop').addEventListener('click', async () => {
    if (!selectedTargetId) return;
    const res = await rpc('targets/stop', { id: selectedTargetId });
    if (res.state) applyState(res.state);
    showToast(res.ok ? `已终止 ${res.killed} 个实例` : '当前没有运行中的实例', !res.ok);
  });

  document.getElementById('btnDetailRemove').addEventListener('click', async () => {
    if (!selectedTargetId) return;
    const res = await rpc('targets/remove', { id: selectedTargetId });
    selectedTargetId = null;
    if (res.state) applyState(res.state);
    showToast('已移除托管应用');
  });

  // Target Modal
  document.getElementById('btnTargetCancel').addEventListener('click', closeTargetModal);
  document.getElementById('btnTargetSaveOnly').addEventListener('click', () => saveTarget(false));
  document.getElementById('btnTargetSaveLaunch').addEventListener('click', () => saveTarget(true));

  // Upstream actions
  document.getElementById('btnAddUpstream').addEventListener('click', () => openUpstreamModal(null));
  document.getElementById('btnUpCancel').addEventListener('click', () => {
    document.getElementById('upstreamModalBackdrop').classList.add('hidden');
  });
  document.getElementById('btnUpSave').addEventListener('click', async () => {
    const name = document.getElementById('upNameInput').value.trim();
    const type = document.getElementById('upTypeSelect').value;
    const addr = document.getElementById('upAddrInput').value.trim();
    if (!name || !addr) { showToast('请填写节点名称和地址', true); return; }
    const res = editingUpstreamId
      ? await rpc('upstream/update', { id: editingUpstreamId, name, type, addr })
      : await rpc('upstream/add', { name, type, addr });
    if (res.state) applyState(res.state);
    if (res.ok) {
      document.getElementById('upstreamModalBackdrop').classList.add('hidden');
      showToast('节点已保存');
    } else {
      showToast(res.error || '保存失败', true);
    }
  });

  document.getElementById('btnTestAllUpstreams').addEventListener('click', async () => {
    showToast('正在检测所有节点延迟...');
    const res = await rpc('upstream/testAll');
    if (res.state) applyState(res.state);
    showToast('节点延迟检测完成');
  });

  document.getElementById('upstreamList').addEventListener('click', async e => {
    const testBtn = e.target.closest('[data-up-test]');
    const editBtn = e.target.closest('[data-up-edit]');
    const rmBtn = e.target.closest('[data-up-rm]');
    if (testBtn) {
      e.stopPropagation();
      const id = testBtn.dataset.upTest;
      showToast('正在测速...');
      const res = await rpc('upstream/test', { id });
      if (res.state) applyState(res.state);
      return;
    }
    if (editBtn) {
      e.stopPropagation();
      const u = (appState?.upstreams || []).find(x => x.id === editBtn.dataset.upEdit);
      if (u) openUpstreamModal(u);
      return;
    }
    if (rmBtn) {
      e.stopPropagation();
      const res = await rpc('upstream/remove', { id: rmBtn.dataset.upRm });
      if (res.state) applyState(res.state);
      showToast('已删除节点');
      return;
    }
    const card = e.target.closest('[data-up-id]');
    if (card) {
      const res = await rpc('upstream/use', { id: card.dataset.upId });
      if (res.state) applyState(res.state);
      showToast('已切换当前上游节点');
    }
  });

  // DNS page
  document.getElementById('dnsEnabledSwitch').addEventListener('change', async e => {
    const res = await rpc('dns/update', { enabled: e.target.checked });
    if (res.state) applyState(res.state);
  });
  document.getElementById('btnSaveDns').addEventListener('click', async () => {
    const server = document.getElementById('dnsServerInput').value.trim();
    const port = Number(document.getElementById('dnsPortInput').value) || 53;
    const res = await rpc('dns/update', { server, port });
    if (res.state) applyState(res.state);
    showToast('DNS 配置已保存');
  });
  document.getElementById('btnClearDnsLogs').addEventListener('click', async () => {
    const res = await rpc('dns/clearLogs');
    if (res.state) applyState(res.state);
  });

  // Traffic & Logs
  document.getElementById('btnClearLogs').addEventListener('click', async () => {
    const res = await rpc('logs/clear');
    if (res.state) applyState(res.state);
  });
  document.getElementById('logFilterTag').addEventListener('change', renderTrafficPage);
  document.getElementById('logFilterText').addEventListener('input', renderTrafficPage);

  // Settings page
  document.getElementById('setStrictDns').addEventListener('change', async e => {
    const res = await rpc('settings/update', { strictDns: e.target.checked });
    if (res.state) applyState(res.state);
  });
  document.getElementById('setMinimizeTray').addEventListener('change', async e => {
    const res = await rpc('settings/update', { minimizeToTray: e.target.checked });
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
    showToast('检测地址已保存');
  });
  document.getElementById('btnResetCheckUrl').addEventListener('click', async () => {
    const url = 'http://www.google.com/generate_204';
    document.getElementById('setCheckUrl').value = url;
    const res = await rpc('settings/update', { checkUrl: url });
    if (res.state) applyState(res.state);
    showToast('已恢复默认检测地址');
  });

  // Drag & drop support inside WebView2
  document.addEventListener('dragover', e => {
    e.preventDefault();
  });
  document.addEventListener('drop', e => {
    e.preventDefault();
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0 &&
        window.chrome && window.chrome.webview && window.chrome.webview.postMessageWithAdditionalObjects) {
      window.chrome.webview.postMessageWithAdditionalObjects({ type: 'dropFiles' }, e.dataTransfer.files);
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
        }
      }
    });
  }

  // Initial load
  rpc('state/get').then(res => {
    if (res.ok) applyState(res.data);
  }).catch(() => {});
})();
