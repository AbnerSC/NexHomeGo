/* ============ 服务/端口可用性监控模块 ============ */
'use strict';

/** 监控状态徽章：UP 绿 / DOWN 红 / UNKNOWN 灰 */
function monStatusBadge(s) {
    if (s === 'UP') return badge('UP 正常', 'ok');
    if (s === 'DOWN') return badge('DOWN 故障', 'err');
    return badge('未探测', 'gray');
}

/** 关联 STUN 穿透任务时的目标补充说明（主目标为内网地址，外网映射地址由探测时实时解析） */
function monStunSub(t) {
    if (!t.stun_task_id) return '';
    if (t.stun_missing) return '<div class="small muted">关联的 STUN 穿透任务已删除，请编辑重选目标</div>';
    const mapped = t.stun_mapped ? '外网 ' + esc(t.stun_mapped) : '暂无外网映射地址';
    return `<div class="small muted">STUN：${esc(t.stun_name || '')} · ${mapped}</div>`;
}

/** 只刷新监控任务表格数据行（<tbody>），不重绘 tip/工具栏/表头 */
async function refreshMonitorRows() {
    const tbody = $('#monitorTbody');
    if (!tbody) return; // 已离开本页，静默退出
    const tasks = await api('GET', '/api/monitor/tasks');
    const monSub = t => (t.type === 'HTTP' || t.type === 'HTTPS')
        ? `${esc(t.type)} · ${esc(t.method || 'GET')}` : esc(t.type);
    tbody.innerHTML = tasks.map(t => `
      <tr>
        <td>${esc(t.name)}<div class="small muted">${monSub(t)}</div></td>
        <td class="docker-mono small" style="word-break:break-all">${esc(t.stun_inner || t.target)}${monStunSub(t)}</td>
        <td>${monStatusBadge(t.last_status)}
          ${t.last_status === 'DOWN' && t.fail_count > 1 ? `<div class="small muted">连续失败 ${t.fail_count}</div>` : ''}</td>
        <td>${t.last_latency_ms != null ? t.last_latency_ms + ' ms' : '<span class="muted">-</span>'}</td>
        <td class="small muted">${esc(t.last_check || '-')}</td>
        <td><label class="switch"><input type="checkbox" ${t.enabled === 1 ? 'checked' : ''} onchange="monToggle(${t.id}, this.checked)"><span class="slider"></span></label>
          <span class="small muted">${t.enabled === 1 ? '每' + t.interval_sec + 's' : '停用'}</span></td>
        <td>
          <button class="btn small success" onclick="withBusy(this, () => monRun(${t.id}))">立即探测</button>
          <button class="btn small" onclick="monForm(${t.id})">编辑</button>
          <button class="btn small danger" onclick="monDelete(${t.id})">删除</button>
        </td>
      </tr>`).join('') || `<tr><td colspan="7">${emptyState('📡', '暂无监控任务，点击右上角「新增监控任务」添加。', '＋ 新增监控任务', 'monForm()')}</td></tr>`;
}

/** 首次进入监控页：绘制页面骨架（tip/工具栏/表头 + 空 tbody），随后只填充数据行 */
async function renderMonitor() {
    $('#pageBody').innerHTML = `
      <div class="tip">支持 <b>HTTP</b>（URL 可为 http/https，按期望状态码 + 可选关键字判定）、<b>TCP</b>（端口连接可达）、
        <b>UDP</b>（尽力探测：收到回包判可达；无回包但未收到 ICMP 端口不可达差错也按可达处理，因为多数 UDP 服务不会回应未知报文；
        53 端口会发送标准 DNS 查询，按应答判定）三类探测。抗抖动：单个探测周期内对连接超时、DNS 解析失败等
        瞬时故障自动重试 3 次（单次超时最少 3 秒），且「异常→恢复」需连续多个周期成功才确认，避免链路抖动刷屏。
        目标不可用时向「通知中心」已启用渠道推送告警，恢复时可推送恢复通知。探测在独立线程执行且各任务错峰触发，不影响其他定时任务。<br>
        TCP/UDP 目标可关联 STUN 穿透任务：列表显示该任务的内网地址，实际探测时自动使用最新外网映射地址，穿透地址变化无需修改监控任务。</div>
      <div class="toolbar"><div class="spacer"></div><button class="btn primary" onclick="monForm()">＋ 新增监控任务</button></div>
      <div class="panel"><div class="table-scroll"><table style="min-width:1170px">
        <thead><tr>
          <th style="width:240px">任务</th>
          <th style="width:240px">目标</th>
          <th style="width:130px">状态</th>
          <th style="width:90px">延迟</th>
          <th style="width:150px">最近探测</th>
          <th style="width:110px">定时</th>
          <th style="width:210px">操作</th>
        </tr></thead>
        <tbody id="monitorTbody"><tr><td colspan="7" class="muted">加载中...</td></tr></tbody>
      </table></div></div>`;
    await refreshMonitorRows();
    setRefresh(refreshMonitorRows, 15000);
}

window.monToggle = async (id, enabled) => {
    const t = (await api('GET', '/api/monitor/tasks')).find(x => x.id === id);
    try {
        await api('PUT', '/api/monitor/tasks/' + id, monBody(t, { enabled }));
        toast(enabled ? '已启用监控' : '已停用');
    } catch (e) { toast(e.message, 'err'); }
    refreshMonitorRows();
};

window.monRun = async id => {
    try {
        const msg = await api('POST', `/api/monitor/tasks/${id}/run`);
        toast(msg);
        setTimeout(refreshMonitorRows, 2500);
        setTimeout(refreshMonitorRows, 6000);
    } catch (e) { toast(e.message, 'err'); }
};

window.monDelete = async id => {
    if (!(await confirmBox({ title: '删除监控任务', message: '确定删除该监控任务？', confirmText: '删除', danger: true }))) return;
    try { const msg = await api('DELETE', '/api/monitor/tasks/' + id); toast(msg); refreshMonitorRows(); }
    catch (e) { toast(e.message, 'err'); }
};

/** 任务对象 -> 提交体；覆盖 override 字段（用于开关复用现有值） */
function monBody(t, override) {
    return Object.assign({
        name: t.name, type: t.type, target: t.target, method: t.method || 'GET',
        keyword: t.keyword || '', expect_status: t.expect_status, interval_sec: t.interval_sec,
        timeout_sec: t.timeout_sec, fail_threshold: t.fail_threshold,
        // 关联的 STUN 任务已被删除时提交 0 解除失效关联：否则启停开关会因后端校验
        // 「所选的 STUN 穿透任务不存在」而必然 400，开关永远无法切换
        stun_task_id: t.stun_missing ? 0 : (t.stun_task_id || 0),
        enabled: t.enabled === 1, notify_on_recovery: t.notify_on_recovery === 1
    }, override || {});
}

window.monForm = async (id) => {
    let t = { type: 'HTTP', method: 'GET', expect_status: 200, interval_sec: 60, timeout_sec: 10, fail_threshold: 2, enabled: 1, notify_on_recovery: 1 };
    if (id) t = (await api('GET', '/api/monitor/tasks')).find(x => x.id === id);
    // STUN 穿透任务（同协议即可，不要求已穿透成功），供 TCP/UDP 探测目标快捷选择。
    // stunLoaded 区分「列表加载失败」与「任务已删除」：前者无法判定关联是否有效，禁止据此清空。
    let stunTasks = [], stunLoaded = false;
    try { stunTasks = await api('GET', '/api/stun/tasks'); stunLoaded = true; } catch (e) { /* 保留原关联 */ }
    modal(id ? '编辑监控任务' : '新增监控任务', `
      <form id="monFormEl" class="form-grid">
        <div class="field"><label>任务名称 <b>*</b></label><input name="name" required value="${esc(t.name || '')}"></div>
        <div class="field"><label>探测类型 <b>*</b></label>
          <select name="type" onchange="monTypeChanged(this.value)">
            ${['HTTP', 'TCP', 'UDP'].map(v => `<option value="${v}" ${t.type === v ? 'selected' : ''}>${v}</option>`).join('')}
          </select></div>
        <div class="field full"><label>探测目标 <b>*</b></label>
          <input name="target" id="mTarget" required value="${esc(t.stun_inner || t.target || '')}" autocomplete="off">
          <input type="hidden" name="stun_task_id" id="mStunTaskId" value="${t.stun_task_id || ''}">
          <div id="mStunWrap" style="display:none;margin-top:6px"></div>
          <div class="small" id="mStunMissing" style="display:none;color:var(--err-fg)"></div>
          <div class="small muted" id="mTargetHint"></div></div>
        <div class="field" id="mMethodField"><label>请求方法</label>
          <select name="method"><option ${t.method !== 'POST' ? 'selected' : ''}>GET</option><option ${t.method === 'POST' ? 'selected' : ''}>POST</option></select></div>
        <div class="field" id="mExpectField"><label>期望状态码（0=接受 2xx/3xx）</label>
          <input name="expect_status" type="number" min="0" value="${t.expect_status ?? 200}"></div>
        <div class="field full" id="mKeywordField"><label>关键字（响应体包含则判正常，留空不校验）</label>
          <input name="keyword" value="${esc(t.keyword || '')}"></div>
        <div class="field"><label>探测间隔（秒，最小15）</label><input name="interval_sec" type="number" min="15" value="${t.interval_sec ?? 60}"></div>
        <div class="field"><label>超时（秒，最少按 3 秒生效）</label><input name="timeout_sec" type="number" min="1" value="${t.timeout_sec ?? 10}">
          <div class="small muted">经 VPN/穿透链路访问的目标建议 ≥5 秒。</div></div>
        <div class="field"><label>连续失败告警阈值（次）</label><input name="fail_threshold" type="number" min="1" value="${t.fail_threshold ?? 2}">
          <div class="small muted">指连续失败的周期数；设 1 时一次抖动即告警。</div></div>
        <div class="field"><label>启用监控</label><select name="enabled"><option value="true" ${t.enabled !== 0 ? 'selected' : ''}>启用</option><option value="false" ${t.enabled === 0 ? 'selected' : ''}>停用</option></select></div>
        <div class="field"><label>恢复时推送通知</label><select name="notify_on_recovery"><option value="true" ${t.notify_on_recovery !== 0 ? 'selected' : ''}>是</option><option value="false" ${t.notify_on_recovery === 0 ? 'selected' : ''}>否</option></select></div>
        <div class="form-foot full">
          <button type="button" class="btn" onclick="closeModal()">取消</button>
          <button class="btn primary">保存</button>
        </div>
      </form>`);

    window.monTypeChanged = type => {
        // HTTPS 类型已并入 HTTP（按 URL scheme 请求），兼容存量 HTTPS 任务
        const http = type === 'HTTP' || type === 'HTTPS';
        $('#mMethodField').classList.toggle('hidden', !http);
        $('#mExpectField').classList.toggle('hidden', !http);
        $('#mKeywordField').classList.toggle('hidden', !http);
        const target = $('#mTarget'), hint = $('#mTargetHint');
        if (http) {
            target.placeholder = 'https://example.com/health';
            hint.textContent = 'HTTP(S) 需填写完整 URL（含 http:// 或 https://）。';
        } else {
            target.placeholder = type === 'UDP' ? '223.5.5.5:53' : '127.0.0.1:8080';
            hint.textContent = type === 'UDP'
                ? 'UDP 需填写 host:port 格式，如 223.5.5.5:53（53 端口按标准 DNS 查询探测）。'
                : 'TCP 需填写 host:port 格式，如 192.168.1.10:22。';
        }
        // TCP/UDP 时展示「从 STUN 穿透选择」快捷下拉：列出协议匹配的穿透任务（含未穿透成功的，
        // 选中后目标填内网地址，探测时实时解析外网映射）；无可选项整行隐藏，保留手动输入
        const wrap = $('#mStunWrap');
        if (!wrap) return;
        const hidden = $('#mStunTaskId');
        const list = http ? [] : stunTasks.filter(s => s.protocol === type);
        // 解除关联必须区分「确知协议不匹配」与「无法判断」：切到 HTTP(S) 关联无意义直接清除；
        // STUN 列表已加载且无此任务才清除；加载失败保留原关联；任务已被删除（missingStunID）
        // 也保留 id，交由表单内警示与保存时的后端 400 引导重选，避免静默退化为内网直连。
        const missingStunID = t.stun_missing ? String(t.stun_task_id || '') : '';
        if (hidden.value) {
            if (http) hidden.value = '';
            else if (stunLoaded && hidden.value !== missingStunID && !list.some(s => String(s.id) === hidden.value)) hidden.value = '';
        }
        // 关联已被清空（切 HTTP 或协议不匹配）时同步隐藏失效警示
        if (!hidden.value) {
            const warn = $('#mStunMissing');
            if (warn) warn.style.display = 'none';
        }
        if (!stunLoaded && hidden.value) {
            wrap.style.display = '';
            wrap.innerHTML = '<div class="small muted">STUN 穿透任务列表加载失败，已保留原关联；直接保存不会解除关联。</div>';
            return;
        }
        if (!list.length) { wrap.style.display = 'none'; wrap.innerHTML = ''; return; }
        wrap.style.display = '';
        wrap.innerHTML = `
          <select id="mStunPick" onchange="monStunPick(this.value)">
            <option value="">选择 STUN 穿透任务...</option>
            ${list.map(s => `<option value="${s.id}" ${hidden.value === String(s.id) ? 'selected' : ''}>${esc(s.name)}（${esc(s.target_ip)}:${esc(s.target_port)}）</option>`).join('')}
          </select>
          <div class="small muted">选中后填入该任务的内网目标地址；探测时自动跟随其最新外网映射地址，穿透地址变化无需修改任务。也可直接手动输入。</div>`;
    };
    // 下拉选中：填入穿透任务的内网目标地址并记录关联（探测时按关联实时解析外网映射地址）
    window.monStunPick = val => {
        const s = stunTasks.find(x => String(x.id) === val);
        const hidden = $('#mStunTaskId');
        if (!s) { hidden.value = ''; return; }
        hidden.value = String(s.id);
        $('#mTarget').value = `${s.target_ip}:${s.target_port}`;
        const warn = $('#mStunMissing');
        if (warn) warn.style.display = 'none';
    };
    window.monTypeChanged(t.type);

    // 关联的穿透任务已被删除：保留关联并显式警示（不静默解除）；保存时后端会返回明确 400。
    if (t.stun_missing) {
        const warn = $('#mStunMissing');
        warn.style.display = '';
        warn.textContent = '原关联的 STUN 穿透任务已删除，当前关联已失效：请重新选择穿透任务，或手动修改目标以解除关联后再保存。';
    }

    // 手动修改目标即解除 STUN 关联，避免「关联任务内网地址」与目标不一致
    $('#mTarget').addEventListener('input', () => {
        const hidden = $('#mStunTaskId');
        if (!hidden.value) return;
        hidden.value = '';
        const pick = $('#mStunPick');
        if (pick) pick.value = '';
        const warn = $('#mStunMissing');
        if (warn) warn.style.display = 'none';
    });

    $('#monFormEl').addEventListener('submit', submitBusy(async e => {
        const f = new FormData(e.target);
        const body = Object.fromEntries(f.entries());
        ['expect_status', 'interval_sec', 'timeout_sec', 'fail_threshold'].forEach(k => body[k] = Number(body[k] || 0));
        body.enabled = body.enabled === 'true';
        body.notify_on_recovery = body.notify_on_recovery === 'true';
        try {
            if (id) await api('PUT', '/api/monitor/tasks/' + id, body);
            else await api('POST', '/api/monitor/tasks', body);
            closeModal(); toast('保存成功'); refreshMonitorRows();
        } catch (err) { toast(err.message, 'err'); }
    }));
};
