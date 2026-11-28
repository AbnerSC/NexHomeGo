/* ============ 代理中心模块 ============ */
'use strict';

/** 字节 -> 人类可读 */
function pxBytes(n) {
    n = Number(n || 0);
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
    return n + ' B';
}

function pxCertBadge(expIso) {
    if (!expIso) return badge('无', 'gray');
    const days = (new Date(expIso) - Date.now()) / 86400000;
    if (days < 0) return badge('已过期', 'err');
    if (days < 15) return badge('将到期 ' + Math.ceil(days) + '天', 'warn');
    return badge('有效', 'ok');
}

/* ---------------- 页面骨架 ---------------- */

async function renderProxy() {
    $('#pageBody').innerHTML = `
      <div class="tip">代理中心：独立监听端口对外提供 <b>HTTP/1.1 + HTTP/2</b>，每个站点按 <b>域名 + 路径前缀</b> 匹配，
        可选用两种发布方式：<b>反向代理</b>（转发到内网后端）或 <b>静态站点</b>（直接发布本地目录，免后端）。
        HTTPS 依据 <b>SNI</b> 自动匹配「SSL 证书」模块已签发的证书，证书续期后自动热加载。
        支持 WebSocket 透传、强制 HTTPS、IP 白名单、BasicAuth、限流与 <b>nginx 风格磁盘文件缓存</b>。
        默认监听 <b>80 / 443</b>，功能默认<b>关闭</b>，开启后面板其余流量不受影响。</div>

      <div id="proxyAlert"></div>

      <div class="panel">
        <div class="panel-title">服务设置与监听状态</div>
        <form id="proxySetForm" class="form-inline">
          <span class="inline-switch" title="开启后绑定端口对外提供代理服务">
            <label class="switch"><input type="checkbox" name="enabled" id="pxEnabled"><span class="slider"></span></label>
            <span class="muted small">启用代理</span>
          </span>
          <span class="field-inline">HTTP 端口 <input name="httpPort" id="pxHttp" type="number" min="1" max="65535" placeholder="80"></span>
          <span class="field-inline">HTTPS 端口 <input name="httpsPort" id="pxHttps" type="number" min="1" max="65535" placeholder="443"></span>
          <span class="field-inline" title="X-Forwarded-For / X-Real-IP / aliyun-esa-real-client-ip 等头由客户端自行声明。自动：仅当直连对端是内网/环回代理或命中下方可信网段时才采信；关闭：始终以 TCP 对端地址为准；始终：无条件采信（仅当源站已限制为只有回源代理可访问时才可）">
            来源 IP <select id="pxRealIp" style="padding:5px 8px">
              <option value="auto">自动（仅信任内网代理/可信网段）</option>
              <option value="never">关闭（仅用 TCP 对端）</option>
              <option value="always">始终采信转发头</option>
            </select>
          </span>
          <span class="field-inline" title="逗号或空格分隔的 CIDR / 单 IP。命中该网段的请求才会被当作可信代理，采信其转发头（含 ESA 注入的 aliyun-esa-real-client-ip）。ESA 回源场景填回源节点网段；面板访问同样生效">
            可信代理网段 <input id="pxTrusted" style="width:260px" placeholder="如 192.168.0.0/16, 203.0.113.0/24">
          </span>
          <button class="btn primary" type="submit">保存并应用</button>
          <span id="pxListenStatus" class="small muted"></span>
        </form>
      </div>

      <div class="panel">
        <div class="panel-title">SNI 证书清单
          <button class="btn small" style="float:right" onclick="pxReloadCerts()">⟳ 重载证书</button></div>
        <div class="table-scroll"><table style="min-width:720px">
          <thead><tr><th style="width:200px">任务名称</th><th>证书域名 (SAN)</th><th style="width:120px">到期状态</th><th style="width:200px">notAfter</th></tr></thead>
          <tbody id="pxCertBody"><tr><td colspan="4" class="muted">加载中...</td></tr></tbody>
        </table></div>
        <div class="small muted" id="pxCacheInfo" style="margin-top:8px"></div>
      </div>

      <div class="toolbar">
        <input id="pxSearch" placeholder="搜索站点名称 / 域名 / 后端..." style="width:220px" oninput="pxSetFilter('text', this.value)">
        <select id="pxModeFilter" onchange="pxSetFilter('mode', this.value)">
          <option value="">全部类型</option>
          <option value="REVERSE">反向代理</option>
          <option value="STATIC">静态站点</option>
        </select>
        <select id="pxEnabledFilter" onchange="pxSetFilter('enabled', this.value)">
          <option value="">全部状态</option>
          <option value="1">已启用</option>
          <option value="0">已停用</option>
        </select>
        <div class="spacer"></div>
        <button class="btn small" onclick="pxPurgeAll()">🧹 清空缓存</button>
        <button class="btn primary" onclick="pxForm()">＋ 新增站点</button>
      </div>
      <div class="panel"><div class="table-scroll cards-wrap"><table class="cards" style="min-width:1220px">
        <thead><tr>
          <th style="width:240px">站点</th>
          <th style="width:270px">域名 / 路径</th>
          <th style="width: 300px">后端 / 站点目录</th>
          <th style="width:80px">证书</th>
          <th style="width:130px">流量 / 错误</th>
          <th style="width:80px">启用</th>
          <th style="width:120px">操作</th>
        </tr></thead>
        <tbody id="pxTbody"><tr><td colspan="7" class="muted no-label">加载中...</td></tr></tbody>
      </table></div></div>`;

    $('#proxySetForm').addEventListener('submit', submitBusy(pxSaveSettings));
    await refreshProxy();
    setRefresh(refreshProxyRows, 8000);
}

/** 刷新：状态总览（监听/证书/告警/缓存）+ 站点行 */
async function refreshProxy() {
    const st = await api('GET', '/api/proxy/status');
    const L = st.listen || {};
    // 设置表单回填实际配置值
    $('#pxEnabled').checked = !!L.enabled;
    $('#pxHttp').value = L.httpPort || '';
    $('#pxHttps').value = L.httpsPort || '';
    // 三态策略回填：旧后端只返回布尔 trustRealIp，按布尔值降级回 auto/never
    $('#pxRealIp').value = L.realIpPolicy || (L.trustRealIp === false ? 'never' : 'auto');
    $('#pxTrusted').value = L.trustedProxies || '';
    pxRenderListen(L);
    // 告警条
    const err = st.lastError || '';
    $('#proxyAlert').innerHTML = err
        ? `<div class="tip" style="border-left-color:var(--red);background:var(--err-bg);color:var(--err-fg)">⚠️ ${esc(err)}</div>`
        : '';
    // 证书清单
    const certs = L.certs || [];
    $('#pxCertBody').innerHTML = certs.map(c => `
      <tr><td>${esc(c.name)}</td>
        <td class="docker-mono small" style="word-break:break-all">${esc(c.domains)}</td>
        <td>${pxCertBadge(c.notAfter)}</td>
        <td class="small muted">${esc((c.notAfter || '').replace('T', ' ').slice(0, 19))}</td></tr>`).join('')
        || '<tr><td colspan="4" class="muted">暂无可用证书（未签发或已过期）。到「SSL 证书」模块签发后点「重载证书」。</td></tr>';
    // 缓存概览
    const c = st.cache || {};
    $('#pxCacheInfo').textContent = `磁盘缓存：共 ${c.entries || 0} 项，占用 ${pxBytes(c.totalBytes)}。`;
    await refreshProxyRows(st.sites);
}

function pxRenderListen(L) {
    const el = $('#pxListenStatus');
    if (!L.enabled) { el.innerHTML = badge('已停用', 'gray') + ' <span class="muted">开启后绑定端口</span>'; return; }
    const http = L.boundHttp > 0 ? badge('HTTP:' + L.boundHttp, 'ok') : badge('HTTP 未绑定', 'err');
    const https = L.boundHttps > 0 ? badge('HTTPS:' + L.boundHttps, 'ok') : badge('HTTPS 未监听', 'warn');
    el.innerHTML = '监听状态 ' + http + ' ' + https;
}

let pxSitesCache = [], pxStatusCache = [];   // 站点列表与状态统计缓存：筛选输入时本地过滤，不重新拉数据
const pxFilter = { text: '', mode: '', enabled: '' };   // 站点筛选状态：关键字 / 类型 / 启用

/** 更新筛选条件并本地重绘（不重新请求，输入不被打断）；轮询仍走 refreshProxyRows 更新缓存 */
window.pxSetFilter = (k, v) => { pxFilter[k] = v; pxPaintRows(); };

/** 仅刷新站点数据行（合并状态统计），随后按筛选条件重绘 */
async function refreshProxyRows(preferedStatus) {
    const tbody = $('#pxTbody');
    if (!tbody) return;
    pxSitesCache = await api('GET', '/api/proxy/sites');
    let status = preferedStatus;
    if (!status) {
        const st = await api('GET', '/api/proxy/status');
        status = st.sites || [];
    }
    pxStatusCache = status || [];
    pxPaintRows();
}

/** 按当前筛选条件渲染站点行（关键字匹配名称/域名/路径/后端，类型与启用状态下拉） */
function pxPaintRows() {
    const tbody = $('#pxTbody');
    if (!tbody) return;
    const sm = {};
    pxStatusCache.forEach(s => sm[s.id] = s);
    const kw = pxFilter.text.trim().toLowerCase();
    const list = pxSitesCache.filter(s => {
        if (pxFilter.mode && (s.mode || 'REVERSE') !== pxFilter.mode) return false;
        if (pxFilter.enabled !== '' && Number(s.enabled === 1) !== Number(pxFilter.enabled)) return false;
        if (kw) {
            const hay = [s.name, s.domains, s.paths, s.target].map(x => String(x || '')).join(' ').toLowerCase();
            if (!hay.includes(kw)) return false;
        }
        return true;
    });
    tbody.innerHTML = list.map(s => {
        const m = sm[s.id] || {};
        const cert = s.cert_mode === 'TASK' ? '指定' : s.cert_mode === 'NONE' ? 'HTTP' : '自动';
        const isStatic = (s.mode || 'REVERSE') === 'STATIC';
        return `<tr>
          <td data-label="站点">${esc(s.name)}${isStatic ? ' ' + badge('静态', 'info') : ''}</td>
          <td class="small" data-label="域名/路径" style="word-break:break-all">${esc(s.domains)}
            ${s.paths ? `<div class="muted">路径 ${esc(s.paths)}</div>` : ''}</td>
          <td class="docker-mono small" data-label="后端" style="word-break:break-all">${isStatic ? '📁 ' : ''}${esc(s.target)}</td>
          <td class="small" data-label="证书">${cert}${s.force_https ? '<div class="muted">强跳</div>' : ''}</td>
          <td class="small" data-label="流量">${m.active ? '活跃 ' + m.active + ' · ' : ''}${(m.qpm || 0) + ' 次/分'}
            ${(m.errors || 0) > 0 ? `<div class="small" style="color:var(--err-fg)">${m.errors} 错误</div>` : ''}
            ${m.lastError ? `<div class="small muted px-err-snip" title="${esc(m.lastError)}">最近: ${esc(m.lastError)}</div>` : ''}</td>
          <td data-label="启用"><label class="switch"><input type="checkbox" ${s.enabled === 1 ? 'checked' : ''} onchange="pxToggle(${s.id}, this.checked)"><span class="slider"></span></label></td>
          <td class="no-label card-ops">
            <button class="btn small" title="编辑" onclick="pxForm(${s.id})">✎</button>
            <button class="btn small danger" title="删除" onclick="pxDelete(${s.id}, ${jsq(s.name)})">🗑</button>
          </td>
        </tr>`;
    }).join('') || (pxSitesCache.length
        ? '<tr><td colspan="7" class="muted no-label">没有匹配当前筛选条件的站点。</td></tr>'
        : `<tr><td colspan="7" class="no-label">${emptyState('🔀', '暂无代理站点，点击右上角「新增站点」添加。', '＋ 新增站点', 'pxForm()')}</td></tr>`);
}

/* ---------------- 服务设置 ---------------- */

window.pxSaveSettings = async e => {
    e.preventDefault();
    const f = new FormData(e.target);
    const body = {
        enabled: f.get('enabled') === 'on' || $('#pxEnabled').checked,
        httpPort: Number(f.get('httpPort') || 0),
        httpsPort: Number(f.get('httpsPort') || 0),
        realIpPolicy: $('#pxRealIp').value,
        trustedProxies: $('#pxTrusted').value
    };
    try {
        const r = await api('POST', '/api/proxy/settings', body);
        toast(r.warning ? ('已应用，注意：' + r.warning) : '设置已保存');
        await refreshProxy();
    } catch (err) { toast(err.message, 'err'); }
};

window.pxReloadCerts = async () => {
    try { await api('POST', '/api/proxy/certs/reload'); toast('证书已重载'); refreshProxy(); }
    catch (e) { toast(e.message, 'err'); }
};

window.pxPurgeAll = async () => {
    if (!(await confirmBox({ title: '清空代理缓存', message: '确定清空全部站点的磁盘缓存文件？', confirmText: '清空', danger: true }))) return;
    try { const msg = await api('POST', '/api/proxy/cache/purge', {}); toast(msg); refreshProxy(); }
    catch (e) { toast(e.message, 'err'); }
};

window.pxToggle = async (id, enabled) => {
    try { await api('POST', '/api/proxy/sites/toggle', { id, enabled }); toast(enabled ? '已启用' : '已停用'); refreshProxyRows(); }
    catch (e) { toast(e.message, 'err'); refreshProxyRows(); }
};

window.pxDelete = async (id, name) => {
    if (!(await confirmBox({ title: '删除代理站点', message: `确定删除站点「${name}」？其磁盘缓存将一并清理。`, confirmText: '删除', danger: true }))) return;
    try { const msg = await api('DELETE', '/api/proxy/sites/' + id); toast(msg); refreshProxyRows(); }
    catch (e) { toast(e.message, 'err'); }
};

/* ---------------- 站点表单（基础 + 高级结构化 + 自定义 JSON） ---------------- */

// 编辑态：site 基础字段 + adv 高级配置工作对象
let _px = null;

window.pxForm = async (id) => {
    const certs = await api('GET', '/api/proxy/certs');
    // 后端默认值：高级配置 + 静态站点默认目录（data/html）与 zip 上传上限
    const def = await api('GET', '/api/proxy/defaults').catch(() => ({}));
    let site, adv;
    if (id) {
        site = (await api('GET', '/api/proxy/sites')).find(x => x.id === id);
        try { adv = site.advanced ? JSON.parse(site.advanced) : {}; } catch (e) { adv = {}; }
    } else {
        site = { name: '', mode: 'REVERSE', domains: '', paths: '', target: '', force_https: 0, cert_mode: 'AUTO', cert_task_id: null, enabled: 1 };
        adv = def.advanced || {};
    }
    _px = {
        id, site, adv, certs, upload: null,
        staticRoot: def.staticRoot || 'data/html',
        uploadMaxMB: def.uploadMaxMB || 512
    };

    modal(id ? '编辑代理站点' : '新增代理站点', `
      <div class="px-tabs">
        <button type="button" class="px-tab active" data-tab="basic">基础配置</button>
        <button type="button" class="px-tab" data-tab="adv">高级配置</button>
        <button type="button" class="px-tab" data-tab="json">自定义 JSON</button>
      </div>

      <form id="pxFormEl">
        <div class="px-pane" data-tab="basic">
          <div class="field"><label>站点名称 <b>*</b></label><input name="name" required value="${esc(site.name || '')}"></div>
          <div class="field"><label>站点类型</label>
            <select name="mode" id="pxMode" onchange="pxModeChanged()">
              ${[['REVERSE', '反向代理（转发到后端）'], ['STATIC', '静态站点（发布本地目录）']].map(([v, label]) =>
                    `<option value="${v}" ${(site.mode || 'REVERSE') === v ? 'selected' : ''}>${label}</option>`).join('')}
            </select>
            <div class="small muted">静态站点由代理直接读取并对外提供磁盘文件，无需任何后端进程。</div></div>
          <div class="field full"><label>匹配域名 <b>*</b></label>
            <input name="domains" required value="${esc(site.domains || '')}" placeholder="a.example.com, *.example.com">
            <div class="small muted">逗号分隔，支持 <b>*.example.com</b> 通配（同时匹配 example.com 本身）。</div></div>
          <div class="field full"><label>路径前缀</label>
            <input name="paths" value="${esc(site.paths || '')}" placeholder="/api, /portal（留空=整域名）">
            <div class="small muted">仅这些前缀走本站点；留空表示该域名全部路径。</div></div>
          <div class="field full"><label id="pxTargetLabel">后端地址 <b>*</b></label>
            <input name="target" id="pxTarget" required value="${esc(site.target || '')}" placeholder="http://127.0.0.1:3000 或 https://192.168.1.10:8443/base">
            <div class="small muted" id="pxTargetHint">http(s)://host:port，可带路径前缀作为回源基础路径。</div></div>
          <div class="field full px-static"><label>网站文件压缩包（可选）</label>
            <div class="px-zip">
              <button type="button" class="btn small" id="pxZipBtn">选择 zip 并上传</button>
              <input type="file" id="pxZipFile" accept=".zip,application/zip" hidden>
              <span class="small muted" id="pxZipInfo">未选择压缩包</span>
            </div>
            <div class="small muted">压缩包先暂存到 <code>data/html/temp/</code>，保存站点时自动解压到站点目录并删除压缩包；同名文件覆盖，既有文件保留。</div></div>
          <div class="field"><label>证书模式</label>
            <select name="cert_mode" id="pxCertMode" onchange="pxCertModeChanged()">
              ${['AUTO', 'TASK', 'NONE'].map(v => `<option value="${v}" ${site.cert_mode === v ? 'selected' : ''}>${
                    v === 'AUTO' ? '自动 (SNI 匹配)' : v === 'TASK' ? '指定证书任务' : '仅 HTTP (不接 TLS)'}</option>`).join('')}
            </select></div>
          <div class="field" id="pxCertTaskField"><label>指定证书任务</label>
            <select name="cert_task_id">
              <option value="">— 请选择已签发证书 —</option>
              ${certs.map(c => `<option value="${c.taskId}" ${String(site.cert_task_id) === String(c.taskId) ? 'selected' : ''}>${esc(c.name)}（${esc(c.domains)}）</option>`).join('')}
            </select></div>
          <div class="field"><label>强制 HTTPS 跳转</label>
            <select name="force_https"><option value="1" ${site.force_https ? 'selected' : ''}>是（HTTP 请求 301 到 https）</option><option value="0" ${!site.force_https ? 'selected' : ''}>否</option></select></div>
          <div class="field"><label>启用站点</label>
            <select name="enabled"><option value="1" ${site.enabled !== 0 ? 'selected' : ''}>启用</option><option value="0" ${site.enabled === 0 ? 'selected' : ''}>停用</option></select></div>
        </div>

        <div class="px-pane hidden" data-tab="adv">
          <div class="field"><label>连接超时（秒）</label><input id="aConnect" type="number" min="1" max="120"></div>
          <div class="field"><label>读空闲超时（秒）</label><input id="aIdle" type="number" min="5"></div>
          <div class="field"><label>请求体上限（MB，0=不限）</label><input id="aMaxBody" type="number" min="0"></div>
          <div class="field"><label>限流（QPS，0=不限）</label><input id="aRate" type="number" min="0" step="0.1"></div>
          <div class="field full"><label>路径前缀剥离 stripPrefix</label><input id="aStrip" placeholder="/portal（与路径重写二选一）"></div>
          <div class="field"><label>路径重写 from</label><input id="aRwFrom" placeholder="/api"></div>
          <div class="field"><label>路径重写 to</label><input id="aRwTo" placeholder="/v2"></div>
          <div class="field"><label>BasicAuth 用户</label><input id="aAuthUser" autocomplete="off"></div>
          <div class="field"><label>BasicAuth 密码</label><input id="aAuthPass" type="password" autocomplete="new-password"></div>
          <div class="field full"><label>IP 白名单</label><input id="aIpAllow" placeholder="192.168.1., 10.0.0.5（精确 IP 或以点结尾的网段前缀，逗号分隔，留空=不限）"></div>
          <div class="field px-rev"><label>后端 TLS 免校验（自签 https 后端）</label>
            <select id="aInsecure"><option value="true">是</option><option value="false">否</option></select></div>
          <div class="field px-static"><label>首页文件（目录请求）</label>
            <input id="sIndex" placeholder="index.html, index.htm">
            <div class="small muted">逗号分隔，按序探测，命中即返回。</div></div>
          <div class="field px-static"><label>SPA 前端路由回退</label>
            <select id="sSpa"><option value="false">关闭</option><option value="true">开启（未命中的页面请求返回首页）</option></select>
            <div class="small muted">仅对 Accept 含 text/html 的页面请求生效，资源请求仍返回 404。</div></div>
          <div class="field px-static"><label>目录浏览（autoindex）</label>
            <select id="sListing"><option value="false">关闭（无首页文件时 404）</option><option value="true">开启（输出文件列表）</option></select></div>
          <div class="field px-static"><label>预压缩文件优先</label>
            <select id="sPre"><option value="true">开启（优先 .br / .gz 同名文件）</option><option value="false">关闭</option></select>
            <div class="small muted">需先在站点目录里自行生成 xxx.js.br / xxx.js.gz。</div></div>
          <div class="field px-static"><label>Cache-Control</label>
            <input id="sCache" placeholder="public, max-age=3600（留空=不设置）">
            <div class="small muted">留空则只靠 ETag / Last-Modified 协商缓存。</div></div>
          <div class="field"><label>前端协议（浏览器 → 代理）</label>
            <select id="aFrontProto"><option value="h2">HTTP/2（默认）</option><option value="http1">HTTP/1.1（关闭 h2）</option></select></div>
          <div class="small muted full">h2 是信用制流控：浏览器给每条流的窗口从 64KB 起步、按其观测的 BDP 自调，
            单流下载速率会被钉在「窗口 / 往返」。大文件下载型站点若跑不满带宽可改 <b>HTTP/1.1</b>
            （socket 缓冲由内核自调，无这层额度；实测经代理吞吐高于 h2）。仅影响 HTTPS 的 ALPN 通告，
            明文端口的 h2c prior-knowledge 不受此项约束。</div>
          <div class="field full adv-cache-title px-rev"><b>回源协议 / HTTP/2</b></div>
          <div class="field px-rev"><label>回源协议</label>
            <select id="aBackendProto"><option value="http1">HTTP/1.1</option><option value="h2">HTTP/2（h2c / ALPN h2）</option></select></div>
          <div class="field px-rev"><label>h2 单连接并发流上限</label><input id="aH2Streams" type="number" min="1" max="1000"></div>
          <div class="field px-rev"><label>h2 后端连接上限</label><input id="aH2Conns" type="number" min="1" max="1024"></div>
          <div class="small muted full px-rev">选 <b>HTTP/2</b> 时：明文后端走 h2c prior-knowledge，https 后端经 ALPN 协商 h2（协商不到 h2 直接报 502，不静默降级）；
            一条后端连接并发承载多事务，只开关流不重建连接，可显著降低后端 fd 消耗。
            此模式忽略下方「回源连接池」的开关（空闲回收秒数仍用于 h2 连接），且不支持 Upgrade/WebSocket 与 HTTP/1.1 前端的 gRPC。</div>
          <div class="field full adv-cache-title px-rev"><b>回源长连接（upstream keepalive）</b></div>
          <div class="field px-rev"><label>启用回源连接池</label>
            <select id="aUpstreamKa"><option value="true">启用（复用空闲连接）</option><option value="false">关闭（每请求短连接）</option></select></div>
          <div class="field px-rev"><label>空闲连接回收（秒）</label><input id="aUpstreamIdle" type="number" min="1" max="3600"></div>
          <div class="field px-rev"><label>每后端空闲连接上限</label><input id="aUpstreamMax" type="number" min="1" max="4096"></div>
          <div class="small muted full px-rev">对 <b>https 回源</b> 与 <b>跨主机后端</b> 收益明显（省去每请求 TLS/TCP 建连）；纯 localhost HTTP 后端收益有限，可按需开启。</div>
          <div class="field full adv-cache-title px-rev"><b>文件缓存</b></div>
          <div class="field px-rev"><label>启用缓存</label><select id="cEnabled"><option value="true">是</option><option value="false">否</option></select></div>
          <div class="field px-rev"><label>缓存时长（秒）</label><input id="cTtl" type="number" min="1"></div>
          <div class="field px-rev"><label>单文件上限（MB）</label><input id="cMaxItem" type="number" min="1"></div>
          <div class="field px-rev"><label>站点容量上限（MB）</label><input id="cMax" type="number" min="1"></div>
          <div class="field full px-rev"><label>缓存扩展名</label><input id="cExt" placeholder="js, css, png, jpg, woff2（逗号分隔）"></div>
          <div class="small muted full">请求/响应头改写（reqHeaders/respHeaders）等进阶项请在「自定义 JSON」页编辑，切换页签会自动同步。</div>
        </div>

        <div class="px-pane hidden" data-tab="json">
          <div class="field full"><label>advanced 完整 JSON</label>
            <textarea id="aJson" rows="18" class="docker-mono" style="width:100%"></textarea>
            <div class="small muted" id="aJsonHint">直接编辑高级配置；保存前会做格式与字段校验。</div></div>
        </div>

        <div class="form-foot full">
          <button type="button" class="btn" onclick="closeModal()">取消</button>
          <button class="btn primary">保存站点</button>
        </div>
      </form>`);

    pxFillAdvControls();
    $('.px-pane[data-tab="basic"]').classList.remove('hidden');
    pxCertModeChanged();
    pxModeChanged();

    // 静态站点 zip 上传：先暂存到 data/html/temp，保存时由后端解压到站点目录
    $('#pxZipBtn').addEventListener('click', () => $('#pxZipFile').click());
    $('#pxZipFile').addEventListener('change', e => {
        const file = e.target.files[0];
        e.target.value = '';   // 清空以允许重复选择同一文件
        if (file) pxUploadZip(file);
    });

    // 页签切换：adv <-> json 双向同步
    $$('.px-tab').forEach(t => t.addEventListener('click', () => {
        const to = t.dataset.tab;
        const cur = $('.px-tab.active').dataset.tab;
        if (cur === 'adv' && to === 'json') { pxReadAdvControls(); $('#aJson').value = JSON.stringify(_px.adv, null, 2); }
        if (cur === 'json' && to === 'adv') { if (!pxParseJson()) return; pxFillAdvControls(); }
        $$('.px-tab').forEach(x => x.classList.toggle('active', x === t));
        $$('.px-pane').forEach(p => p.classList.toggle('hidden', p.dataset.tab !== to));
    }));

    $('#pxFormEl').addEventListener('submit', submitBusy(async e => {
        const tab = $('.px-tab.active').dataset.tab;
        if (tab === 'json') { if (!pxParseJson()) return; }
        else if (tab === 'adv') pxReadAdvControls();
        const f = new FormData(e.target);
        const body = {
            name: (f.get('name') || '').trim(),
            mode: f.get('mode') || 'REVERSE',
            domains: (f.get('domains') || '').trim(),
            paths: (f.get('paths') || '').trim(),
            target: (f.get('target') || '').trim(),
            forceHttps: f.get('force_https') === '1',
            certMode: f.get('cert_mode'),
            certTaskId: f.get('cert_task_id') ? Number(f.get('cert_task_id')) : 0,
            enabled: f.get('enabled') !== '0',
            advanced: _px.adv
        };
        try {
            if (body.mode === 'STATIC' && _px.upload) body.uploadToken = _px.upload.token;
            if (id) await api('PUT', '/api/proxy/sites/' + id, body);
            else await api('POST', '/api/proxy/sites', body);
            closeModal(); toast('保存成功'); refreshProxyRows();
        } catch (err) { toast(err.message, 'err'); }
    }));
};

window.pxCertModeChanged = () => {
    const m = $('#pxCertMode').value;
    $('#pxCertTaskField').classList.toggle('hidden', m !== 'TASK');
};

/** 上传静态站点 zip：XHR 取进度，成功后记住凭据（保存时随表单提交 uploadToken） */
function pxUploadZip(file) {
    const info = $('#pxZipInfo');
    if (!/\.zip$/i.test(file.name)) { toast('仅支持 .zip 压缩包', 'err'); return; }
    const maxMB = _px.uploadMaxMB || 512;
    if (file.size > maxMB * 1024 * 1024) { toast(`压缩包不能超过 ${maxMB} MB`, 'err'); return; }
    const fd = new FormData();
    fd.append('file', file);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', API_BASE + '/api/proxy/sites/upload');
    xhr.setRequestHeader('X-Token', TOKEN);
    if (info) info.textContent = '上传中… 0%';
    $('#pxZipBtn').disabled = true;
    xhr.upload.onprogress = ev => {
        if (info && ev.lengthComputable) info.textContent = `上传中… ${Math.round(ev.loaded / ev.total * 100)}%`;
    };
    xhr.onload = () => {
        $('#pxZipBtn').disabled = false;
        let d = {};
        try { d = JSON.parse(xhr.responseText); } catch (e) { /* 非 JSON 响应 */ }
        if (!d.ok) {
            if (xhr.status === 401) { TOKEN = ''; localStorage.removeItem('nx_token'); showLogin(); }
            if (info) info.textContent = '未选择压缩包';
            toast(d.error || ('上传失败 ' + xhr.status), 'err');
            return;
        }
        _px.upload = d.data;
        const mb = (d.data.size / 1048576).toFixed(1);
        if (info) info.innerHTML = `已上传：<b>${esc(d.data.name)}</b>（${mb} MB），保存站点时自动解压`;
        toast('压缩包已上传，保存站点后解压');
    };
    xhr.onerror = () => {
        $('#pxZipBtn').disabled = false;
        if (info) info.textContent = '未选择压缩包';
        toast('上传失败：网络错误', 'err');
    };
    xhr.send(fd);
}

/** 站点类型切换：证书/域名等两模式共用，仅目标字段语义与回源专属高级项不同 */
window.pxModeChanged = () => {
    const isStatic = ($('#pxMode') && $('#pxMode').value) === 'STATIC';
    $$('.px-pane').forEach(p => { p.dataset.mode = isStatic ? 'STATIC' : 'REVERSE'; });
    if ($('#pxTargetLabel')) $('#pxTargetLabel').innerHTML = isStatic ? '站点目录' : '后端地址 <b>*</b>';
    const root = (_px && _px.staticRoot) || 'data/html';
    if ($('#pxTarget')) {
        // 静态站点目录可留空（后端自动用并创建默认目录），反向代理必须填后端地址
        $('#pxTarget').required = !isStatic;
        $('#pxTarget').placeholder = isStatic
            ? `留空=默认目录 ${root}/{id}（自动创建）`
            : 'http://127.0.0.1:3000 或 https://192.168.1.10:8443/base';
        // 从反向代理切到静态站点时，清掉形如 http(s):// 的后端地址，避免被当成站点目录
        if (isStatic && /^https?:\/\//i.test($('#pxTarget').value.trim())) $('#pxTarget').value = '';
    }
    if ($('#pxTargetHint')) {
        $('#pxTargetHint').innerHTML = isStatic
            ? `留空即使用 <code>${esc(root)}/{id}</code>（保存时自动创建）；也可手填已存在的绝对路径（如只读挂载的 /srv/www）。`
            : 'http(s)://host:port，可带路径前缀作为回源基础路径。';
    }
};

/** 把 _px.adv 拆到结构化控件（缺省用后端默认值语义） */
function pxFillAdvControls() {
    const a = _px.adv, t = a.timeout || {}, c = a.cache || {}, ba = a.basicAuth || {}, rw = a.pathRewrite || {}, st = a.static || {};
    $('#aConnect').value = t.connectSec ?? 10;
    $('#aIdle').value = t.idleSec ?? 300;
    $('#aMaxBody').value = a.maxBodyMB ?? 0;
    $('#aRate').value = a.rateLimitRps ?? 0;
    $('#aStrip').value = a.stripPrefix || '';
    $('#aRwFrom').value = rw.from || '';
    $('#aRwTo').value = rw.to || '';
    $('#aAuthUser').value = ba.user || '';
    $('#aAuthPass').value = ba.pass || '';
    $('#aIpAllow').value = (a.ipAllow || []).join(', ');
    $('#aInsecure').value = String(!!a.backendInsecure);
    $('#aFrontProto').value = a.frontProtocol === 'http1' ? 'http1' : 'h2';
    $('#aBackendProto').value = a.backendProtocol === 'h2' ? 'h2' : 'http1';
    $('#aH2Streams').value = a.h2MaxConcurrentStreams ?? 100;
    $('#aH2Conns').value = a.h2MaxConns ?? 4;
    $('#aUpstreamKa').value = String(!!a.upstreamKeepalive);
    $('#aUpstreamIdle').value = a.upstreamIdleSec ?? 60;
    $('#aUpstreamMax').value = a.upstreamMaxIdleConns ?? 32;
    $('#cEnabled').value = String(!!c.enabled);
    $('#cTtl').value = c.ttlSec ?? 3600;
    $('#cMaxItem').value = c.maxItemMB ?? 8;
    $('#cMax').value = c.maxMB ?? 256;
    $('#cExt').value = (c.extensions || []).join(', ');
    $('#sIndex').value = (st.indexFiles || ['index.html', 'index.htm']).join(', ');
    $('#sSpa').value = String(!!st.spaFallback);
    $('#sListing').value = String(!!st.dirListing);
    $('#sPre').value = st.precompressed === false ? 'false' : 'true';
    $('#sCache').value = st.cacheControl || '';
}

/** 结构化控件值写回 _px.adv（保留未覆盖字段如 reqHeaders/respHeaders） */
function pxReadAdvControls() {
    const a = _px.adv;
    const num = v => { const n = Number(v); return isNaN(n) ? 0 : n; };
    const csv = v => v.split(',').map(s => s.trim()).filter(Boolean);
    a.timeout = { connectSec: num($('#aConnect').value) || 10, idleSec: num($('#aIdle').value) || 300 };
    a.maxBodyMB = num($('#aMaxBody').value);
    a.rateLimitRps = num($('#aRate').value);
    const strip = $('#aStrip').value.trim();
    const rwF = $('#aRwFrom').value.trim(), rwT = $('#aRwTo').value.trim();
    delete a.stripPrefix; delete a.pathRewrite;
    if (strip) a.stripPrefix = strip;
    else if (rwF && rwT) a.pathRewrite = { from: rwF, to: rwT };
    const user = $('#aAuthUser').value.trim(), pass = $('#aAuthPass').value;
    if (user) a.basicAuth = { user, pass }; else delete a.basicAuth;
    const ip = csv($('#aIpAllow').value);
    if (ip.length) a.ipAllow = ip; else delete a.ipAllow;
    a.backendInsecure = $('#aInsecure').value === 'true';
    a.frontProtocol = $('#aFrontProto').value === 'http1' ? 'http1' : 'h2';
    const proto = $('#aBackendProto').value === 'h2' ? 'h2' : 'http1';
    a.backendProtocol = proto;
    a.h2MaxConcurrentStreams = Math.min(1000, Math.max(1, num($('#aH2Streams').value) || 100));
    a.h2MaxConns = Math.min(1024, Math.max(1, num($('#aH2Conns').value) || 4));
    a.upstreamKeepalive = $('#aUpstreamKa').value === 'true';
    a.upstreamIdleSec = num($('#aUpstreamIdle').value) || 60;
    a.upstreamMaxIdleConns = num($('#aUpstreamMax').value) || 32;
    a.cache = {
        enabled: $('#cEnabled').value === 'true',
        ttlSec: num($('#cTtl').value) || 3600,
        maxItemMB: num($('#cMaxItem').value) || 8,
        maxMB: num($('#cMax').value) || 256,
        respectUpstream: (a.cache && a.cache.respectUpstream !== false),
        extensions: csv($('#cExt').value)
    };
    const idx = csv($('#sIndex').value);
    a.static = {
        indexFiles: idx.length ? idx : ['index.html', 'index.htm'],
        spaFallback: $('#sSpa').value === 'true',
        dirListing: $('#sListing').value === 'true',
        precompressed: $('#sPre').value === 'true',
        cacheControl: $('#sCache').value.trim()
    };
}

/** 解析 JSON 页到 _px.adv；非法给提示并返回 false */
function pxParseJson() {
    const txt = $('#aJson').value.trim() || '{}';
    try {
        const o = JSON.parse(txt);
        if (typeof o !== 'object' || Array.isArray(o)) throw new Error('必须是 JSON 对象');
        _px.adv = o;
        $('#aJsonHint').className = 'small muted';
        $('#aJsonHint').textContent = '格式校验通过。';
        return true;
    } catch (e) {
        $('#aJsonHint').className = 'small';
        $('#aJsonHint').style.color = 'var(--err-fg)';
        $('#aJsonHint').textContent = 'JSON 解析失败：' + e.message;
        return false;
    }
}
