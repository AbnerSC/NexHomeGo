/* ============ 首页：网站导航模块 ============ */
'use strict';

let navSmartMode = null;          // null=自动, 'lan'/'wan' 手动
let netSourceLan = null;          // 服务端按连接源 IP 识别的访问来源（null=未知，回退 hostname 判断）
let netSourceIP = '';             // 服务端识别出的来源 IP（悬停提示用）
let navProbeUrl = '';             // 内网探测链接（如路由器管理地址），空=未启用
let navProbeLan = null;           // 浏览器探测内网链接的结果（true=可达/处于内网，false=不可达，null=未探测）

// 背景磨砂参数：清晰度 100%=壁纸原样，0%=最强磨砂；未配置时按默认 60%（模糊 12px，与 CSS fallback 一致）
const NAV_BG_BLUR_MAX = 30;       // 最大模糊半径（px），清晰度 0% 时的值
const NAV_BG_CLARITY_DEF = 60;    // 默认清晰度百分比

// 导航数据与图标分析缓存：内外网切换、磁贴重绘直接复用，不发请求、不重复分析，切换即时生效
let navItems = [];                // /api/nav/items 全量条目（进入首页或管理视图时刷新）
let navCfg = {};                  // /api/nav/settings 配置（内网探测链接 / 背景图）
const navIconMeta = new Map();    // 图标展示 URL -> {shape, accent}（null=分析失败，缓存避免反复重试）

/** 图标展示地址：本地图标存的是相对 URL（/nav-icons/xxx），安全入口模式下需补上 API 前缀才能命中路由 */
function iconSrc(u) {
    return u && u.startsWith('/') ? API_BASE + u : u;
}

/**
 * 图标形状与主色分析：拉取图标像素（blob 同源，canvas 不被污染），
 * 依据「四角不透明度 + 不透明覆盖率」判定圆角/方角/圆形/不规则，
 * 并提取不透明区域主色（过暗时提亮）作为卡片悬停辉光。
 * 任何失败（外链无 CORS、非图片、超时）返回 null，由调用方回退通用玻璃框。
 * @returns {Promise<{shape:string, accent:string}|null>} shape=形状类 accent="r,g,b"
 */
async function analyzeIcon(url, timeoutMs = 1200) {
    try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeoutMs);
        const resp = await fetch(url, { mode: 'cors', cache: 'force-cache', signal: ctrl.signal });
        clearTimeout(timer);
        if (!resp.ok) return null;
        const blob = await resp.blob();
        if (!blob.type.startsWith('image/')) return null;
        const objUrl = URL.createObjectURL(blob);
        const img = new Image();
        await new Promise((res, rej) => { img.onload = res; img.onerror = rej; img.src = objUrl; });
        URL.revokeObjectURL(objUrl);
        const S = 48;
        const cv = document.createElement('canvas');
        cv.width = S; cv.height = S;
        const cx = cv.getContext('2d', { willReadFrequently: true });
        const sc = Math.min(S / img.naturalWidth, S / img.naturalHeight);
        const w = img.naturalWidth * sc, h = img.naturalHeight * sc;
        cx.drawImage(img, (S - w) / 2, (S - h) / 2, w, h);
        const { data } = cx.getImageData(0, 0, S, S);
        const A = (x, y) => data[(y * S + x) * 4 + 3];
        let opaque = 0, transparent = false, sr = 0, sg = 0, sb = 0;
        let minX = S, maxX = -1, minY = S, maxY = -1;
        for (let y = 0; y < S; y++) for (let x = 0; x < S; x++) {
            const a = A(x, y);
            if (a < 250) transparent = true;
            if (a > 128) {
                const i = (y * S + x) * 4; sr += data[i]; sg += data[i + 1]; sb += data[i + 2]; opaque++;
                if (x < minX) minX = x; if (x > maxX) maxX = x;
                if (y < minY) minY = y; if (y > maxY) maxY = y;
            }
        }
        if (!opaque) return null;
        // 覆盖率基于不透明包围盒（而非整张画布），图标不铺满画布时判定依然准确
        const bw = maxX - minX + 1, bh = maxY - minY + 1;
        const coverage = opaque / (bw * bh);
        // 包围盒四角平均不透明度：区分「实心方角」与「带透明圆角/圆形」
        const c = Math.max(2, Math.floor(Math.min(bw, bh) * 0.2));
        let cornerSum = 0;
        for (const [ox, oy] of [[minX, minY], [maxX - c + 1, minY], [minX, maxY - c + 1], [maxX - c + 1, maxY - c + 1]])
            for (let y = 0; y < c; y++) for (let x = 0; x < c; x++) cornerSum += A(ox + x, oy + y);
        const cornerAlpha = cornerSum / (c * c * 4);
        let shape;
        // 方角需「四角填实且整体高覆盖」；镂空字标虽四角有笔画但覆盖率低，不归方角
        if (!transparent || (cornerAlpha > 200 && coverage > 0.8)) shape = 'is-square';
        else if (coverage > 0.88) shape = 'is-rounded';               // 包围盒内高覆盖+透明角 → 圆角图标
        else if (coverage > 0.70) shape = 'is-circle';                // ≈π/4 覆盖 → 圆形图标
        else shape = 'is-irregular';                                  // 低覆盖/镂空 → 不规则，需底板托底
        // 主色提亮，保证在深色卡片上作为辉光足够醒目
        let ar = Math.round(sr / opaque), ag = Math.round(sg / opaque), ab = Math.round(sb / opaque);
        if (0.299 * ar + 0.587 * ag + 0.114 * ab < 90) {
            ar = Math.min(255, ar + 70); ag = Math.min(255, ag + 70); ab = Math.min(255, ab + 70);
        }
        return { shape, accent: `${ar},${ag},${ab}` };
    } catch (e) { return null; }
}

function isLanVisit() {
    // 探测结果优先：直接反映浏览器所在网络，不受访问链路（域名/反代/回流）干扰
    if (navProbeLan !== null) return navProbeLan;
    if (netSourceLan !== null) return netSourceLan;
    const h = location.hostname;
    return /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h);
}

/** 浏览器端探测内网链接是否可达：no-cors 只测连通不读内容，缓存穿透；失败/超时均视为不可达，返回 null 表示未配置不探测 */
function probeLanUrl(timeoutMs = 2000) {
    if (!navProbeUrl) return Promise.resolve(null);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const url = navProbeUrl + (navProbeUrl.includes('?') ? '&' : '?') + '_nxprobe=' + Date.now();
    return fetch(url, { mode: 'no-cors', cache: 'no-store', signal: ctrl.signal })
        .then(() => true, () => false)
        .finally(() => clearTimeout(timer));
}

function currentNetMode() {
    if (navSmartMode) return navSmartMode;
    return isLanVisit() ? 'lan' : 'wan';
}

/** 首页渲染：只在进入页面时拉一次数据，之后内外网切换/磁贴重绘全部走缓存 */
async function renderHome() {
    const [items, src, cfg] = await Promise.all([
        api('GET', '/api/nav/items'),
        // 服务端按连接源 IP 识别访问来源（内外网两套域名也不影响判断），失败时回退 hostname 判断
        api('GET', '/api/net/source').catch(() => null),
        api('GET', '/api/nav/settings').catch(() => ({}))
    ]);
    if (src && typeof src.lan === 'boolean') { netSourceLan = src.lan; netSourceIP = src.ip || ''; }
    navItems = items;
    navCfg = cfg || {};
    navProbeUrl = navCfg.lanProbeUrl || '';
    // 自动模式且从未探测过时先探测再渲染（结果全局缓存，后续切换/恢复自动直接复用，不再等待）
    if (!navSmartMode && navProbeUrl && navProbeLan === null) navProbeLan = await probeLanUrl();
    await renderNavView();
}

/** 导航视图渲染（数据/图标分析全走缓存）：内外网切换零请求即时生效 */
async function renderNavView() {
    const mode = currentNetMode();
    const autoLan = isLanVisit();
    // 分段按钮悬停提示：自动模式展示识别依据，手动模式提示如何恢复
    const basis = navProbeLan !== null ? '识别依据：浏览器探测 ' + navProbeUrl + (autoLan ? ' 可达' : ' 不可达')
        : (netSourceIP ? '识别依据来源 IP：' + netSourceIP : '');
    const segTitle = navSmartMode ? '已手动指定地址类型，点「自动」恢复自动识别'
        : (basis || '自动模式：按访问来源 / 内网探测结果自动选择内网或外网地址');
    // 背景图：系统内相对路径补 API 前缀（安全入口模式），外部直链原样使用；经 CSS 变量交给 ::before 渲染
    const bg = (navCfg && navCfg.bgUrl) || '';
    // 背景清晰度（磨砂模糊反向）：1=壁纸原样、0=最强磨砂，换算成模糊半径经 --nav-blur 交给 ::before；
    // 未配置/非法按默认 60%（模糊 12px，与 CSS fallback 一致）
    const clarityv = parseFloat(navCfg && navCfg.bgClarity);
    const clarity = clarityv >= 0 && clarityv <= 1 ? clarityv : NAV_BG_CLARITY_DEF / 100;
    const blurVar = bg ? `;--nav-blur:${Math.round((1 - clarity) * NAV_BG_BLUR_MAX)}px` : '';
    const bgAttr = bg ? ` style="--nav-bg:url('${esc(iconSrc(bg))}')${blurVar}"` : '';
    let html = `
      <div class="nav-page${bg ? ' has-bg' : ''}"${bgAttr}>
      <div class="toolbar">
        <div class="seg" title="${esc(segTitle)}">
          <button class="seg-btn${navSmartMode ? '' : ' active'}" onclick="switchNetMode(null)">自动</button>
          <button class="seg-btn${navSmartMode === 'lan' ? ' active' : ''}" onclick="switchNetMode('lan')">内网</button>
          <button class="seg-btn${navSmartMode === 'wan' ? ' active' : ''}" onclick="switchNetMode('wan')">外网</button>
        </div>
        <div class="spacer"></div>
        <button class="btn small" onclick="renderNavManage()">🛠 管理导航</button>
        <button class="btn primary small" onclick="navForm()">＋ 新增导航</button>
      </div>`;
    if (!navItems.length) {
        html += '<div class="panel">' + emptyState('🧭', '暂无导航条目，点击右上角「新增导航」添加。', '＋ 新增导航', 'navForm()') + '</div>';
    } else {
        const tiles = buildTiles(mode);
        const metas = await Promise.all(tiles.map(iconMetaOf));
        html += '<div class="nav-grid" id="navGrid">';
        tiles.forEach((t, i) => { html += tileHtml(t, metas[i]); });
        html += '</div>';
    }
    html += '</div>';
    $('#pageBody').innerHTML = html;
    bindNavGridEvents();
}

/** 按当前模式把启用条目换算成磁贴（内/外网地址缺失自动回退另一侧） */
function buildTiles(mode) {
    const tiles = [];
    for (const it of navItems.filter(i => i.enabled === 1)) {
        const lanFirst = mode === 'lan';
        const preferred = lanFirst ? it.lan_url : it.wan_url;
        const url = preferred || (lanFirst ? it.wan_url : it.lan_url);
        if (!url) continue;
        const fallback = !preferred;
        const kind = (preferred ? lanFirst : !lanFirst) ? '内网地址' : '外网地址';
        const tip = [it.description, (fallback ? '回退' : '') + kind + '：' + url].filter(Boolean).join('\n');
        tiles.push({ it, url, tip });
    }
    return tiles;
}

/** 图标分析（带缓存）：同一图标只在首次进页面时分析一次，模式切换/重绘零开销 */
async function iconMetaOf(t) {
    if (!t.it.icon_url) return null;
    const u = iconSrc(t.it.icon_url);
    if (!navIconMeta.has(u)) navIconMeta.set(u, await analyzeIcon(u));
    return navIconMeta.get(u);
}

/** 单个磁贴 HTML：SunPanel 风格（圆角方块图标 + 名称直接浮在背景上，无卡片容器）；
    bg_color 空=默认白底方块 / transparent=按图标原始形状展示 / #hex=自定义底板色 */
function tileHtml(t, meta) {
    const bgc = (t.it.bg_color || '').trim();
    const transparent = bgc === 'transparent';   // 透明底板：is-transparent 在 CSS 中清掉底板/投影/描边
    let shapeCls;
    if (!t.it.icon_url) shapeCls = transparent ? 'is-emoji is-transparent' : 'is-emoji';            // 无图标：emoji + 主色淡底
    else if (transparent) shapeCls = (meta ? meta.shape : 'is-auto') + ' is-transparent';          // 透明底板：按图标原始形状展示
    else shapeCls = 'is-tiled';                                                                    // 统一圆角底板（默认白 / 自定义色）
    const accent = meta ? meta.accent : '0,113,227';
    const bgVar = /^#/.test(bgc) ? `;--tile-bg:${esc(bgc)}` : '';
    const icon = t.it.icon_url
        ? `<img src="${esc(iconSrc(t.it.icon_url))}" onerror="this.replaceWith(document.createTextNode('🌍'))">`
        : '🌍';
    return `
        <div class="nav-tile" style="--tile-accent:${accent}${bgVar}" data-id="${t.it.id}" data-url="${esc(t.url)}" title="${esc(t.tip)}">
          <div class="tile-icon ${shapeCls}">${icon}</div>
          <div class="tile-name">${esc(t.it.name)}</div>
        </div>`;
}

/** 内外网切换：数据与图标分析全部来自缓存，重绘磁贴区零请求即时生效 */
window.switchNetMode = m => {
    navSmartMode = m;
    renderNavView();
    // 恢复自动且从未探测过：先用现有依据立即渲染，探测完成后判定有变化再无刷新重绘
    if (m === null && navProbeUrl && navProbeLan === null) {
        const fallbackLan = isLanVisit();
        probeLanUrl().then(r => {
            navProbeLan = r;
            if (navSmartMode === m && isLanVisit() !== fallbackLan) renderNavView();
        });
    }
};

/* ---------------- 磁贴交互：单击打开 + 右键/长按菜单（模仿 SunPanel） ---------------- */

let navCtxSuppressClick = false;   // 长按唤出菜单后拦截随后触发的 click（避免误开链接）
let navCtxMenuEl = null;           // 当前打开的右键菜单

function closeNavCtxMenu() {
    if (navCtxMenuEl) { navCtxMenuEl.remove(); navCtxMenuEl = null; }
}

/** 磁贴右键菜单：打开链接 / 编辑 / 删除；触屏用长按唤出 */
function openNavCtxMenu(x, y, tile) {
    closeNavCtxMenu();
    const menu = document.createElement('div');
    menu.className = 'ctx-menu';
    menu.innerHTML = `
        <div class="ctx-item" data-act="open">🔗 打开链接</div>
        <div class="ctx-item" data-act="edit">✏️ 编辑</div>
        <div class="ctx-item danger" data-act="del">🗑️ 删除</div>`;
    document.body.appendChild(menu);
    // 定位：贴右/下边缘时向内翻转，避免出屏
    const r = menu.getBoundingClientRect();
    menu.style.left = Math.max(8, Math.min(x, innerWidth - r.width - 8)) + 'px';
    menu.style.top = Math.max(8, Math.min(y, innerHeight - r.height - 8)) + 'px';
    const id = Number(tile.dataset.id);
    const url = tile.dataset.url;
    menu.addEventListener('mousedown', e => {
        const item = e.target.closest('.ctx-item');
        if (!item) return;
        closeNavCtxMenu();
        if (item.dataset.act === 'open') window.open(url, '_blank');
        else if (item.dataset.act === 'edit') navForm(id);
        else navDelete(id);
    });
    navCtxMenuEl = menu;
}

/** 磁贴事件委托：单击开链接、右键/触屏长按出菜单 */
function bindNavGridEvents() {
    const grid = $('#navGrid');
    if (!grid) return;
    grid.addEventListener('click', e => {
        if (navCtxSuppressClick) { navCtxSuppressClick = false; return; }
        const tile = e.target.closest('.nav-tile');
        if (tile) window.open(tile.dataset.url, '_blank');
    });
    grid.addEventListener('contextmenu', e => {
        const tile = e.target.closest('.nav-tile');
        if (!tile) return;
        e.preventDefault();
        openNavCtxMenu(e.clientX, e.clientY, tile);
    });
    // 触屏长按 ≈ 右键：按住 550ms 出菜单；期间滑动视为滚动，取消
    let pressTimer = null, pressTile = null, pressXY = [0, 0];
    grid.addEventListener('touchstart', e => {
        const tile = e.target.closest('.nav-tile');
        if (!tile || e.touches.length !== 1) return;
        pressTile = tile;
        pressXY = [e.touches[0].clientX, e.touches[0].clientY];
        pressTimer = setTimeout(() => {
            openNavCtxMenu(pressXY[0], pressXY[1], pressTile);
            navCtxSuppressClick = true;   // 长按结束后浏览器还会补一次 click，拦下
        }, 550);
    }, { passive: true });
    const cancelPress = () => { clearTimeout(pressTimer); pressTimer = null; };
    grid.addEventListener('touchmove', cancelPress, { passive: true });
    grid.addEventListener('touchend', cancelPress, { passive: true });
    grid.addEventListener('touchcancel', cancelPress, { passive: true });
}

// 点外/滚动/窗口尺寸变化/Esc 关闭右键菜单（捕获阶段，先于页面内其他点击逻辑）
document.addEventListener('mousedown', e => {
    if (navCtxMenuEl && !navCtxMenuEl.contains(e.target)) closeNavCtxMenu();
}, true);
document.addEventListener('scroll', closeNavCtxMenu, true);
window.addEventListener('resize', closeNavCtxMenu);
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeNavCtxMenu(); });

/** 导航管理视图（支持拖拽排序） */
async function renderNavManage() {
    const items = await api('GET', '/api/nav/items');
    navItems = items;   // 同步缓存：右键菜单/表单直接读缓存，不再重复拉取
    let rows = items.map(it => {
        const bgc = (it.bg_color || '').trim();
        const thumbBg = /^#/.test(bgc) ? ` style="background:${esc(bgc)}"` : '';
        return `
        <tr draggable="true" data-id="${it.id}" class="drag-row">
          <td class="no-label"><div style="display:flex;align-items:center;gap:6px">
            <span style="cursor:move" title="拖动排序">⠿</span>
            <button type="button" class="btn small icon nav-move-up" title="上移" onclick="navMove(${it.id},-1)">↑</button>
            <button type="button" class="btn small icon nav-move-down" title="下移" onclick="navMove(${it.id},1)">↓</button>
          </div></td>
          <td data-label="图标">${it.icon_url ? `<img class="nav-thumb"${thumbBg} src="${esc(iconSrc(it.icon_url))}" onerror="this.replaceWith(document.createTextNode('🌍'))">` : ''}</td>
          <td data-label="名称">${esc(it.name)}</td>
          <td class="small muted" data-label="内网">${esc(it.lan_url) || '-'}</td>
          <td class="small muted" data-label="外网">${esc(it.wan_url) || '-'}</td>
          <td data-label="状态">${it.enabled === 1 ? badge('启用', 'ok') : badge('停用', 'gray')}</td>
          <td class="no-label card-ops">
            <button class="btn small" onclick="navForm(${it.id})">编辑</button>
            <button class="btn small danger" onclick="navDelete(${it.id})">删除</button>
          </td>
        </tr>`;
    }).join('');
    $('#pageBody').innerHTML = `
      <div class="toolbar">
        <button class="btn small" onclick="renderHome()">← 返回卡片</button>
        <button class="btn small" onclick="navProbeForm()">🔌 内网探测</button>
        <button class="btn small" onclick="navBgForm()">🌄 背景设置</button>
        <button class="btn small" onclick="navImageManage()">🖼 图片管理</button>
        <div class="spacer"></div>
        <span class="muted small">拖动行或点 ↑ ↓ 调整顺序，自动保存</span>
        <button class="btn primary small" onclick="navForm()">＋ 新增导航</button>
      </div>
      <div class="panel"><div class="table-scroll cards-wrap"><table class="cards" style="min-width:960px">
        <thead><tr>
            <th style="width: 110px">排序</th>
            <th style="width: 100px">图标</th>
            <th style="width: 200px">名称</th>
            <th>内网地址</th>
            <th>外网地址</th>
            <th style="width: 100px">状态</th>
            <th style="width: 160px">操作</th>
        </tr></thead>
        <tbody id="navTbody">${rows}</tbody>
      </table></div></div>`;
    bindDragSort();
}
window.renderNavManage = renderNavManage;

/** 保存当前行顺序（拖拽松手与 ↑↓ 按钮共用） */
async function saveNavOrder() {
    const tbody = $('#navTbody');
    if (!tbody) return;
    const ids = [...tbody.querySelectorAll('.drag-row')].map(r => Number(r.dataset.id));
    try {
        await api('PUT', '/api/nav/reorder', { ids });
        toast('排序已保存');
    } catch (e) { toast(e.message, 'err'); }
}

/** 首行禁用上移、末行禁用下移（行被移动/拖拽后需重刷） */
function paintNavMoveBtns() {
    const tbody = $('#navTbody');
    if (!tbody) return;
    const rows = [...tbody.querySelectorAll('.drag-row')];
    rows.forEach((r, i) => {
        const up = r.querySelector('.nav-move-up'), dn = r.querySelector('.nav-move-down');
        if (up) up.disabled = i === 0;
        if (dn) dn.disabled = i === rows.length - 1;
    });
}

/** 连点合并：触屏上连续点 ↑↓ 很常见，逐个发 PUT 会在并发返回乱序时把服务端顺序
    写回成中间态；400ms 内的连续点击只保存最后一次，拖拽松手仍即时保存 */
let navSaveTimer = null;
function scheduleSaveNavOrder() {
    clearTimeout(navSaveTimer);
    navSaveTimer = setTimeout(saveNavOrder, 400);
}

/** ↑↓ 按钮排序：触屏不支持 HTML5 拖拽时的替代操作，交换位置后合并保存 */
window.navMove = (id, dir) => {
    const tbody = $('#navTbody');
    if (!tbody) return;
    const row = tbody.querySelector(`.drag-row[data-id="${id}"]`);
    if (!row) return;
    const sib = dir < 0 ? row.previousElementSibling : row.nextElementSibling;
    if (!sib) return;
    tbody.insertBefore(row, dir < 0 ? sib : sib.nextSibling);
    paintNavMoveBtns();
    scheduleSaveNavOrder();
};

/** HTML5 拖拽排序（桌面鼠标操作；触屏用上方 ↑↓ 按钮） */
function bindDragSort() {
    const tbody = $('#navTbody');
    let dragRow = null;
    tbody.querySelectorAll('.drag-row').forEach(row => {
        row.addEventListener('dragstart', () => { dragRow = row; row.style.opacity = .4; });
        row.addEventListener('dragend', () => { row.style.opacity = 1; paintNavMoveBtns(); });
        row.addEventListener('dragover', e => {
            e.preventDefault();
            if (row !== dragRow) tbody.insertBefore(dragRow, row);
        });
        row.addEventListener('drop', saveNavOrder);
    });
    paintNavMoveBtns();
}

/** 内网探测链接设置：浏览器探测该固定地址（如路由器）可达时判定当前处于内网 */
window.navProbeForm = async () => {
    let cfg = {};
    try { cfg = await api('GET', '/api/nav/settings'); } catch (e) { /* ignore */ }
    modal('内网探测设置', `
      <form id="navProbeFormEl" class="form-grid">
        <div class="field full"><label>内网探测链接（留空关闭）</label>
          <input name="lanProbeUrl" placeholder="如 http://192.168.1.1（路由器管理地址）" value="${esc(cfg.lanProbeUrl || '')}">
          <div class="small muted">配置后首页自动识别将优先在浏览器探测该地址：可达=当前处于内网，导航使用内网地址；不可达=使用外网地址。
            适合始终经互联网域名/反代访问的场景（此时服务端看到的源 IP 都是内网代理，无法判断真实位置）。
            建议：① 填内网特有地址（路由器、NAS 等），其他局域网同样存在 192.168.1.1 时可能误判为内网；
            ② 面板经 HTTPS 访问时浏览器会拦截 http:// 探测链接（混合内容），请改填内网 https 地址或经 http 访问面板。</div>
        </div>
        <div class="form-foot full">
          <button type="button" class="btn" onclick="closeModal()">取消</button>
          <button class="btn primary">保存</button>
        </div>
      </form>`);
    $('#navProbeFormEl').addEventListener('submit', submitBusy(async e => {
        const body = { lanProbeUrl: new FormData(e.target).get('lanProbeUrl').trim() };
        try {
            await api('PUT', '/api/nav/settings', body);
            closeModal(); toast('已保存，返回首页后生效');
        } catch (err) { toast(err.message, 'err'); }
    }));
};

/** 导航背景设置：系统内路径（/images/xx、/nav-icons/xx）或外部 http(s) 图片直链；背景清晰度（磨砂模糊度）可调 */
window.navBgForm = async () => {
    let cfg = {};
    try { cfg = await api('GET', '/api/nav/settings'); } catch (e) { /* ignore */ }
    // 背景清晰度与磨砂模糊互为反向：滑杆越大壁纸越清晰、越小模糊越强；存储 bgClarity 为 0~1 清晰度。
    // 空=默认 60%（模糊 12px），滑杆停在默认值上仅作示意；拖动后转为自定义值
    const savedClarity = parseFloat(cfg.bgClarity);
    const hasClarity = savedClarity >= 0 && savedClarity <= 1;
    let clarityValue = hasClarity ? savedClarity.toFixed(2) : '';
    // 清晰度 0~1 -> 百分比（0~100）
    const pct = v => Math.round(parseFloat(v) * 100);
    const paintClarity = () => {
        $('#navClarityRange').value = clarityValue === '' ? NAV_BG_CLARITY_DEF : pct(clarityValue);
        $('#navClarityVal').textContent = clarityValue === '' ? '默认' : pct(clarityValue) + '%';
    };
    modal('导航背景设置', `
      <form id="navBgFormEl" class="form-grid">
        <div class="field full"><label>背景图地址（留空关闭）</label>
          <div style="display:flex;gap:8px;align-items:center">
            <input name="bgUrl" id="navBgUrl" placeholder="系统内：/images/bg.png 或 /nav-icons/xxx.png；外链：https://..." value="${esc(cfg.bgUrl || '')}" style="flex:1">
            <button type="button" class="btn small" onclick="navImageManage(navBgPick)">从图库选择</button>
          </div>
          <div class="small muted">系统内地址两种来源：①「图片管理」中上传的图片（/nav-icons/xxx.png）；② 自行放入程序 data/images 目录的文件，以 /images/bg.png 引用。
            外部地址为任意 http(s) 图片直链。背景铺满导航首页，仅影响首页观感；留空则恢复当前主题的默认底。</div>
        </div>
        <div class="field full"><label>背景清晰度 <span class="muted small">（磨砂玻璃效果：越大壁纸越清晰，越小背景越模糊）</span></label>
          <div style="display:flex;gap:10px;align-items:center">
            <input type="range" id="navClarityRange" min="0" max="100" value="${hasClarity ? pct(savedClarity) : NAV_BG_CLARITY_DEF}" style="flex:1">
            <span class="small" id="navClarityVal" style="min-width:70px;text-align:right"></span>
            <button type="button" class="btn small" id="navClarityAuto">默认</button>
          </div>
          <div class="small muted">点「默认」恢复 60%（轻度磨砂）。仅设置了背景图时生效。</div>
        </div>
        <div class="form-foot full">
          <button type="button" class="btn" onclick="closeModal()">取消</button>
          <button class="btn primary">保存</button>
        </div>
      </form>`);
    $('#navClarityRange').addEventListener('input', () => {
        clarityValue = (Number($('#navClarityRange').value) / 100).toFixed(2);
        paintClarity();
    });
    $('#navClarityAuto').addEventListener('click', () => { clarityValue = ''; paintClarity(); });
    paintClarity();
    $('#navBgFormEl').addEventListener('submit', submitBusy(async e => {
        const body = { bgUrl: new FormData(e.target).get('bgUrl').trim(), bgClarity: clarityValue };
        try {
            await api('PUT', '/api/nav/settings', body);
            closeModal(); toast('已保存'); renderHome();
        } catch (err) { toast(err.message, 'err'); }
    }));
};

/** 图库选择回调：把选中图片路径回填到背景地址输入框（此时图片库弹窗已关闭回落到背景表单） */
window.navBgPick = url => { const el = $('#navBgUrl'); if (el) el.value = url; };

/** 复制文本到剪贴板：优先 navigator.clipboard，非 HTTPS 环境回退 textarea 方案 */
window.copyText = async t => {
    try {
        await navigator.clipboard.writeText(t);
    } catch (e) {
        const ta = document.createElement('textarea');
        ta.value = t;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
    }
    toast('已复制：' + t);
};

/** 字节数 -> 人类可读（≥1MB 显示一位小数 MB，否则取整 KB）；独立命名避免与 docker.js 的全局 fmtBytes 冲突 */
const fmtImgSize = b => b >= 1048576 ? (b / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(b / 1024)) + ' KB';

let imgPickCb = null;   // 图片库选择回调（背景设置选图模式）；null=纯管理模式

/** 图片管理：导航菜单上传的本地图片清单，支持预览/复制路径/删除/继续上传；传 onPick 进入选图模式 */
window.navImageManage = async (onPick) => {
    imgPickCb = onPick || null;
    const data = await api('GET', '/api/nav/images');
    const imgs = data.images || [];
    const cells = imgs.map(im => `
      <div class="img-cell">
        <img class="img-thumb" src="${esc(iconSrc(im.url))}" title="点击预览" onclick="navImagePreview(${jsq(im.url)})">
        <div class="img-path small muted" title="${esc(im.url)}">${esc(im.url)}</div>
        <div class="small muted">${fmtImgSize(im.size)}${im.refs && im.refs.length ? ' · 被引用：' + esc(im.refs.join('、')) : ''}</div>
        <div class="img-ops">
          ${imgPickCb ? `<button class="btn small primary" onclick="navImagePick(${jsq(im.url)})">选用</button>` : ''}
          <button class="btn small" onclick="copyText(${jsq(im.url)})">复制路径</button>
          <button class="btn small danger" onclick="navImageDelete(${jsq(im.url)})">删除</button>
        </div>
      </div>`).join('');
    modal('图片管理', `
      <div class="toolbar">
        <button class="btn small primary" id="imgUploadBtn">⬆ 上传图片</button>
        <input type="file" id="imgUploadFile" accept="image/png,image/jpeg,image/gif,image/webp,image/svg+xml,image/x-icon" hidden>
        <div class="spacer"></div>
        <span class="muted small">共 ${imgs.length} 张图片${imgPickCb ? ' · 点「选用」作为背景图' : ' · 可用于导航图标与背景图'}</span>
      </div>
      ${imgs.length ? `<div class="img-grid">${cells}</div>`
        : '<p class="muted">暂无上传图片，点左上「上传图片」添加；上传后可用于导航图标与背景图。</p>'}`, 'wide');
    $('#imgUploadBtn').addEventListener('click', () => $('#imgUploadFile').click());
    $('#imgUploadFile').addEventListener('change', async e => {
        const file = e.target.files[0];
        e.target.value = '';   // 清空以允许重复选择同一文件
        if (!file) return;
        try {
            const fd = new FormData();
            fd.append('file', file);
            const resp = await fetch(API_BASE + '/api/nav/icons', { method: 'POST', headers: { 'X-Token': TOKEN }, body: fd });
            const d = await resp.json().catch(() => ({}));
            if (!d.ok) throw new Error(d.error || ('上传失败 ' + resp.status));
            toast('上传成功：' + d.data.url);
            navImageManage(imgPickCb);
        } catch (err) { toast(err.message, 'err'); }
    });
};

/** 图库选图：关闭图片库弹窗并把路径交还调用方（如背景表单回填） */
window.navImagePick = url => {
    const cb = imgPickCb;
    imgPickCb = null;
    closeModal();
    if (cb) cb(url);
};

/** 图片预览：叠层弹窗展示原图，可顺手复制路径 */
window.navImagePreview = url => {
    modal('图片预览', `
      <div class="img-preview-wrap"><img src="${esc(iconSrc(url))}" alt=""></div>
      <div class="form-foot full" style="margin-top:10px">
        <button type="button" class="btn" onclick="copyText(${jsq(url)})">复制路径</button>
        <button type="button" class="btn" onclick="closeModal()">关闭</button>
      </div>`);
};

/** 删除图片：被导航/背景引用时后端会拒绝并给出提示，此处仅做确认 */
window.navImageDelete = async url => {
    if (!(await confirmBox({
        title: '删除图片',
        message: `确定删除该图片？\n${url}\n\n若仍被导航图标或背景引用将无法删除。`,
        confirmText: '删除', danger: true
    }))) return;
    try {
        await api('DELETE', '/api/nav/images/' + encodeURIComponent(url.substring('/nav-icons/'.length)));
        toast('已删除');
        navImageManage(imgPickCb);
    } catch (e) { toast(e.message, 'err'); }
};

/** 导航新增/编辑表单 */
window.navForm = async (id) => {
    // 优先读缓存（进入首页/管理视图时已拉取），缓存未命中再拉一次
    let it = id ? navItems.find(x => x.id === id) : null;
    if (id && !it) it = await api('GET', '/api/nav/items').then(list => list.find(x => x.id === id));
    it = it || {};
    const bgc = (it.bg_color || '').trim();
    // 图标底板色板：首项=默认白底，透明=按图标原始形状展示，其余为预设色，末项取色器自定义
    const SWATCHES = ['', 'transparent', '#ffffff', '#f2f4f8', '#2b3644', '#3478f6', '#48cfcb', '#30d158', '#ff9500', '#bf5af2'];
    const swatchTitle = v => v === '' ? '默认（白色圆角方块）' : v === 'transparent' ? '透明（图标原样展示）' : v;
    modal(id ? '编辑导航' : '新增导航', `
      <form id="navFormEl" class="form-grid">
        <div class="field"><label>网站名称 <b>*</b></label><input name="name" required value="${esc(it.name || '')}"></div>
        <div class="field full"><label>图标（可选）</label>
          <div class="icon-picker">
            <div class="icon-preview" id="navIconPreview">🌍</div>
            <div class="icon-picker-body">
              <input name="icon_url" id="navIconUrl" value="${esc(it.icon_url || '')}" placeholder="上传本地图标或填写外部 URL">
              <div class="icon-picker-btns">
                <button type="button" class="btn small" id="navIconUploadBtn">上传图标</button>
                <button type="button" class="btn small danger" id="navIconClearBtn">移除</button>
              </div>
            </div>
            <input type="file" id="navIconFile" accept="image/png,image/jpeg,image/gif,image/webp,image/svg+xml,image/x-icon" hidden>
          </div>
        </div>
        <div class="field full"><label>图标背景色</label>
          <input type="hidden" name="bg_color" id="navBgColorVal" value="${esc(bgc)}">
          <div class="bg-pick" id="navBgPick">
            ${SWATCHES.map(v => `<button type="button" class="bg-swatch${v === 'transparent' ? ' sw-trans' : v ? '' : ' sw-default'}" data-v="${v}" style="${v && v !== 'transparent' ? '--sw:' + esc(v) : ''}" title="${swatchTitle(v)}"></button>`).join('')}
            <label class="bg-swatch sw-custom" title="自定义颜色"><input type="color" id="navBgColorPick" value="#4a90d9"></label>
          </div>
          <div style="display:none;gap:10px;align-items:center;margin-top:8px" id="navBgAlphaRow">
            <label class="small muted">不透明度</label>
            <input type="range" id="navBgAlpha" min="0" max="100" value="100" style="flex:1;min-width:150px">
            <span class="small" id="navBgAlphaVal" style="min-width:42px;text-align:right">100%</span>
          </div>
          <div class="small muted">图标底板颜色：默认白色圆角方块；「透明」按图标原始形状展示；自定义颜色可拖动滑杆调节不透明度。</div>
        </div>
        <div class="field full"><label>描述文字</label><input name="description" value="${esc(it.description || '')}"></div>
        <div class="field full"><label>内网访问地址 <span class="muted small">（与外网地址至少填一项）</span></label><input name="lan_url" placeholder="http://192.168.1.10:8080" value="${esc(it.lan_url || '')}"></div>
        <div class="field full"><label>外网访问地址 <span class="muted small">（与内网地址至少填一项）</span></label><input name="wan_url" placeholder="https://nas.example.com" value="${esc(it.wan_url || '')}"></div>
        <div class="field"><label>排序权重</label><input name="weight" type="number" value="${it.weight ?? 0}"></div>
        <div class="field"><label>是否启用</label><select name="enabled"><option value="true" ${it.enabled !== 0 ? 'selected' : ''}>启用</option><option value="false" ${it.enabled === 0 ? 'selected' : ''}>停用</option></select></div>
        <div class="form-foot full">
          <button type="button" class="btn" onclick="closeModal()">取消</button>
          <button class="btn primary">保存</button>
        </div>
      </form>`);
    // 图标选择区：预览随输入联动，上传成功后回填相对路径到 icon_url
    const iconInput = $('#navIconUrl');
    const iconPreview = $('#navIconPreview');
    const syncIconPreview = () => {
        const v = iconInput.value.trim();
        iconPreview.innerHTML = v
            ? `<img src="${esc(iconSrc(v))}" onerror="this.replaceWith(document.createTextNode('🌍'))">`
            : '🌍';
    };
    syncIconPreview();
    iconInput.addEventListener('input', syncIconPreview);
    // 图标背景色：色板点选 / 取色器联动，同步高亮、不透明度滑杆与预览底色
    const bgVal = $('#navBgColorVal');
    const bgPick = $('#navBgPick');
    const colorPick = $('#navBgColorPick');
    const alphaRow = $('#navBgAlphaRow');
    const alphaRange = $('#navBgAlpha');
    const alphaVal = $('#navBgAlphaVal');
    // 拆分 hex 颜色：3/6 位视为不透明，8 位尾两位为不透明度；非法返回 null
    const splitHex = v => {
        if (!/^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(v)) return null;
        let h = v.slice(1);
        if (h.length === 3) h = h.split('').map(x => x + x).join('');
        return { rgb: '#' + h.slice(0, 6), alpha: h.length === 8 ? parseInt(h.slice(6), 16) / 255 : 1 };
    };
    // 合成存储值：完全不透明存 6 位，带透明度存 8 位（alpha 两位 hex）
    const joinHex = (rgb, alpha) => {
        const a = Math.round(Math.min(1, Math.max(0, alpha)) * 255);
        return a >= 255 ? rgb : rgb + a.toString(16).padStart(2, '0');
    };
    const syncBgPick = () => {
        const v = bgVal.value.trim();
        bgPick.querySelectorAll('.bg-swatch').forEach(b => b.classList.toggle('active', (b.dataset.v || '') === v));
        const parts = splitHex(v);
        if (parts) colorPick.value = parts.rgb;
        // 不透明度滑杆仅自定义色（# 开头）时出现：默认/透明/预设色板项不参与
        alphaRow.style.display = parts ? 'flex' : 'none';
        if (parts) {
            alphaRange.value = Math.round(parts.alpha * 100);
            alphaVal.textContent = alphaRange.value + '%';
        }
        // 预览底色与磁贴一致：自定义色原样（含 8 位 hex 透明度）；透明露出透明底；默认项跟随当前主题底板色
        iconPreview.style.background = parts ? v : (v === 'transparent' ? 'transparent' : 'var(--tile-default-bg)');
    };
    bgPick.addEventListener('click', e => {
        const b = e.target.closest('.bg-swatch');
        if (!b || b.classList.contains('sw-custom')) return;   // 自定义色由 color input 的 input 事件接管
        bgVal.value = b.dataset.v;
        syncBgPick();
    });
    colorPick.addEventListener('input', () => {
        // 选新颜色保留当前不透明度
        const cur = splitHex(bgVal.value.trim());
        bgVal.value = joinHex(colorPick.value, cur ? cur.alpha : 1);
        syncBgPick();
    });
    alphaRange.addEventListener('input', () => {
        const cur = splitHex(bgVal.value.trim()) || { rgb: colorPick.value, alpha: 1 };
        bgVal.value = joinHex(cur.rgb, alphaRange.value / 100);
        syncBgPick();
    });
    syncBgPick();
    $('#navIconUploadBtn').addEventListener('click', () => $('#navIconFile').click());
    $('#navIconClearBtn').addEventListener('click', () => { iconInput.value = ''; syncIconPreview(); });
    $('#navIconFile').addEventListener('change', async e => {
        const file = e.target.files[0];
        e.target.value = '';   // 清空以允许重复选择同一文件
        if (!file) return;
        try {
            const fd = new FormData();
            fd.append('file', file);
            const resp = await fetch(API_BASE + '/api/nav/icons', { method: 'POST', headers: { 'X-Token': TOKEN }, body: fd });
            const data = await resp.json().catch(() => ({}));
            if (!data.ok) throw new Error(data.error || ('上传失败 ' + resp.status));
            iconInput.value = data.data.url;
            syncIconPreview();
            toast('图标已上传');
        } catch (err) { toast(err.message, 'err'); }
    });
    $('#navFormEl').addEventListener('submit', submitBusy(async e => {
        const f = new FormData(e.target);
        const body = {
            name: f.get('name').trim(), icon_url: f.get('icon_url').trim(), description: f.get('description').trim(),
            lan_url: f.get('lan_url').trim(), wan_url: f.get('wan_url').trim(),
            bg_color: (f.get('bg_color') || '').trim(),
            weight: Number(f.get('weight') || 0), enabled: f.get('enabled') === 'true'
        };
        if (!body.lan_url && !body.wan_url) { toast('内网地址与外网地址至少填写一个', 'err'); return; }
        try {
            if (id) await api('PUT', '/api/nav/items/' + id, body);
            else await api('POST', '/api/nav/items', body);
            closeModal(); toast('保存成功'); renderHome();
        } catch (err) { toast(err.message, 'err'); }
    }));
};

window.navDelete = async id => {
    if (!(await confirmBox({ title: '删除导航条目', message: '确定删除该导航条目？', confirmText: '删除', danger: true }))) return;
    try { await api('DELETE', '/api/nav/items/' + id); toast('已删除'); renderHome(); }
    catch (e) { toast(e.message, 'err'); }
};
