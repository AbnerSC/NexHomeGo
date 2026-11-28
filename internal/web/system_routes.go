package web

import (
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"NexHomeGo/internal/auth"
	"NexHomeGo/internal/core"
)

// 系统级 REST 接口：登录鉴权、全局日志分页、系统信息/资源监控、访问与安全设置、
// 配置备份、统一仪表盘、网络测速、访问来源识别。路径、方法、响应结构逐一复刻 Java SystemRoutes，
// 保证前端零改动。内存相关读数按决策①改用 Go runtime + /proc。

// bootTime 进程启动时刻，用于 uptimeSec。
var bootTime = time.Now()

// ---------- 测速负载块（1MB 随机数据，只读复用） ----------

var speedBlock = func() []byte {
	b := make([]byte, 1<<20)
	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))
	rnd.Read(b)
	return b
}()

const (
	speedTestDefaultMs = int64(10_000)
	speedDownMaxMs     = int64(60_000)
	speedDownMaxBytes  = int64(16) << 30
	speedDownMaxFixed  = int64(32) << 20
	speedUpMaxMs       = int64(60_000)
	speedLogWindowSec  = 120
)

var pingBody = []byte{'P'}

// RegisterSystemRoutes 注册系统级路由（由主程序在 Web 启动前调用）。
func RegisterSystemRoutes() {
	registerAuthRoutes()
	registerSystemRoutes()
	registerSpeedTestRoutes()
}

// ---------- 鉴权 ----------

func registerAuthRoutes() {
	Route("POST", "/api/auth/login", func(c *Ctx) error {
		b := c.Body()
		password := core.BodyStr(b, "password")
		if strings.TrimSpace(password) == "" {
			return core.NewBadRequest("密码不能为空")
		}
		// 平台标识：请求体 platform 优先，其次请求头 X-Platform；缺省为 pc（本机/浏览器面板）。
		// 会话按平台隔离、各自单点：同平台新登录注销该平台旧会话，pc 与 android 可同时在线。
		rawPlatform := core.BodyStr(b, "platform")
		if strings.TrimSpace(rawPlatform) == "" {
			rawPlatform = c.Header("X-Platform")
		}
		platform, err := auth.NormalizePlatform(rawPlatform)
		if err != nil {
			return err
		}
		// 失败计数与锁定的键：直连时只认 TCP 对端地址（c.PeerIP）；
		// 面板挂在可信反代/CDN 后时改用「对端+真实客户端地址」（详见 loginLockKey）。
		// peer 另行参与绝对桶计数（键=TCP 对端，不可伪造）：细分键含转发头、可被逐次
		// 伪造换键，绝对桶保证单一对端的失败总次数仍有硬上限（详见 auth.Login）。
		peer := c.PeerIP()
		ip := loginLockKey(c)
		if remain := auth.LockRemainingMs(ip, peer); remain > 0 {
			minutes := (remain + 59_999) / 60_000
			c.Fail(http.StatusTooManyRequests, fmt.Sprintf("尝试过于频繁，已临时锁定，请约 %d 分钟后再试", minutes))
			return nil
		}
		token, err := auth.Login(password, ip, peer, platform)
		if err != nil {
			return err
		}
		if token == "" {
			c.Fail(http.StatusUnauthorized, "密码错误")
			return nil
		}
		c.Ok(core.NewRow().Set("token", token).Set("platform", platform))
		return nil
	})

	Route("GET", "/api/auth/check", func(c *Ctx) error {
		token := c.Header("X-Token")
		if token == "" {
			token = c.Query("token")
		}
		// 一次加锁同时完成有效性判定与平台归属读取：若分两次查询，两次临界区之间
		// 被同平台新登录顶替或 token 刚好过期时，会出现 loggedIn=true 却不带 platform 的矛盾响应。
		if platform, ok := auth.SessionPlatform(token); ok {
			c.Ok(core.NewRow().Set("loggedIn", true).Set("platform", platform))
			return nil
		}
		// 接口令牌（Access-Token）：本端点免登录，且是令牌的唯一探测入口，响应直接返回布尔值，
		// 无条件限速即构成在线爆破预言机。计数键采用双桶（详见 auth.RecordAccessTokenFailure）：
		//   - 绝对桶：TCP 对端地址，不可伪造，任何来源的失败硬上限；
		//   - 细分桶：仅当对端是「显式可信代理」时按真实客户端细分，避免代理后一人爆破误锁全员。
		// 不进细分桶的情况：直连请求，或 auto 策略下仅因对端是私网而被当成可信代理——
		// 那种场景可自带伪造转发头逐次换键绕过计数（与 loginLockKey 的注意事项一致）。
		at := c.Header("Access-Token")
		if at == "" {
			c.Ok(core.NewRow().Set("loggedIn", false))
			return nil
		}
		ip := c.PeerIP()
		clientKey := ""
		if core.TrustForwardedFromExplicit(ip, core.TrustProxyMode()) {
			if ci := c.ClientIP(); ci != ip {
				clientKey = ci
			}
		}
		if remain := auth.AccessTokenLockRemainingMs(ip, clientKey); remain > 0 {
			minutes := (remain + 59_999) / 60_000
			c.Fail(http.StatusTooManyRequests, fmt.Sprintf("接口令牌校验失败次数过多，已临时锁定，请约 %d 分钟后再试", minutes))
			return nil
		}
		if auth.CheckAccessToken(at) {
			auth.ResetAccessTokenFailures(ip, clientKey)
			c.Ok(core.NewRow().Set("loggedIn", true))
			return nil
		}
		auth.RecordAccessTokenFailure(ip, clientKey)
		c.Ok(core.NewRow().Set("loggedIn", false))
		return nil
	})

	Route("POST", "/api/auth/logout", func(c *Ctx) error {
		auth.Logout(c.Header("X-Token"))
		c.Ok("已退出")
		return nil
	})

	Route("POST", "/api/auth/change-password", func(c *Ctx) error {
		b := c.Body()
		oldPwd := core.BodyStr(b, "old_password")
		newPwd := core.BodyStr(b, "new_password")
		if len(newPwd) < 12 {
			return core.NewBadRequest("新密码长度至少 12 位")
		}
		ok, err := auth.ChangePassword(oldPwd, newPwd)
		if err != nil {
			return err
		}
		if !ok {
			c.Fail(http.StatusBadRequest, "原密码不正确")
			return nil
		}
		c.Ok("密码已修改，请重新登录")
		return nil
	})

	Route("GET", "/api/auth/security", func(c *Ctx) error {
		maxFails, _ := auth.GetMaxFails()
		lockMinutes, _ := auth.GetLockMinutes()
		c.Ok(core.NewRow().Set("maxFails", maxFails).Set("lockMinutes", lockMinutes))
		return nil
	})

	Route("PUT", "/api/auth/security", func(c *Ctx) error {
		b := c.Body()
		if err := auth.SetSecurity(core.BodyNum(b, "maxFails", 3), core.BodyNum(b, "lockMinutes", 30)); err != nil {
			return err
		}
		mf, _ := auth.GetMaxFails()
		lm, _ := auth.GetLockMinutes()
		core.LogInfo(core.LogAuth, fmt.Sprintf("登录安全参数已更新：最大失败 %d 次，锁定 %d 分钟", mf, lm))
		c.Ok("已保存登录安全设置")
		return nil
	})
}

// loginLockKey 登录失败计数的锁定键。
// 直连场景只认 TCP 对端地址：转发头由客户端自报，若直接拿来做键，
// 攻击者每次换一个伪造 IP 即可无限制爆破。
// 面板部署在反向代理/CDN 后面时，所有请求的对端都是同一个代理地址，
// 若仍以对端为唯一键，任意匿名者只要猜错若干次（默认 3 次）就能把
// 全体用户（含管理员）一起锁在门外 30 分钟（已实测可复现）。
// 因此当且仅当对端属于「显式可信代理」（security.trustedProxies 命中或策略 always）时，
// 改用「对端 | 真实客户端地址」，让锁定只影响发起爆破的那一个客户端。
// 不采用 auto 策略的回环/私网判定：内网或本机直连者自带伪造 X-Forwarded-For 即可
// 逐次换键绕过细分桶（已实测可完全绕过登录锁定）——该场景的爆破兜底由 auth 的
// 绝对桶（键=TCP 对端）承担，转发头只用于细分、不作为信任依据。
// 前提：前置代理需覆盖/追写 X-Forwarded-For，而不是原样透传客户端自报值。
func loginLockKey(c *Ctx) string {
	peer := c.PeerIP()
	if !core.TrustForwardedFromExplicit(peer, core.TrustProxyMode()) {
		return peer
	}
	client := c.ClientIP()
	if client == "" || client == peer || client == "unknown" {
		return peer
	}
	return peer + "|" + client
}

// ---------- 系统信息 / 日志 / 设置 / 备份 / 仪表盘 / 来源 ----------

func registerSystemRoutes() {
	// 全局日志（分页 + 模块/级别过滤 + 内容搜索）
	Route("GET", "/api/logs", func(c *Ctx) error {
		page := parseIntDefault(c.Query("page"))
		size := parseIntDefault(c.Query("size"))
		if size == 0 {
			size = 50
		}
		r, err := core.LogPage(page, size, c.Query("module"), c.Query("level"), c.Query("q"))
		if err != nil {
			return err
		}
		c.Ok(r)
		return nil
	})

	// 系统信息：内存读数改用 Go runtime（usedMemoryMB=进程 RSS，maxMemoryMB=容器上限/物理内存）
	Route("GET", "/api/system/info", func(c *Ctx) error {
		usedMB, maxMB := processMemoryMB()
		info := core.NewRow()
		info.Set("name", "NexHome 联枢")
		info.Set("version", core.Version)
		info.Set("runtimeVersion", "go"+strings.TrimPrefix(runtime.Version(), "go"))
		info.Set("os", OSDisplay())
		info.Set("port", HTTPPort())
		info.Set("httpsEnabled", HTTPSActive())
		info.Set("uptimeSec", int64(time.Since(bootTime).Seconds()))
		info.Set("usedMemoryMB", usedMB)
		info.Set("maxMemoryMB", maxMB)
		c.Ok(info)
		return nil
	})

	// 系统资源监控（CPU / 物理内存 / 虚拟内存，供顶栏实时展示）
	Route("GET", "/api/system/metrics", func(c *Ctx) error {
		cores, cpu, memTotal, memUsed, swapTotal, swapUsed := memMetrics()
		m := core.NewRow()
		m.Set("cores", cores)
		m.Set("cpuLoad", cpu)
		m.Set("memTotalMB", memTotal)
		m.Set("memUsedMB", memUsed)
		m.Set("swapTotalMB", swapTotal)
		m.Set("swapUsedMB", swapUsed)
		c.Ok(m)
		return nil
	})

	// 访问与安全设置（保存后进程内重启生效）
	Route("GET", "/api/system/web-settings", func(c *Ctx) error {
		v, err := AccessConfigApiView()
		if err != nil {
			return err
		}
		c.Ok(v)
		return nil
	})
	Route("PUT", "/api/system/web-settings", func(c *Ctx) error {
		if _, err := ApplyAccessConfig(c.Body()); err != nil {
			return err
		}
		core.LogInfo(core.LogSys, "访问配置已更新，服务即将重启应用新配置")
		ScheduleRestart(1)
		c.Ok("已保存，服务正在以新配置重启")
		return nil
	})

	// 接口访问令牌：Header 中携带 Access-Token 即可调用全部接口（权限等同已登录用户）。
	// 保存后立即生效，不需要重启 Web 服务；留空表示停用。
	Route("GET", "/api/system/access-token", func(c *Ctx) error {
		token, err := auth.GetAccessToken()
		if err != nil {
			return err
		}
		c.Ok(core.NewRow().Set("token", token).Set("maxLength", auth.MaxAccessTokenLen).Set("minLength", auth.MinAccessTokenLen))
		return nil
	})
	Route("PUT", "/api/system/access-token", func(c *Ctx) error {
		token := strings.TrimSpace(core.BodyStr(c.Body(), "token"))
		if err := auth.SetAccessToken(token); err != nil {
			return err
		}
		if token == "" {
			core.LogInfo(core.LogAuth, "接口访问令牌已停用")
			c.Ok("接口访问令牌已停用")
			return nil
		}
		// 日志只记录长度，不落令牌明文
		core.LogInfo(core.LogAuth, fmt.Sprintf("接口访问令牌已更新（%d 位）", len(token)))
		c.Ok("接口访问令牌已保存，立即生效")
		return nil
	})

	// 配置备份：VACUUM INTO 一致性快照后下载。
	// 决策⑤：快照必须落在 data 目录内（data/tmp），不得使用系统临时目录；下载后即删并限制残留。
	Route("GET", "/api/system/backup", func(c *Ctx) error {
		stamp := time.Now().Format("20060102-150405")
		tmpDir := filepath.Join(core.DataDir(), "tmp")
		if err := os.MkdirAll(tmpDir, 0o755); err != nil {
			return err
		}
		tmp := filepath.Join(tmpDir, "nexhome-backup-"+stamp+"-"+strconv.Itoa(int(time.Now().UnixNano()))+".db")
		_ = os.Remove(tmp) // VACUUM INTO 要求目标不存在
		target := filepath.ToSlash(tmp)
		if err := core.BackupTo(target); err != nil {
			return err
		}
		defer func() { _ = os.Remove(tmp) }()
		name := "nexhome-" + stamp + ".db"
		if err := c.File(tmp, name); err != nil {
			return err
		}
		core.LogInfo(core.LogSys, "配置备份已导出: "+name)
		return nil
	})

	// 统一状态仪表盘（聚合各模块关键状态；Docker / 反向代理等板块由模块注入 Provider 提供，见 dashboard.go）
	Route("GET", "/api/dashboard", func(c *Ctx) error {
		c.Ok(DashboardSummary())
		return nil
	})

	// 访问来源识别（首页导航内外网智能切换依据）
	Route("GET", "/api/net/source", func(c *Ctx) error {
		ip := c.ClientIP()
		c.Ok(core.NewRow().Set("lan", IsPrivateSource(ip)).Set("ip", ip))
		return nil
	})
}

// ---------- 网络测速 ----------

func registerSpeedTestRoutes() {
	Route("GET", "/api/system/speedtest/ping", func(c *Ctx) error {
		c.Raw(http.StatusOK, pingBody, "application/octet-stream")
		return nil
	})

	Route("GET", "/api/system/speedtest/down", func(c *Ctx) error {
		fixed := clampInt64(parseLongDefault(c.Query("bytes"), 0), 0, speedDownMaxFixed)
		ms := clampInt64(parseLongDefault(c.Query("ms"), speedTestDefaultMs), 500, speedDownMaxMs)
		w := c.Writer()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		if fixed > 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(fixed, 10))
		}
		if !c.wroteHdr {
			w.WriteHeader(http.StatusOK)
			c.wroteHdr = true
		}
		speedWrite(w, fixed, ms)
		return nil
	})

	Route("POST", "/api/system/speedtest/up", func(c *Ctx) error {
		req := c.Request()
		var total int64
		deadline := time.Now().Add(time.Duration(speedUpMaxMs) * time.Millisecond)
		buf := make([]byte, 256*1024)
		if req.Body != nil {
			defer req.Body.Close()
			for time.Now().Before(deadline) {
				n, err := req.Body.Read(buf)
				if n > 0 {
					total += int64(n)
				}
				if err != nil {
					break
				}
			}
		}
		c.Ok(core.NewRow().Set("bytes", total))
		return nil
	})
}

// speedWrite 持续写出高熵负载：fixed>0 写满即收尾（预热）；否则写到 ms 超时或字节兜底上限。
// 逐块 Flush，让浏览器到点中断时服务端下一次写出即感知；客户端断连静默收尾。
func speedWrite(w http.ResponseWriter, fixed, maxMs int64) {
	var capBytes int64 = speedDownMaxBytes
	if fixed > 0 {
		capBytes = fixed
	}
	deadline := time.Now().Add(time.Duration(maxMs) * time.Millisecond)
	flusher, _ := w.(http.Flusher)
	var sent int64
	for sent < capBytes && (fixed > 0 || time.Now().Before(deadline)) {
		n := int64(len(speedBlock))
		if capBytes-sent < n {
			n = capBytes - sent
		}
		if _, err := w.Write(speedBlock[:n]); err != nil {
			return // 客户端断连：静默收尾
		}
		sent += n
		if flusher != nil {
			flusher.Flush()
		}
	}
}

// ---------- 辅助 ----------

// processMemoryMB 返回 (usedMB, maxMB)：used 取进程 RSS（读不到回退 Go 堆占用），
// max 取容器内存上限（读不到回退物理内存总量）。
func processMemoryMB() (usedMB, maxMB int64) {
	rss := RSSBytes()
	if rss >= 0 {
		usedMB = rss / 1024 / 1024
	} else {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		usedMB = int64(ms.HeapAlloc / 1024 / 1024)
	}
	if lim := ContainerMemLimitBytes(); lim > 0 {
		maxMB = lim / 1024 / 1024
		return
	}
	if m, ok := readMemInfo(); ok {
		maxMB = int64(m.totalKB / 1024)
	}
	return
}

func parseIntDefault(s string) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func parseLongDefault(s string, def int64) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func clampInt64(v, min, max int64) int64 {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}
