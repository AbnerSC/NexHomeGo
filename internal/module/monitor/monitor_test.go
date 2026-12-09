package monitor

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"NexHomeGo/internal/core"
)

// ---------- 纯工具函数 ----------

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		target string
		want   []string
	}{
		{"192.168.1.10:22", []string{"192.168.1.10", "22"}},
		{"example.com:8443", []string{"example.com", "8443"}},
		{"[::1]:53", []string{"::1", "53"}},
		{"[fe80::1]:8080", []string{"fe80::1", "8080"}},
		{"no-colon", nil},
		{"host:", nil},
		{":80", nil},
		{"[::1]:", nil}, // 端口为空，Java 同判非法
		{"[::1", nil},   // 缺右括号
	}
	for _, c := range cases {
		got := splitHostPort(c.target)
		if (c.want == nil && got != nil) ||
			(c.want != nil && (got == nil || got[0] != c.want[0] || got[1] != c.want[1])) {
			t.Errorf("splitHostPort(%q) = %v, want %v", c.target, got, c.want)
		}
	}
}

func TestNormalizeMethod(t *testing.T) {
	for _, m := range []string{"post", " POST ", "POST"} {
		if got := normalizeMethod(m); got != "POST" {
			t.Errorf("normalizeMethod(%q) = %q, want POST", m, got)
		}
	}
	for _, m := range []string{"", "get", "put", "HEAD"} {
		if got := normalizeMethod(m); got != "GET" {
			t.Errorf("normalizeMethod(%q) = %q, want GET", m, got)
		}
	}
}

func TestRecoverConfirm(t *testing.T) {
	cases := map[int]int{0: 2, 1: 2, 2: 2, 3: 3, 10: 10}
	for th, want := range cases {
		if got := recoverConfirm(th); got != want {
			t.Errorf("recoverConfirm(%d) = %d, want %d", th, got, want)
		}
	}
}

func TestFloorMod(t *testing.T) {
	if got := floorMod(13, 5); got != 3 {
		t.Errorf("floorMod(13,5) = %d, want 3", got)
	}
	if got := floorMod(-1, 5); got != 4 { // 对齐 Java Math.floorMod
		t.Errorf("floorMod(-1,5) = %d, want 4", got)
	}
	if got := floorMod(7, 1); got != 0 {
		t.Errorf("floorMod(7,1) = %d, want 0", got)
	}
}

func TestStatusOK(t *testing.T) {
	// 指定期望码：精确匹配
	if !statusOK(200, 200) || statusOK(302, 200) || statusOK(201, 200) {
		t.Error("expect>0 时应精确匹配期望状态码")
	}
	// 未指定期望码（0/负数）：2xx/3xx 可用
	for _, code := range []int{200, 204, 301, 399} {
		if !statusOK(code, 0) {
			t.Errorf("statusOK(%d,0) 应为 true", code)
		}
	}
	for _, code := range []int{100, 400, 404, 503} {
		if statusOK(code, 0) {
			t.Errorf("statusOK(%d,0) 应为 false", code)
		}
	}
}

func TestValidate(t *testing.T) {
	b := func(kv map[string]interface{}) map[string]interface{} { return kv }
	if err := validate(b(map[string]interface{}{"name": "", "type": "HTTP", "target": "http://x.com"})); err == nil {
		t.Error("名称为空应校验失败")
	}
	if err := validate(b(map[string]interface{}{"name": "n", "type": "FTP", "target": "http://x.com"})); err == nil {
		t.Error("不支持的类型应校验失败")
	}
	if err := validate(b(map[string]interface{}{"name": "n", "type": "HTTP", "target": "x.com"})); err == nil {
		t.Error("HTTP 目标缺协议前缀应校验失败")
	}
	if err := validate(b(map[string]interface{}{"name": "n", "type": "TCP", "target": "host"})); err == nil {
		t.Error("TCP 目标缺端口应校验失败")
	}
	if err := validate(b(map[string]interface{}{"name": "n", "type": "TCP", "target": "host:abc"})); err == nil {
		t.Error("TCP 端口非法应校验失败")
	}
	if err := validate(b(map[string]interface{}{"name": "n", "type": "TCP", "target": "host:70000"})); err == nil {
		t.Error("端口越界应校验失败")
	}
	if err := validate(b(map[string]interface{}{"name": "n", "type": "HTTP", "target": "https://x.com", "timeout_sec": float64(0)})); err == nil {
		t.Error("超时非正应校验失败")
	}
	// UDP 表单层面通过校验（真实探测在执行期进行），与 Java 前端零改动
	if err := validate(b(map[string]interface{}{"name": "n", "type": "UDP", "target": "[::1]:53"})); err != nil {
		t.Errorf("UDP 表单应通过校验: %v", err)
	}
	if err := validate(b(map[string]interface{}{"name": "n", "type": "http", "target": "http://x.com"})); err != nil {
		t.Errorf("合法 HTTP 任务应通过校验: %v", err)
	}
}

// ---------- 状态机端到端（真 SQLite + httptest） ----------

func setupTestDB(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := core.InitDB(dir + "/test.db"); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(core.CloseDB)
}

func TestProbeStateMachine(t *testing.T) {
	setupTestDB(t)

	var (
		evMu   sync.Mutex
		events []string
	)
	NotifyBroadcast = func(event, title, message string) {
		evMu.Lock()
		events = append(events, event)
		evMu.Unlock()
	}
	t.Cleanup(func() { NotifyBroadcast = nil })

	var alive atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if alive.Load() {
			_, _ = io.WriteString(w, "OK-service")
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "down")
	}))
	defer srv.Close()
	alive.Store(true)

	// expect_status=0（2xx/3xx 判定）、fail_threshold=2、关键字 service
	id, err := core.Insert(`INSERT INTO monitor_task(name, type, target, method, keyword, expect_status,
		interval_sec, timeout_sec, fail_threshold, enabled, notify_on_recovery)
		VALUES('状态机','HTTP',?,'GET','service',0,15,3,2,1,1)`, srv.URL)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	// 1) 首轮成功 → UP，无通知（无故障历史不发恢复）
	probe(id, false)
	assertTask(t, id, "UP", 0)
	assertEvents(t, &evMu, &events, nil)

	// 2) 失败第 1 次（未达阈值，不告警）
	alive.Store(false)
	probe(id, false)
	assertTask(t, id, "DOWN", 1)
	assertEvents(t, &evMu, &events, nil)

	// 3) 失败第 2 次（刚跨阈值，恰好一次 monitor.down）
	probe(id, false)
	assertTask(t, id, "DOWN", 2)
	assertEvents(t, &evMu, &events, []string{"monitor.down"})

	// 4) 持续宕机第 3 次：fail 累加但不重复告警
	probe(id, false)
	assertTask(t, id, "DOWN", 3)
	assertEvents(t, &evMu, &events, []string{"monitor.down"})

	// 5) 恢复第 1 个成功周期：等待连续确认（recoverConfirm(2)=2），不改状态不发通知
	alive.Store(true)
	probe(id, false)
	assertTask(t, id, "DOWN", 3) // 等待确认分支只更新 last_check/last_latency_ms，fail_count 保留原值（与 Java 一致）
	assertEvents(t, &evMu, &events, []string{"monitor.down"})

	// 6) 恢复第 2 个成功周期：确认恢复 → UP 清零 + 一次 monitor.up
	probe(id, false)
	assertTask(t, id, "UP", 0)
	assertEvents(t, &evMu, &events, []string{"monitor.down", "monitor.up"})

	// 7) 再次故障达阈值后，manual 探测跳过连续确认立即恢复并通知
	alive.Store(false)
	probe(id, false)
	probe(id, false)
	assertTask(t, id, "DOWN", 2)
	assertEvents(t, &evMu, &events, []string{"monitor.down", "monitor.up", "monitor.down"})
	alive.Store(true)
	probe(id, true) // manual=true
	assertTask(t, id, "UP", 0)
	assertEvents(t, &evMu, &events, []string{"monitor.down", "monitor.up", "monitor.down", "monitor.up"})
}

func TestProbeTCPTransientRetry(t *testing.T) {
	setupTestDB(t)

	var (
		evMu    sync.Mutex
		events  []string
		details []string
	)
	NotifyBroadcast = func(event, title, message string) {
		evMu.Lock()
		events = append(events, event)
		details = append(details, message)
		evMu.Unlock()
	}
	t.Cleanup(func() { NotifyBroadcast = nil })

	// 占一个端口后立即关闭，制造稳定「连接被拒」的瞬时故障
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	id, err := core.Insert(`INSERT INTO monitor_task(name, type, target, method, keyword, expect_status,
		interval_sec, timeout_sec, fail_threshold, enabled, notify_on_recovery)
		VALUES('TCP端口','TCP',?,'GET','',0,15,3,1,1,0)`, addr)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	probe(id, false)
	assertTask(t, id, "DOWN", 1)
	assertEvents(t, &evMu, &events, []string{"monitor.down"})
	evMu.Lock()
	msg := details[0]
	evMu.Unlock()
	if !strings.Contains(msg, "TCP 连接失败") || !strings.Contains(msg, "已重试 2 次") {
		t.Errorf("瞬时故障应在周期内重试 3 次并标注重试次数，实际告警详情: %s", msg)
	}
}

func TestProbeUDPBestEffortUp(t *testing.T) {
	setupTestDB(t)
	// 起一个回显 UDP 服务：收到任何报文即原样回一包，验证尽力型探测「收到回包=可用」路径。
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rerr := pc.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	target := pc.LocalAddr().String() // 127.0.0.1:<随机端口>，非 53 走尽力型分支
	id, err := core.Insert(`INSERT INTO monitor_task(name, type, target, interval_sec, timeout_sec, fail_threshold, enabled)
		VALUES('UDP回显','UDP',?,15,3,1,1)`, target)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	up, detail, err := doProbe(mustGetRowForTest(t, id), 3)
	if err != nil {
		t.Fatalf("UDP 探测不应报错: %v", err)
	}
	if !up || !strings.Contains(detail, "收到回包") {
		t.Errorf("收到回包应判可用，实际: up=%v detail=%q", up, detail)
	}
}

// ---------- STUN 穿透关联 ----------

// TestProbeFollowsStunMappedAddr 回归：TCP 探测任务关联 STUN 穿透任务后，实际探测地址必须
// 实时取 stun_task.mapped_addr（外网映射）而非配置存的内网地址——映射变化后无需修改监控任务。
func TestProbeFollowsStunMappedAddr(t *testing.T) {
	setupTestDB(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	first := ln.Addr().String()

	stunID, err := core.Insert(`INSERT INTO stun_task(name, protocol, target_ip, target_port, mapped_addr, enabled, status)
		VALUES('穿透联动','TCP','10.0.0.9',8080,?,1,'RUNNING')`, first)
	if err != nil {
		t.Fatalf("插入穿透任务: %v", err)
	}
	// 内网地址填必然拒绝的端口：探测若仍用 target 会失败，能通过即证明用了外网映射地址
	id, err := core.Insert(`INSERT INTO monitor_task(name, type, target, stun_task_id, interval_sec, timeout_sec, fail_threshold, enabled)
		VALUES('跟随映射','TCP','127.0.0.1:1',?,15,3,1,1)`, stunID)
	if err != nil {
		t.Fatalf("插入监控任务: %v", err)
	}

	up, detail, perr := doProbe(mustGetRowForTest(t, id), 3)
	if perr != nil || !up {
		t.Fatalf("关联 STUN 任务时应探测外网映射地址: up=%v detail=%q err=%v", up, detail, perr)
	}
	if !strings.Contains(detail, "穿透联动") || !strings.Contains(detail, first) {
		t.Errorf("探测详情应标明 STUN 任务与实际地址，实际: %q", detail)
	}

	// 映射地址变化（如穿透重建换端口）：下个周期自动跟随，无需编辑监控任务
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	if _, err := core.Update("UPDATE stun_task SET mapped_addr=? WHERE id=?", ln2.Addr().String(), stunID); err != nil {
		t.Fatalf("更新映射地址: %v", err)
	}
	if up, detail, perr := doProbe(mustGetRowForTest(t, id), 3); perr != nil || !up {
		t.Errorf("映射地址变化后应自动跟随: up=%v detail=%q err=%v", up, detail, perr)
	}

	// 无外网映射地址（未穿透/任务停止）：判故障并给出明确原因，而非静默探测内网地址
	if _, err := core.Update("UPDATE stun_task SET mapped_addr='' WHERE id=?", stunID); err != nil {
		t.Fatalf("清空映射地址: %v", err)
	}
	up, _, perr = doProbe(mustGetRowForTest(t, id), 3)
	if up || perr == nil || !strings.Contains(perr.Error(), "暂无外网映射地址") {
		t.Errorf("无映射地址应判故障并提示原因: up=%v err=%v", up, perr)
	}
}

// TestProbeUDPStunDetail 回归：UDP 关联 STUN 任务时，DNS / 尽力型两条失败路径的详情都必须带
// 「经 STUN…外网映射 …」上下文，告警里能区分内网配置与实际探测地址（与 TCP 一致）。
func TestProbeUDPStunDetail(t *testing.T) {
	setupTestDB(t)
	// 127.0.0.1:1 无监听：DNS 分支会收到 ICMP 端口不可达/瞬时错误，尽力型分支判端口不可达
	stunID, err := core.Insert(`INSERT INTO stun_task(name, protocol, target_ip, target_port, mapped_addr, enabled, status)
		VALUES('UDP穿透','UDP','10.0.0.9',53,'127.0.0.1:1',1,'RUNNING')`)
	if err != nil {
		t.Fatalf("插入穿透任务: %v", err)
	}
	cases := []struct{ name, target string }{
		{"DNS 分支", "10.0.0.9:53"},  // 内网目标 53 端口 → 走标准 DNS 查询
		{"尽力型分支", "10.0.0.9:9999"}, // 非 53 端口 → 走尽力型探测
	}
	for _, c := range cases {
		id, err := core.Insert(`INSERT INTO monitor_task(name, type, target, stun_task_id, interval_sec, timeout_sec, fail_threshold, enabled)
			VALUES(?, 'UDP', ?, ?, 15, 3, 1, 1)`, c.name, c.target, stunID)
		if err != nil {
			t.Fatalf("插入监控任务: %v", err)
		}
		up, detail, perr := doProbe(mustGetRowForTest(t, id), 3)
		if up {
			t.Fatalf("%s: 探测 127.0.0.1:1 不应判可用", c.name)
		}
		got := detail
		if perr != nil {
			got = perr.Error()
		}
		if !strings.Contains(got, "经 STUN「UDP穿透」外网映射 127.0.0.1:1") {
			t.Errorf("%s: 告警详情应包含 STUN 任务与外网映射地址，实际: %q", c.name, got)
		}
	}
}

// TestValidateStunRef 回归：关联的 STUN 任务必须存在且协议与探测类型一致。
func TestValidateStunRef(t *testing.T) {
	setupTestDB(t)
	stunID, err := core.Insert(`INSERT INTO stun_task(name, protocol, target_ip, target_port)
		VALUES('UDP穿透','UDP','10.0.0.9',53)`)
	if err != nil {
		t.Fatalf("插入穿透任务: %v", err)
	}
	base := func(typ string, sid int) map[string]interface{} {
		return map[string]interface{}{"name": "n", "type": typ, "target": "10.0.0.9:53", "stun_task_id": float64(sid)}
	}
	if err := validate(base("TCP", int(stunID))); err == nil {
		t.Error("协议不一致应校验失败")
	}
	if err := validate(base("UDP", int(stunID))); err != nil {
		t.Errorf("协议一致应通过校验: %v", err)
	}
	if err := validate(base("UDP", 999999)); err == nil {
		t.Error("关联不存在的穿透任务应校验失败")
	}
}

// TestToggleClearsMissingStunRef 回归：STUN 任务被删除后，列表启停开关复用保存提交
// stun_task_id=0（前端 stun_missing 时解除失效关联），后端应接受并把关联列置 NULL，
// 而不是因 validateStunRef 拒绝导致开关永远 400。
func TestToggleClearsMissingStunRef(t *testing.T) {
	setupTestDB(t)
	id, err := core.Insert(`INSERT INTO monitor_task(name, type, target, stun_task_id)
		VALUES('失效关联','TCP','192.168.1.10:8080',999999)`)
	if err != nil {
		t.Fatalf("插入监控任务: %v", err)
	}
	b := map[string]interface{}{
		"name": "失效关联", "type": "TCP", "target": "192.168.1.10:8080",
		"stun_task_id": float64(0), "enabled": false,
	}
	if err := validate(b); err != nil {
		t.Fatalf("stun_task_id=0 应通过校验（失效关联已由前端解除）: %v", err)
	}
	if got := stunTaskArg(b, "TCP"); got != nil {
		t.Fatalf("stun_task_id=0 应写 NULL，实际 %v", got)
	}
	if _, err := core.Update("UPDATE monitor_task SET enabled=?, stun_task_id=? WHERE id=?",
		0, stunTaskArg(b, "TCP"), id); err != nil {
		t.Fatalf("更新失败: %v", err)
	}
	row, err := core.QueryOne("SELECT stun_task_id, enabled FROM monitor_task WHERE id=?", id)
	if err != nil || row == nil {
		t.Fatalf("查询任务失败: %v", err)
	}
	if rowInt64(row, "stun_task_id") != 0 {
		t.Errorf("失效关联应被置 NULL，实际 stun_task_id=%d", rowInt64(row, "stun_task_id"))
	}
	if rowInt(row, "enabled") != 0 {
		t.Errorf("开关状态应更新为停用，实际 enabled=%d", rowInt(row, "enabled"))
	}
}

// TestMigrateStunRefs 回归：旧库升级时，存量任务若 target 恰为唯一同协议穿透任务的映射地址，
// 应自动建立关联并把 target 换回内网地址；匹配不唯一时保留原样。
func TestMigrateStunRefs(t *testing.T) {
	setupTestDB(t)
	stunID, err := core.Insert(`INSERT INTO stun_task(name, protocol, target_ip, target_port, mapped_addr)
		VALUES('旧穿透','TCP','192.168.1.10',8080,'1.2.3.4:40001')`)
	if err != nil {
		t.Fatalf("插入穿透任务: %v", err)
	}
	// 歧义场景：两个穿透任务映射地址相同，无法确定归属，迁移应跳过
	if _, err := core.Insert(`INSERT INTO stun_task(name, protocol, target_ip, target_port, mapped_addr)
		VALUES('重复映射','TCP','192.168.1.11',80,'2.2.2.2:40002')`); err != nil {
		t.Fatalf("插入穿透任务: %v", err)
	}
	if _, err := core.Insert(`INSERT INTO stun_task(name, protocol, target_ip, target_port, mapped_addr)
		VALUES('重复映射2','TCP','192.168.1.12',80,'2.2.2.2:40002')`); err != nil {
		t.Fatalf("插入穿透任务: %v", err)
	}

	okID, err := core.Insert(`INSERT INTO monitor_task(name, type, target) VALUES('旧任务','TCP','1.2.3.4:40001')`)
	if err != nil {
		t.Fatalf("插入监控任务: %v", err)
	}
	ambID, err := core.Insert(`INSERT INTO monitor_task(name, type, target) VALUES('歧义任务','TCP','2.2.2.2:40002')`)
	if err != nil {
		t.Fatalf("插入监控任务: %v", err)
	}

	if err := migrateStunRefs(); err != nil {
		t.Fatalf("migrateStunRefs: %v", err)
	}

	row, err := core.QueryOne("SELECT target, stun_task_id FROM monitor_task WHERE id=?", okID)
	if err != nil || row == nil {
		t.Fatalf("查询迁移结果失败: %v", err)
	}
	if rowInt64(row, "stun_task_id") != stunID || rowStr(row, "target") != "192.168.1.10:8080" {
		t.Errorf("存量任务应迁移为内网地址并关联穿透任务，实际 target=%q stun_task_id=%d",
			rowStr(row, "target"), rowInt64(row, "stun_task_id"))
	}
	amb, err := core.QueryOne("SELECT target, stun_task_id FROM monitor_task WHERE id=?", ambID)
	if err != nil || amb == nil {
		t.Fatalf("查询歧义任务失败: %v", err)
	}
	if rowInt64(amb, "stun_task_id") != 0 || rowStr(amb, "target") != "2.2.2.2:40002" {
		t.Errorf("歧义匹配应保留原样，实际 target=%q stun_task_id=%d", rowStr(amb, "target"), rowInt64(amb, "stun_task_id"))
	}
}

// TestMigrateStunRefsOnce 回归：存量迁移按 app_config 一次性标记触发——成功后写入标记，
// 后续启动不再重复迁移（避免误改后来新增的、target 恰等于映射地址的现网任务）；
// 与「加列」动作解耦，补列后迁移失败/中断不会永久跳过。
func TestMigrateStunRefsOnce(t *testing.T) {
	setupTestDB(t)
	stunID, err := core.Insert(`INSERT INTO stun_task(name, protocol, target_ip, target_port, mapped_addr)
		VALUES('一次性穿透','TCP','192.168.1.10',8080,'198.51.100.7:40001')`)
	if err != nil {
		t.Fatalf("插入穿透任务: %v", err)
	}
	oldID, err := core.Insert(`INSERT INTO monitor_task(name, type, target) VALUES('升级前任务','TCP','198.51.100.7:40001')`)
	if err != nil {
		t.Fatalf("插入监控任务: %v", err)
	}

	migrateStunRefsOnce()
	row, err := core.QueryOne("SELECT target, stun_task_id FROM monitor_task WHERE id=?", oldID)
	if err != nil || row == nil {
		t.Fatalf("查询迁移结果失败: %v", err)
	}
	if rowInt64(row, "stun_task_id") != stunID || rowStr(row, "target") != "192.168.1.10:8080" {
		t.Errorf("首次执行应迁移存量任务，实际 target=%q stun_task_id=%d", rowStr(row, "target"), rowInt64(row, "stun_task_id"))
	}
	if v, err := core.GetConfig(stunRefMigratedKey); err != nil || v != "1" {
		t.Fatalf("迁移成功应写入一次性标记，实际 value=%q err=%v", v, err)
	}

	// 标记已存在：之后新增的「target 恰等于映射地址」任务不再被自动迁移
	lateID, err := core.Insert(`INSERT INTO monitor_task(name, type, target) VALUES('后来任务','TCP','198.51.100.7:40001')`)
	if err != nil {
		t.Fatalf("插入后来任务: %v", err)
	}
	migrateStunRefsOnce()
	late, err := core.QueryOne("SELECT target, stun_task_id FROM monitor_task WHERE id=?", lateID)
	if err != nil || late == nil {
		t.Fatalf("查询后来任务失败: %v", err)
	}
	if rowInt64(late, "stun_task_id") != 0 || rowStr(late, "target") != "198.51.100.7:40001" {
		t.Errorf("标记存在时不应重复迁移，实际 target=%q stun_task_id=%d", rowStr(late, "target"), rowInt64(late, "stun_task_id"))
	}
}

// ---------- 断言辅助 ----------

func assertTask(t *testing.T, id int64, wantStatus string, wantFail int) {
	t.Helper()
	row, err := core.QueryOne("SELECT last_status, fail_count FROM monitor_task WHERE id=?", id)
	if err != nil || row == nil {
		t.Fatalf("查询任务失败: %v", err)
	}
	if got := rowStr(row, "last_status"); got != wantStatus {
		t.Errorf("last_status = %s, want %s", got, wantStatus)
	}
	if got := rowInt(row, "fail_count"); got != wantFail {
		t.Errorf("fail_count = %d, want %d", got, wantFail)
	}
}

func assertEvents(t *testing.T, mu *sync.Mutex, events *[]string, want []string) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if len(*events) != len(want) {
		t.Fatalf("通知事件 = %v, want %v", *events, want)
	}
	for i := range want {
		if (*events)[i] != want[i] {
			t.Fatalf("通知事件 = %v, want %v", *events, want)
		}
	}
}

func mustGetRowForTest(t *testing.T, id int64) *core.Row {
	t.Helper()
	row, err := mustGet(id)
	if err != nil {
		t.Fatalf("mustGet: %v", err)
	}
	return row
}
