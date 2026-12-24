package ddns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"NexHomeGo/internal/core"
)

// DDNS IP 来源解析器（复刻 Java IpResolver），支持三种模式：
//   - LOCAL  - 读取本机网卡 IP（可指定网卡名，缺省取第一个可用的同族地址：IPv4 取私有段，IPv6 优先 ULA）
//   - MANUAL - 用户手动输入的 IP
//   - PUBLIC - 调用公网接口获取本机出口公网 IP（多接口容错）
//
// 解析结果必须与任务的记录类型匹配：A 记录取 IPv4，AAAA 记录取 IPv6。

// 公网 IPv4 查询接口（逐个尝试，任一成功即返回）
var publicIPURLs = []string{
	"https://ddns.oray.com/checkip",
	"http://v4.66666.host:66/ip",
	"https://myip.ipip.net",
	"http://v4.666666.host:66/ip",
	"https://4.ipw.cn",
	"https://ip.3322.net",
}

// 公网 IPv6 查询接口（仅返回纯 IPv6 地址的接口，逐个尝试）
var publicIPURLs6 = []string{
	"https://6.ipw.cn",
	"https://v6.ipw.cn",
	"https://ipv6.icanhazip.com",
	"https://api6.ipify.org",
	"https://v6.ident.me",
}

var publicIPHTTP = &http.Client{
	Transport: &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

// publicIPHTTP6 IPv6 专用客户端：强制按 tcp6 拨号，
// 避免双栈查询域名在默认 Happy Eyeballs 下回落到 IPv4 出口拿到 IPv4 地址。
var publicIPHTTP6 = func() *http.Client {
	d := &net.Dialer{Timeout: 8 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp6", addr)
			},
			TLSHandshakeTimeout:   8 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}()

// isIPv6Record 记录类型是否为 AAAA（其余按 A 处理）。
func isIPv6Record(typ string) bool {
	return strings.EqualFold(strings.TrimSpace(typ), "AAAA")
}

// resolve 根据任务行解析应同步的 IP（同步流程入口）。
func resolve(task *core.Row) (string, error) {
	return resolveFields(rowStr(task, "ip_mode"), rowStr(task, "manual_ip"), rowStr(task, "local_nic"), rowStr(task, "type"))
}

// resolveFields 按模式与记录类型解析 IP（preview-ip 端点直接以表单字段调用）。
// 解析结果会校验地址族与记录类型一致（A→IPv4，AAAA→IPv6），避免把 IPv4 写入 AAAA 记录。
func resolveFields(mode, manualIP, nic, typ string) (string, error) {
	v6 := isIPv6Record(typ)
	var (
		ip  string
		err error
	)
	switch mode {
	case "MANUAL":
		if strings.TrimSpace(manualIP) == "" {
			return "", core.NewBadRequest("手动模式未填写 IP 地址")
		}
		ip = manualIP
	case "LOCAL":
		ip, err = localIP(nic, v6)
	default:
		ip, err = publicIP(v6)
	}
	if err != nil {
		return "", err
	}
	if v6 && !isIPv6Addr(strings.TrimSpace(ip)) {
		return "", core.NewBadRequest("AAAA 记录需要 IPv6 地址，当前解析到的不是 IPv6: %s", ip)
	}
	if !v6 && !isIPv4Addr(strings.TrimSpace(ip)) {
		return "", core.NewBadRequest("A 记录需要 IPv4 地址，当前解析到的不是 IPv4: %s", ip)
	}
	return ip, nil
}

// isVirtualIface 近似 Java NetworkInterface.isVirtual()：Linux 子接口形如 eth0:1 / docker0:1。
// Go 无 virtual 概念，Java 侧判定的主要是此类冒号子接口（docker0 等网桥在 Java 侧同样不被过滤）。
func isVirtualIface(name string) bool { return strings.Contains(name, ":") }

// usableNic 网卡是否可用作 LOCAL 模式来源（up、非回环、非虚拟子接口）。
func usableNic(nic net.Interface) bool {
	return nic.Flags&net.FlagUp != 0 && nic.Flags&net.FlagLoopback == 0 && !isVirtualIface(nic.Name)
}

// addrIP 从网卡地址中取出 IP。
func addrIP(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.IPNet:
		return a.IP
	case *net.IPAddr:
		return a.IP
	}
	return nil
}

// usableLocalIPv6 可作为本机 IPv6 来源：全球单播且非链路本地（排除 fe80:: 链路本地与回环/组播）。
func usableLocalIPv6(ip net.IP) bool {
	return ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast()
}

// localIP 读取本机网卡地址（nicName 为空时取第一个可用网卡的同族地址）。
// IPv4 与 Java Inet4Address.isSiteLocalAddress 判定一致（RFC1918 私有段）；
// IPv6 优先取 ULA（fc00::/7，IsPrivate），否则取第一个非链路本地全球单播地址（如运营商分配的全局地址）。
func localIP(nicName string, v6 bool) (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	fallback6 := ""
	for _, nic := range ifaces {
		if !usableNic(nic) {
			continue
		}
		if nicName != "" && nic.Name != nicName {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip := addrIP(addr)
			if ip == nil {
				continue
			}
			if !v6 {
				// IsPrivate 覆盖 RFC1918 三段（10/8、172.16/12、192.168/16）
				if ip.To4() != nil && ip.IsPrivate() {
					return ip.String(), nil
				}
				continue
			}
			if !usableLocalIPv6(ip) {
				continue
			}
			if ip.IsPrivate() { // ULA fc00::/7 优先
				return ip.String(), nil
			}
			if fallback6 == "" {
				fallback6 = ip.String()
			}
		}
	}
	if v6 && fallback6 != "" {
		return fallback6, nil
	}
	if strings.TrimSpace(nicName) == "" {
		if v6 {
			return "", errors.New("未找到可用的本机网卡 IPv6 地址")
		}
		return "", errors.New("未找到可用的本机网卡 IPv4 地址")
	}
	if v6 {
		return "", errors.New("网卡 " + nicName + " 未找到可用 IPv6 地址")
	}
	return "", errors.New("网卡 " + nicName + " 未找到可用 IPv4 地址")
}

// listNics 列出本机所有可用网卡名（供前端下拉选择）。
func listNics() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0)
	for _, nic := range ifaces {
		if usableNic(nic) {
			names = append(names, nic.Name)
		}
	}
	return names, nil
}

// publicIP 调用公网接口获取出口公网 IP（任一接口 200 且响应体为同族纯 IP 即成功）。
// v6=true 时使用 IPv6 查询接口与 tcp6 专用客户端，返回 IPv6 地址。
func publicIP(v6 bool) (string, error) {
	urls := publicIPURLs
	client := publicIPHTTP
	if v6 {
		urls = publicIPURLs6
		client = publicIPHTTP6
	}
	lastMsg := ""
	hasLast := false
	for _, u := range urls {
		ip, err := fetchPublicIP(client, u, v6)
		if err != nil {
			// 与 Java 一致：仅请求异常记录 last，状态码/格式不符静默尝试下一个接口
			lastMsg, hasLast = err.Error(), true
			continue
		}
		if ip != "" {
			return ip, nil
		}
	}
	if hasLast {
		core.LogWarn(core.LogDdns, "所有公网 IP 查询接口均失败: "+lastMsg)
	} else {
		core.LogWarn(core.LogDdns, "所有公网 IP 查询接口均失败")
	}
	if v6 {
		return "", errors.New("获取公网 IPv6 地址失败，请检查网络或改用手动/本地网卡模式")
	}
	return "", errors.New("获取公网 IP 失败，请检查网络或改用手动/本地网卡模式")
}

// fetchPublicIP 请求单个查询接口；返回空串表示响应可用但内容不是同族纯 IP（不计为失败）。
func fetchPublicIP(client *http.Client, u string, v6 bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(body))
	if resp.StatusCode != 200 {
		return "", nil
	}
	if v6 && isIPv6Addr(ip) {
		return ip, nil
	}
	if !v6 && isIPv4Addr(ip) {
		return ip, nil
	}
	return "", nil
}

// isIPv4Addr 是否为 IPv4 地址（点分十进制）。
func isIPv4Addr(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

// isIPv6Addr 是否为 IPv6 地址（不含 IPv4 映射形态 ::ffff:a.b.c.d）。
func isIPv6Addr(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() == nil
}
