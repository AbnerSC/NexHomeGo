package nav

import (
	"path/filepath"
	"testing"
)

func TestNewUUIDMatchesIconName(t *testing.T) {
	name := newUUID() + ".png"
	if !iconNameRe.MatchString(name) {
		t.Fatalf("生成的图标名不符合白名单: %q", name)
	}
}

func TestExtOf(t *testing.T) {
	if extOf("icon.PNG") != "png" || extOf("noext") != "" || extOf("a.b.svg") != "svg" {
		t.Fatal("extOf 结果不符")
	}
}

func TestImgNameRe(t *testing.T) {
	ok := []string{"bg.png", "我的图片-1.jpg", "a.b_c.jpeg", "logo.svg", "f.webp"}
	for _, s := range ok {
		if !imgNameRe.MatchString(s) {
			t.Errorf("应通过: %q", s)
		}
	}
	bad := []string{"../etc/passwd", "a/b.png", ".hidden", "noext", "x.exe", "", "logo.SVG", "f.WebP"}
	for _, s := range bad {
		if imgNameRe.MatchString(s) {
			t.Errorf("应拒绝: %q", s)
		}
	}
}

func TestWithinDir(t *testing.T) {
	base := filepath.Join("data", "nav-icons")
	if !withinDir(filepath.Join(base, "x.png"), base) {
		t.Error("正常文件名应判定在目录内")
	}
	if withinDir(filepath.Join(base, "..", "..", "evil"), base) {
		t.Error("穿越路径应判定在目录外")
	}
}

func TestBgColorRe(t *testing.T) {
	ok := []string{"", "transparent", "#fff", "#4a90d9", "#4a90d980", "#FFFFFF", "#1a2b3c00"}
	for _, s := range ok {
		if !bgColorRe.MatchString(s) {
			t.Errorf("底板色应通过: %q", s)
		}
	}
	bad := []string{"white", "#ff", "#12345", "#1234567", "#123456789", "transparent1", "rgba(0,0,0,.5)"}
	for _, s := range bad {
		if bgColorRe.MatchString(s) {
			t.Errorf("底板色应拒绝: %q", s)
		}
	}
}

func TestNormalizeBgClarity(t *testing.T) {
	if v, err := normalizeBgClarity(" 0.3 "); err != nil || v != "0.30" {
		t.Errorf("0.3 应归一化为 0.30，got %q err %v", v, err)
	}
	if v, err := normalizeBgClarity("1"); err != nil || v != "1.00" {
		t.Errorf("1 应归一化为 1.00，got %q err %v", v, err)
	}
	if v, err := normalizeBgClarity(""); err != nil || v != "" {
		t.Errorf("空串应表示默认 60%%，got %q err %v", v, err)
	}
	for _, s := range []string{"1.2", "-0.1", "abc"} {
		if _, err := normalizeBgClarity(s); err == nil {
			t.Errorf("非法清晰度应报错: %q", s)
		}
	}
}
