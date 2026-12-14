package tui

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/audit"
	"github.com/Zagorsky17/ServerSecurityGo/internal/detect"
	"github.com/Zagorsky17/ServerSecurityGo/internal/fakeproc"
	"github.com/Zagorsky17/ServerSecurityGo/internal/history"
	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/metrics"
	"github.com/Zagorsky17/ServerSecurityGo/internal/netload"
	"github.com/Zagorsky17/ServerSecurityGo/internal/scanner"
	"github.com/Zagorsky17/ServerSecurityGo/internal/selfcheck"
	"github.com/Zagorsky17/ServerSecurityGo/internal/view"
	"github.com/Zagorsky17/ServerSecurityGo/internal/web"
)

// demoScanner создаёт сканер над демонстрационным деревом.
func demoScanner(t *testing.T) *scanner.Scanner {
	sc, _, _, _ := demoEnv(t)
	return sc
}

// demoEnv — сканер и аудит над одним демо-деревом.
func demoEnv(t *testing.T) (*scanner.Scanner, *audit.Runner, *metrics.Collector, *netload.Monitor) {
	t.Helper()
	return demoEnvTree(t, fakeproc.Demo(time.Now()))
}

func demoEnvTree(t *testing.T, tree *fakeproc.Tree) (*scanner.Scanner, *audit.Runner, *metrics.Collector, *netload.Monitor) {
	t.Helper()
	procRoot, hostRoot, err := tree.Write(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hist, _ := history.Open(history.Options{})
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	mc := metrics.New(metrics.Options{ProcRoot: procRoot, HostRoot: hostRoot, Interval: time.Hour,
		DiskUsage: fakeproc.DemoUsage, Logger: quiet})
	nl := netload.New(netload.Options{ProcRoot: procRoot, Baseline: mc.Median,
		Config: netload.Config{ConnPerIP: 200, SurgeFactor: 5, Trusted: fakeproc.DemoTrustedNets(), TrustedRaw: fakeproc.DemoTrustedRaw()}})
	mc.SetExtra(nl)
	sc := scanner.New(scanner.Options{FS: fakeproc.NewFS(procRoot, hostRoot), Detect: detect.DefaultConfig(), History: hist,
		Interval: time.Hour, Logger: quiet, Hostname: "demo-host", Demo: true, Metrics: mc, NetLoad: nl})
	ar := audit.NewRunner(audit.RunnerOptions{HostRoot: hostRoot, ProcRoot: procRoot, RootUID: os.Getuid(), Interval: time.Hour, Record: hist.RecordAudit, Logger: quiet})
	return sc, ar, mc, nl
}

// newTestApp — интерфейс на демо-данных без настоящего терминала.
func newTestApp(t *testing.T, w, h int) (*App, *bytes.Buffer) {
	return newTestAppLang(t, w, h, i18n.RU)
}

func newTestAppLang(t *testing.T, w, h int, lang i18n.Lang) (*App, *bytes.Buffer) {
	t.Helper()
	sc, ar, mc, nl := demoEnv(t)
	src, err := NewLocalSource(sc, ar, mc, nl != nil, "test", true, i18n.T("tui.source_demo"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Close)
	out := &bytes.Buffer{}
	a := New(Options{Source: src, Out: out, Lang: lang})
	a.w, a.h = w, h
	// Тесты представления подменяют данные отдельных панелей в одном снимке.
	a.data, err = src.Fetch()
	if err != nil {
		t.Fatal(err)
	}
	a.rebuild()
	return a, out
}

func screen(a *App) string {
	a.render()
	return a.scr.String()
}

func press(a *App, keys ...Key) {
	for _, k := range keys {
		a.handleKey(k)
	}
}

func r(c rune) Key { return Key{Kind: KeyRune, Rune: c} }

func TestRenderPanels(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	s := screen(a)
	for _, want := range []string{"[1] Сводка", "[2] Подозрительные", "[3] Процессы", "[4] Сеть", "[5] Порты", "[6] Результаты аудита", "[7] fail2ban", "[8] UFW", "[9] История", "[10] Система",
		"demo-host", "CRIT 4", "kworkerds", "CRITICAL", "Оценка риска", "m мышь", "q выход"} {
		if !strings.Contains(s, want) {
			t.Errorf("на экране нет %q\n%s", want, s)
		}
	}
	// Справа — карточка первого подозрительного процесса.
	if !strings.Contains(s, "Признаки") || !strings.Contains(s, "PID 3301") {
		t.Errorf("нет карточки процесса:\n%s", s)
	}
	// В выводе только экран без лишних управляющих последовательностей,
	// кроме SGR и позиционирования.
	if err := a.scr.Flush(io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestNavigation(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	first := a.susp[0].Key
	press(a, Key{Kind: KeyDown})
	if a.lists[pSusp].cursor != 1 || a.susp[1].Key == first {
		t.Fatalf("курсор не сдвинулся: %d", a.lists[pSusp].cursor)
	}
	press(a, r('3'))
	if a.focus != pProcs || a.expanded != pProcs {
		t.Errorf("фокус %d", a.focus)
	}
	press(a, Key{Kind: KeyTab})
	if a.focus != pNet {
		t.Errorf("Tab: фокус %d", a.focus)
	}
	press(a, Key{Kind: KeyEnter})
	if !a.inMain {
		t.Error("Enter должен переводить фокус в подробности")
	}
	press(a, Key{Kind: KeyEsc})
	if a.inMain {
		t.Error("Esc должен возвращать к списку")
	}
	press(a, r('?'))
	if s := screen(a); !a.help || !strings.Contains(s, "Клавиши") {
		t.Error("справка не открылась")
	}
	press(a, Key{Kind: KeyEsc})
	if a.help {
		t.Error("справка не закрылась")
	}
	if !a.handleKey(r('q')) {
		t.Error("q должна завершать интерфейс")
	}
}

func TestFilterSortTree(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	press(a, r('3'), r('/'))
	for _, c := range "nginx" {
		press(a, r(c))
	}
	press(a, Key{Kind: KeyEnter})
	if len(a.procs) != 2 {
		t.Fatalf("фильтр nginx: %d процессов", len(a.procs))
	}
	if s := screen(a); !strings.Contains(s, "/nginx") {
		t.Error("фильтр не показан в заголовке")
	}
	press(a, Key{Kind: KeyEsc})
	if a.lists[pProcs].filter != "" {
		t.Error("Esc не сбросил фильтр")
	}
	press(a, r('s')) // CPU
	if a.sortMode != 1 || a.procs[0].CPUPercent < a.procs[len(a.procs)-1].CPUPercent {
		t.Errorf("сортировка по CPU: режим %d", a.sortMode)
	}
	press(a, r('t'))
	s := screen(a)
	if !a.treeMode || !strings.Contains(s, "└─") || !strings.Contains(s, "дерево") {
		t.Errorf("дерево не построено:\n%s", s)
	}
	// В дереве bash (3202) — потомок sh (3201), который потомок nginx worker.
	idx := map[int]int{}
	for i, p := range a.procs {
		idx[p.PID] = i
	}
	if !(idx[721] < idx[3201] && idx[3201] < idx[3202]) {
		t.Errorf("порядок дерева неверный: %v", idx)
	}
}

func TestPanelsDetails(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	press(a, r('4'))
	if s := screen(a); !strings.Contains(s, "Сокет") || !strings.Contains(s, "LISTEN") {
		t.Errorf("панель сети:\n%s", s)
	}
	press(a, r('0'))
	if s := screen(a); !strings.Contains(s, "ld.so.preload") {
		t.Errorf("панель системы:\n%s", s)
	}
	press(a, r('9'))
	if s := screen(a); !strings.Contains(s, "Начало") && !strings.Contains(s, "Признак") && !strings.Contains(s, "Аудит: «") {
		t.Errorf("панель истории:\n%s", s)
	}
	// Порты: самый опасный — MongoDB, опубликованный Docker в обход ufw.
	press(a, r('5'))
	if s := screen(a); !strings.Contains(s, "Порт 0.0.0.0:27017") || !strings.Contains(s, "MongoDB") || !strings.Contains(s, "в обход ufw") {
		t.Errorf("панель портов:\n%s", s)
	}
	press(a, r('1'))
	if s := screen(a); !strings.Contains(s, "Обзор") || !strings.Contains(s, "Ресурсы") {
		t.Errorf("обзор:\n%s", s)
	}
	// «Быстрый старт» — в конце обзора: с метриками и сетевой нагрузкой
	// он уходит ниже экрана, поэтому прокручиваем.
	press(a, r('G'))
	if s := screen(a); !strings.Contains(s, "Быстрый старт") {
		t.Errorf("конец обзора:\n%s", s)
	}
}

func TestNarrowAndZoom(t *testing.T) {
	a, _ := newTestApp(t, 70, 24)
	s := screen(a)
	if !strings.Contains(s, "[2] Подозрительные") || strings.Contains(s, "Оценка риска") {
		t.Errorf("в узком окне должен быть виден только список:\n%s", s)
	}
	press(a, Key{Kind: KeyEnter})
	if s := screen(a); !strings.Contains(s, "Оценка риска") {
		t.Errorf("в узком окне Enter должен показать подробности:\n%s", s)
	}
	// Совсем маленькое окно не должно паниковать.
	a.w, a.h = 10, 5
	screen(a)
}

func TestCopyOSC52(t *testing.T) {
	a, out := newTestApp(t, 160, 45)
	press(a, r('y'))
	if !strings.Contains(out.String(), "\x1b]52;c;") {
		t.Error("нет OSC 52 при копировании")
	}
}

func TestMouse(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	screen(a)
	pr := a.rects[pProcs]
	// Клик по третьей строке панели «Процессы» (после рамки и заголовка).
	press(a, Key{Kind: KeyMouse, Button: 0, X: pr.x + 3, Y: pr.y + 1, Press: true})
	if a.focus != pProcs {
		t.Fatalf("клик не перевёл фокус: %d", a.focus)
	}
	screen(a)
	pr = a.rects[pProcs]
	press(a, Key{Kind: KeyMouse, Button: 0, X: pr.x + 3, Y: pr.y + 1 + a.headers[pProcs] + 2, Press: true})
	if a.lists[pProcs].cursor != 2 {
		t.Errorf("клик по строке: курсор %d", a.lists[pProcs].cursor)
	}
	press(a, Key{Kind: KeyMouse, Button: 65, X: pr.x + 3, Y: pr.y + 3, Press: true})
	if a.lists[pProcs].cursor != 5 {
		t.Errorf("колесо: курсор %d", a.lists[pProcs].cursor)
	}
}

func TestParseKeys(t *testing.T) {
	ks := parseKeys([]byte("\x1b[A\x1b[B\x1bOC\x1b[D\x1b[5~\x1b[6~\x1b[Z\rq\x03\x1b[<0;10;5M\x1b[<65;3;4M\x7fж"))
	want := []KeyKind{KeyUp, KeyDown, KeyRight, KeyLeft, KeyPgUp, KeyPgDn, KeyBackTab, KeyEnter, KeyRune, KeyCtrlC, KeyMouse, KeyMouse, KeyBackspace, KeyRune}
	if len(ks) != len(want) {
		t.Fatalf("клавиш %d: %+v", len(ks), ks)
	}
	for i, k := range ks {
		if k.Kind != want[i] {
			t.Errorf("%d: %v, ожидалось %v", i, k.Kind, want[i])
		}
	}
	if ks[10].X != 9 || ks[10].Y != 4 || ks[11].Button != 65 || ks[13].Rune != 'ж' {
		t.Errorf("мышь/символ: %+v %+v %+v", ks[10], ks[11], ks[13])
	}
	if k := parseKeys([]byte{0x1b}); len(k) != 1 || k[0].Kind != KeyEsc {
		t.Errorf("одиночный Esc: %+v", k)
	}
}

func TestEscapeInjection(t *testing.T) {
	// Имя процесса с ESC-последовательностью не должно попасть в терминал.
	s := newScreen(40, 2)
	s.Text(0, 0, 40, "evil\x1b]52;c;AAAA\x07\x1b[2J", stNormal)
	var out bytes.Buffer
	_ = s.Flush(&out)
	if strings.Contains(out.String(), "\x1b]52") || strings.Contains(out.String(), "\x1b[2J") {
		t.Errorf("управляющая последовательность прошла: %q", out.String())
	}
	if got := sanitize("a\x1bb\tc"); got != "a�b c" {
		t.Errorf("sanitize: %q", got)
	}
}

func TestTextHelpers(t *testing.T) {
	if got := fit("процесс", 5); got != "проц…" {
		t.Errorf("fit: %q", got)
	}
	if got := fit("ab", 4); got != "ab  " {
		t.Errorf("fit pad: %q", got)
	}
	if strWidth("日本") != 4 || strWidth("ёж") != 2 {
		t.Error("ширина символов")
	}
	lines := wrap("/very/long/path/without/spaces/at/all and words", 10)
	for _, l := range lines {
		if strWidth(l) > 10 {
			t.Errorf("строка шире 10: %q", l)
		}
	}
}

// TestRemoteSourceOldService: терминал новее службы — у службы нет
// /api/exposure (404). Остальные данные загружаются, панель портов пуста.
func TestRemoteSourceOldService(t *testing.T) {
	sc := demoScanner(t)
	if _, err := sc.ScanOnce(); err != nil {
		t.Fatal(err)
	}
	srv := web.New(web.Options{Scanner: sc, Version: "old", ListenAddr: "127.0.0.1:8090", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	local := srv.LocalHandler()
	old := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/exposure" || r.URL.Path == "/api/audit" || r.URL.Path == "/api/fail2ban" || r.URL.Path == "/api/ufw" {
			http.NotFound(w, r)
			return
		}
		local.ServeHTTP(w, r)
	})
	dir, err := makeShortTempDir(t)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "o.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: old}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })

	rs, err := DialSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rs.Close)
	d, err := rs.Fetch()
	if err != nil || d.Exposure != nil || d.Audit != nil || d.Fail2ban != nil || d.UFW != nil || len(d.Procs) == 0 {
		t.Fatalf("Fetch у старой службы: %v %+v %+v", err, d.Exposure, d.Audit)
	}
	a := New(Options{Source: rs, Out: io.Discard, Lang: i18n.RU})
	a.w, a.h = 160, 45
	a.load()
	press(a, r('5'))
	if s := screen(a); !strings.Contains(s, "› [5] Порты") || !strings.Contains(s, "Порты (0)") {
		t.Errorf("панель портов:\n%s", s)
	}
}

// TestRemoteSource проверяет работу через Unix-сокет службы: тот же
// обработчик, что у serve (LocalHandler), без пароля и проверки Host.
func TestRemoteSource(t *testing.T) {
	sc := demoScanner(t)
	if _, err := sc.ScanOnce(); err != nil {
		t.Fatal(err)
	}
	hash, _ := web.HashPassword("correct horse battery")
	srv := web.New(web.Options{Scanner: sc, Version: "test", ListenAddr: "127.0.0.1:8090", PasswordHash: hash,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	// Короткий путь: у Unix-сокетов ограничение ~104 байта (macOS).
	dir, err := makeShortTempDir(t)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.LocalHandler()}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })

	rs, err := DialSocket(path)
	if err != nil {
		t.Fatalf("подключение к сокету: %v", err)
	}
	d, err := rs.Fetch()
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(d.Procs) == 0 || len(d.Sockets) == 0 || len(d.System) == 0 || !d.Status.Ready {
		t.Errorf("неполные данные: %d процессов, %d сокетов, %d системных", len(d.Procs), len(d.Sockets), len(d.System))
	}
	if d.Exposure == nil || len(d.Exposure.Entries) == 0 || d.Exposure.Firewall.UFW != "active" {
		t.Errorf("открытые порты: %+v", d.Exposure)
	}
	if d.UFW == nil || d.UFW.State != "enabled" || len(d.UFW.Files) < 10 {
		t.Fatal("remote UFW data missing")
	}
	if d.Fail2ban == nil || !d.Fail2ban.Running || len(d.Fail2ban.Bans) == 0 {
		t.Errorf("fail2ban: %+v", d.Fail2ban)
	}
	// Аудит в этой службе выключен: панель это показывает, запуск — ошибка.
	if d.Audit == nil || d.Audit.Enabled {
		t.Errorf("аудит: %+v", d.Audit)
	}
	if err := rs.RunAudit(); err == nil {
		t.Error("RunAudit при выключенном аудите")
	}
	// Несуществующий процесс — понятная ошибка службы, а не «not found».
	if _, err := rs.Detail("нет-такого"); err == nil || err == errNotFound {
		t.Errorf("Detail несуществующего: %v", err)
	}
	det, err := rs.Detail(d.Procs[0].Key)
	if err != nil || det.Process == nil {
		t.Errorf("Detail: %v", err)
	}
	if err := rs.Rescan(); err != nil {
		t.Errorf("Rescan без CSRF через сокет: %v", err)
	}
	if _, err := DialSocket(filepath.Join(dir, "nope.sock")); err == nil {
		t.Error("подключение к несуществующему сокету должно падать")
	}
}

// cellsAt ищет на экране строку text и возвращает её ячейки.
func cellsAt(a *App, text string) []cell {
	rs := []rune(text)
	for y := 0; y < a.scr.H; y++ {
		row := a.scr.cells[y*a.scr.W : (y+1)*a.scr.W]
		for x := 0; x+len(rs) <= len(row); x++ {
			ok := true
			for i, r := range rs {
				if row[x+i].r != r {
					ok = false
					break
				}
			}
			if ok {
				return row[x : x+len(rs)]
			}
		}
	}
	return nil
}

// TestAddrColor: IP-адреса в панели «Сеть» всегда своего цвета, в том числе
// в выделенной строке, — иначе подсветка Termius «мигает» при прокрутке.
func TestAddrColor(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	press(a, r('4'))
	if len(a.socks) < 2 {
		t.Fatalf("в демо мало сокетов: %d", len(a.socks))
	}
	a.render()
	for i, sk := range a.socks[:2] {
		addr := sk.LocalAddr
		port := fmt.Sprintf(":%d", sk.LocalPort)
		// Ищем вместе с протоколом: тот же адрес есть и в заголовке подробностей.
		pre := fit(sk.Proto, 5) + " "
		cs := cellsAt(a, pre+addr+port)
		if cs == nil {
			t.Fatalf("сокет %d: %s%s не найден в списке", i, addr, port)
		}
		cs = cs[len([]rune(pre)):]
		n := len([]rune(addr))
		for _, c := range cs[:n] {
			if c.st.FG != stAddr.FG {
				t.Errorf("сокет %d: цвет адреса %d, ожидался %d", i, c.st.FG, stAddr.FG)
				break
			}
		}
		selected := i == a.lists[pNet].cursor
		if selected && cs[0].st.BG != stSelFocus.BG {
			t.Errorf("выделенная строка без фона выделения")
		}
		if !selected && cs[n].st.FG != stNormal.FG {
			t.Errorf("сокет %d: цвет порта %d, ожидался цвет по умолчанию", i, cs[n].st.FG)
		}
	}
}

func TestAddrSegs(t *testing.T) {
	segs := addrSegs("10.0.0.1", 22, 21)
	if len(segs) != 2 || segs[0].t != "10.0.0.1" || segs[0].st != stAddr || strWidth(segs[0].t+segs[1].t) != 22 {
		t.Errorf("обычный адрес: %#v", segs)
	}
	long := addrSegs("2001:db8:aaaa:bbbb:cccc::1", 443, 21)
	if len(long) != 1 || strWidth(long[0].t) != 22 || !strings.Contains(long[0].t, "…") {
		t.Errorf("длинный адрес: %#v", long)
	}
}

// TestInvisibleInScreen: символы направления текста и нулевой ширины из
// имени процесса не попадают в терминал.
func TestInvisibleInScreen(t *testing.T) {
	s := newScreen(40, 1)
	s.Text(0, 0, 40, "ss​hd ‮txt.exe", stNormal)
	var out bytes.Buffer
	_ = s.Flush(&out)
	if strings.ContainsAny(out.String(), "​‮") {
		t.Errorf("невидимый символ прошёл в терминал: %q", out.String())
	}
	if got := sanitize("ss​hd"); got != "ss�hd" {
		t.Errorf("sanitize: %q", got)
	}
}

// TestAddrMask: IP-адреса в свободном тексте (события, заголовки) красятся
// без порта, а похожие на них время, версии и MAC — нет.
func TestAddrMask(t *testing.T) {
	cases := []struct{ text, want string }{
		{"соединение с 198.51.100.77:3333.", "198.51.100.77"},
		{"Сокет 0.0.0.0:80", "0.0.0.0"},
		{"порт :::22 и ::1", "::|::1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"адрес 10.0.0.1, далее", "10.0.0.1"},
		{"12:32:08 02.01 15:04:05", ""},
		{"go1.24.13 v0.2.2 Ubuntu 24.04", ""},
		{"aa:bb:cc:dd:ee:ff net:[4026531840]", ""},
		{"ver1.2.3.4", ""},
		// Формат события listen из history.listenList.
		{"Начал слушать tcp 127.0.0.1:8090", "127.0.0.1"},
		{"Начал слушать tcp6 :::2222", "::"},
	}
	for _, c := range cases {
		rs := []rune(c.text)
		m := addrMask(rs)
		var got []string
		cur := ""
		for i, r := range rs {
			if m != nil && m[i] {
				cur += string(r)
			} else if cur != "" {
				got = append(got, cur)
				cur = ""
			}
		}
		if cur != "" {
			got = append(got, cur)
		}
		if g := strings.Join(got, "|"); g != c.want {
			t.Errorf("%q: адреса %q, ожидалось %q", c.text, g, c.want)
		}
	}
}

// TestAddrInTitle: адрес в заголовке панели подробностей тоже цвета stAddr.
func TestAddrInTitle(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	press(a, r('4'))
	a.render()
	sk := a.socks[0]
	cs := cellsAt(a, fmt.Sprintf("Сокет %s:%d", sk.LocalAddr, sk.LocalPort))
	if cs == nil {
		t.Fatal("заголовок сокета не найден")
	}
	off := len([]rune("Сокет "))
	if cs[off].st.FG != stAddr.FG || cs[0].st.FG == stAddr.FG {
		t.Errorf("цвета заголовка: «С» %d, адрес %d", cs[0].st.FG, cs[off].st.FG)
	}
}

// TestAddrInHistory: адрес в тексте события в панели «История».
func TestAddrInHistory(t *testing.T) {
	a, _ := newTestApp(t, 160, 45)
	press(a, r('9'))
	a.events[0].Details = i18n.T("hist.listen", "tcp 203.0.113.5:8443")
	a.render()
	cs := cellsAt(a, "203.0.113.5:8443")
	if cs == nil {
		t.Fatal("событие не найдено на экране")
	}
	if cs[0].st.FG != stAddr.FG || cs[len("203.0.113.5")].st.FG == stAddr.FG {
		t.Errorf("цвета: адрес %d, порт %d", cs[0].st.FG, cs[len("203.0.113.5")].st.FG)
	}
}

// hasCyrillic сообщает, есть ли в строке кириллица. Слово «русский» —
// название языка в переключателе — пишется по-русски намеренно.
func hasCyrillic(s string) bool {
	s = strings.ReplaceAll(s, "русский", "")
	return strings.ContainsFunc(s, func(r rune) bool { return r >= 0x400 && r <= 0x4FF })
}

// TestEnglishScreens: на английском ни на одном экране нет русского
// текста (демо-данные — латиница), так ловятся забытые в коде строки.
func TestEnglishScreens(t *testing.T) {
	a, _ := newTestAppLang(t, 160, 60, i18n.EN)
	check := func(what string) {
		t.Helper()
		if s := screen(a); hasCyrillic(s) {
			t.Errorf("%s: русский текст на английском экране:\n%s", what, s)
		}
	}
	check("старт")
	for _, k := range "123456" {
		press(a, r(k))
		check("панель " + string(k))
		press(a, Key{Kind: KeyEnter})
		check("подробности панели " + string(k))
		for range 3 {
			press(a, Key{Kind: KeyDown})
			check("подробности, прокрутка " + string(k))
		}
		press(a, Key{Kind: KeyEsc})
	}
	// Все подозрительные процессы: карточка каждого.
	press(a, r('2'))
	for range len(a.susp) {
		press(a, Key{Kind: KeyEnter})
		a.mainOffset = 0
		for range 20 {
			check("карточка процесса")
			press(a, Key{Kind: KeyPgDn})
		}
		press(a, Key{Kind: KeyEsc}, Key{Kind: KeyDown})
	}
	press(a, r('3'), r('t'))
	check("дерево")
	press(a, r('s'))
	check("сортировка")
	press(a, r('?'))
	check("справка")
	press(a, Key{Kind: KeyEsc}, r('/'))
	check("фильтр")
	press(a, Key{Kind: KeyEsc})
	a.w = 60
	check("узкое окно")
}

func TestLangToggle(t *testing.T) {
	a, _ := newTestAppLang(t, 160, 45, i18n.RU)
	if s := screen(a); !strings.Contains(s, "[2] Подозрительные") {
		t.Fatalf("ожидался русский интерфейс:\n%s", s)
	}
	press(a, r('L'))
	if s := screen(a); !strings.Contains(s, "[2] Suspicious") || !strings.Contains(s, "Language: English") {
		t.Errorf("после L ожидался английский:\n%s", s)
	}
	press(a, r('L'))
	if a.lang != i18n.RU {
		t.Errorf("повторное L должно вернуть русский: %s", a.lang)
	}
}

// TestLayoutHeights: при любой высоте окна панели слева не налезают друг
// на друга и не выходят за экран, а у развёрнутой есть строки списка.
func TestLayoutHeights(t *testing.T) {
	a, _ := newTestApp(t, 100, 24)
	for _, exp := range []panelID{pSusp, pPorts, pSys} {
		a.focusPanel(exp)
		for h := a.minHeight(); h <= 80; h++ {
			a.w, a.h = 100, h
			a.render()
			y := 0
			for _, p := range a.visible() {
				r := a.rects[p]
				if r.h == 0 && p == pStatus {
					continue
				}
				if r.y != y || r.h < 1 {
					t.Fatalf("h=%d, развёрнута %d: панель %d %+v (ожидалось y=%d)", h, exp, p, r, y)
				}
				y += r.h
			}
			if y != h-1 {
				t.Fatalf("h=%d: панели занимают %d строк из %d", h, y, h-1)
			}
			if ih := a.rects[exp].h - 2; ih < 1 {
				t.Fatalf("h=%d: у развёрнутой панели %d строк", h, ih)
			}
		}
	}
	// 80×24 — привычный размер терминала: в развёрнутой панели видны
	// строки. Панелей одиннадцать, поэтому на такой высоте их остаётся
	// немного: для тесного терминала есть разворот на весь экран (z).
	a.w, a.h = 80, 24
	a.focusPanel(pSusp)
	a.render()
	if a.rects[pSusp].h < 4 {
		t.Errorf("80×24: высота развёрнутой панели %d", a.rects[pSusp].h)
	}
}

// TestAuditPanel: панель «Результаты аудита» показывает итоги, r запускает
// проверку заново, y копирует команду исправления.
func TestAuditPanel(t *testing.T) {
	a, out := newTestApp(t, 150, 40)
	press(a, r('6'))
	s := screen(a)
	for _, want := range []string{"[6] Результаты аудита", "Пройдено", "UID 0 только у root", "FAIL", "/etc/passwd:"} {
		if !strings.Contains(s, want) {
			t.Errorf("нет %q:\n%s", want, s)
		}
	}
	// Фильтр по тексту фактов.
	press(a, r('/'))
	for _, c := range "cloud-init" {
		press(a, Key{Kind: KeyRune, Rune: c})
	}
	press(a, Key{Kind: KeyEnter})
	if len(a.checks) == 0 {
		t.Fatal("фильтр ничего не нашёл")
	}
	for _, c := range a.checks {
		if !strings.Contains(i18n.Join(" ", c.Evidence...).String()+c.ID, "cloud-init") {
			t.Errorf("лишняя проверка в фильтре: %s", c.ID)
		}
	}
	// Вход по паролю (50-cloud-init.conf) — есть команда исправления.
	idx := -1
	for i, c := range a.checks {
		if c.ID == "ssh_password_auth" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("нет ssh_password_auth")
	}
	a.lists[pAudit].cursor = idx
	out.Reset()
	press(a, r('y'))
	if !strings.Contains(out.String(), "\x1b]52;c;") || a.msgErr {
		t.Errorf("копирование команды: %q %q", out.String(), a.msg)
	}
	// r на панели результатов аудита — повторная проверка, не пересканирование.
	before := a.data.Audit.Time
	time.Sleep(5 * time.Millisecond)
	press(a, r('r'))
	if a.msgErr || !a.data.Audit.Time.After(before) {
		t.Errorf("повторная проверка: %q, время %v → %v", a.msg, before, a.data.Audit.Time)
	}
}

// TestFail2banPanel: панель fail2ban — текущие баны, подробности с
// мини-графиками и командой разбана, y копирует IP.
func TestFail2banPanel(t *testing.T) {
	a, out := newTestApp(t, 160, 50)
	press(a, r('7'))
	if a.focus != pF2B || len(a.bans) == 0 {
		t.Fatalf("фокус %d, банов %d", a.focus, len(a.bans))
	}
	s := screen(a)
	for _, want := range []string{"[7] fail2ban (", "fail2ban запущен", "Попытки по часам", "Включённые jail", "recidive", "Самые активные адреса",
		"fail2ban-client set", "203.0.113.7", "1–9, 0/Tab"} {
		if !strings.Contains(s, want) {
			t.Errorf("на экране нет %q\n%s", want, s)
		}
	}
	out.Reset()
	press(a, r('y'))
	b, _ := a.selBan()
	if want := base64.StdEncoding.EncodeToString([]byte(b.IP)); !strings.Contains(out.String(), want) {
		t.Errorf("y не скопировал IP %q", b.IP)
	}
	// Фильтр по IP.
	press(a, r('/'))
	for _, c := range b.IP {
		press(a, r(c))
	}
	press(a, Key{Kind: KeyEnter})
	if len(a.bans) == 0 || a.bans[0].IP != b.IP {
		t.Errorf("фильтр по IP: %+v", a.bans)
	}
	// Сводка упоминает fail2ban.
	press(a, r('1'))
	if s := screen(a); !strings.Contains(s, "забанено") {
		t.Errorf("в обзоре нет fail2ban:\n%s", s)
	}
}

// TestNoFail2banPanel: без fail2ban панели нет, номера сдвигаются,
// клавиша 9 ничего не делает, окно 80×16 по-прежнему помещается.
func TestNoFail2banPanel(t *testing.T) {
	tree := fakeproc.Demo(time.Now())
	for k := range tree.HostFiles {
		if strings.Contains(k, "fail2ban") {
			delete(tree.HostFiles, k)
		}
	}
	procs := tree.Procs[:0]
	for _, p := range tree.Procs {
		if p.Comm != "fail2ban-server" {
			procs = append(procs, p)
		}
	}
	tree.Procs = procs
	sc, ar, mc, nl := demoEnvTree(t, tree)
	src, err := NewLocalSource(sc, ar, mc, nl != nil, "test", true, i18n.T("tui.source_demo"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Close)
	a := New(Options{Source: src, Out: &bytes.Buffer{}, Lang: i18n.RU})
	a.w, a.h = 160, 45
	a.load()
	s := screen(a)
	// Отключённый fail2ban не оставляет пустого номера.
	if strings.Contains(s, "fail2ban") || a.panelNum(pUFW) != 7 || a.panelNum(pSys) != 8 || !strings.Contains(s, "Сканер") {
		t.Errorf("панели без fail2ban:\n%s", s)
	}
	press(a, r('8'))
	if a.focus != pSys {
		t.Fatalf("8 → %d, нужна «Система»", a.focus)
	}
	press(a, r('0'))
	if a.focus != pMetrics {
		t.Fatalf("0 → %d, нужны «Метрики»", a.focus)
	}
	press(a, Key{Kind: KeyTab})
	if a.focus != pHist {
		t.Fatalf("Tab → %d, нужна «История»", a.focus)
	}
	press(a, Key{Kind: KeyTab})
	if a.focus != pScanner {
		t.Fatal("scanner", a.focus)
	}
	press(a, Key{Kind: KeyTab})
	if a.focus != pStatus {
		t.Errorf("Tab после последней панели: %d", a.focus)
	}
	if a.minHeight() != 14 {
		t.Errorf("минимальная высота без fail2ban: %d", a.minHeight())
	}
}

// osc52 — скопированный через OSC 52 текст из вывода (последний).
func osc52Text(t *testing.T, out string) string {
	t.Helper()
	i := strings.LastIndex(out, "\x1b]52;c;")
	if i < 0 {
		t.Fatalf("нет OSC 52 в выводе %q", out)
	}
	rest := out[i+len("\x1b]52;c;"):]
	rest = rest[:strings.IndexByte(rest, '\a')]
	b, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestCopyContext: y копирует главное значение панели.
func TestCopyContext(t *testing.T) {
	a, out := newTestApp(t, 160, 50)
	// Подозрительные — командная строка процесса.
	press(a, r('y'))
	if got := osc52Text(t, out.String()); got != a.susp[0].Cmdline {
		t.Errorf("процесс: %q", got)
	}
	// Порты — адрес:порт.
	press(a, r('5'), r('y'))
	if e, _ := a.selPort(); osc52Text(t, out.String()) != exposureEndpoint(e) {
		t.Errorf("порт: %q", osc52Text(t, out.String()))
	}
	// Аудит — команда исправления, если она есть.
	press(a, r('6'))
	for i, c := range a.checks {
		if c.FixCommand != "" {
			a.lists[pAudit].cursor = i
			break
		}
	}
	press(a, r('y'))
	if c, _ := a.selCheck(); osc52Text(t, out.String()) != c.FixCommand {
		t.Errorf("аудит: %q", osc52Text(t, out.String()))
	}
	if !strings.Contains(a.msg, "команда исправления") {
		t.Errorf("сообщение: %q", a.msg)
	}
}

// TestCopyMenu: c открывает меню со всем, что можно скопировать; цифра
// копирует пункт и закрывает меню, Esc закрывает без копирования.
func TestCopyMenu(t *testing.T) {
	a, out := newTestApp(t, 160, 50)
	press(a, r('7'), r('c'))
	if a.menu == nil || len(a.menu.items) < 3 {
		t.Fatalf("меню: %+v", a.menu)
	}
	s := screen(a)
	for _, want := range []string{"Копировать", "команда разбана", "активный адрес", "fail2ban-client set"} {
		if !strings.Contains(s, want) {
			t.Errorf("в меню нет %q\n%s", want, s)
		}
	}
	// Клавиши меню не уходят в интерфейс: 7 не переключает панель.
	press(a, Key{Kind: KeyDown})
	out.Reset()
	press(a, r('2'))
	b, _ := a.selBan()
	if a.menu != nil || osc52Text(t, out.String()) != b.UnbanCommand {
		t.Errorf("пункт 2: меню %v, скопировано %q", a.menu != nil, osc52Text(t, out.String()))
	}
	press(a, r('c'), Key{Kind: KeyEsc})
	if a.menu != nil || a.focus != pF2B {
		t.Errorf("Esc: меню %v, фокус %d", a.menu != nil, a.focus)
	}
	// Сводка — копировать нечего.
	press(a, r('1'), r('c'))
	if a.menu != nil || !a.msgErr {
		t.Errorf("меню на сводке: %v %q", a.menu != nil, a.msg)
	}
}

// TestPlainMode: v выводит подробности обычным текстом в основной экран —
// без рамок, цвета и переносов; любая клавиша возвращает интерфейс.
func TestPlainMode(t *testing.T) {
	a, out := newTestApp(t, 80, 30)
	press(a, r('6'))
	var fix string
	for i, c := range a.checks {
		if len(c.FixCommand) > 80 {
			a.lists[pAudit].cursor, fix = i, c.FixCommand
			break
		}
	}
	if fix == "" {
		t.Fatal("нет длинной команды исправления")
	}
	out.Reset()
	press(a, r('v'))
	text := out.String()
	if !a.plain || !strings.Contains(text, "\x1b[?1049l") || !strings.Contains(text, mouseOffSeq) {
		t.Fatalf("не перешли в основной экран: %q", text)
	}
	body := text[strings.Index(text, "\x1b[0m")+len("\x1b[0m"):]
	if !strings.Contains(body, fix+"\r\n") {
		t.Errorf("команда разорвана или не найдена:\n%s", body)
	}
	if strings.ContainsAny(body, "│╭╰") || strings.Contains(body, "\x1b[") {
		t.Errorf("в тексте рамки или цвета:\n%q", body)
	}
	out.Reset()
	press(a, r('x'))
	if a.plain || !strings.Contains(out.String(), "\x1b[?1049h") || !strings.Contains(out.String(), mouseOnSeq) || a.focus != pAudit {
		t.Errorf("возврат: plain=%v %q", a.plain, out.String())
	}
}

// TestMouseToggle: m выключает мышь (работает выделение терминала) и
// включает обратно; после текстового режима выключенная мышь не включается.
func TestMouseToggle(t *testing.T) {
	a, out := newTestApp(t, 120, 40)
	press(a, r('m'))
	if !a.mouseOff || !strings.HasSuffix(out.String(), mouseOffSeq) {
		t.Fatalf("m: %v %q", a.mouseOff, out.String())
	}
	a.msg = ""
	if s := screen(a); !strings.Contains(s, "мышь выкл.") {
		t.Errorf("нет индикатора:\n%s", s)
	}
	press(a, r('v'))
	out.Reset()
	press(a, r('q')) // q в текстовом режиме — возврат, а не выход
	if a.plain || strings.Contains(out.String(), mouseOnSeq) {
		t.Errorf("после текстового режима мышь включилась: %q", out.String())
	}
	press(a, r('m'))
	if a.mouseOff || !strings.HasSuffix(out.String(), mouseOnSeq) {
		t.Errorf("повторное m: %v", a.mouseOff)
	}
}

// TestPlainModeEscapes: текстовый режим выводит данные прямо в терминал,
// поэтому ESC-последовательности из имён и командных строк (их задаёт
// злоумышленник) вырезаются, как и в обычной отрисовке.
func TestPlainModeEscapes(t *testing.T) {
	a, out := newTestApp(t, 120, 40)
	press(a, r('9'))
	a.events[0].Details = i18n.L("evil \x1b]52;c;ZXZpbA==\a \x1b[2J end")
	a.events[0].Key = ""
	out.Reset()
	press(a, r('v'))
	body := out.String()[strings.Index(out.String(), "\x1b[0m")+len("\x1b[0m"):]
	if strings.Contains(body, "\x1b") || strings.Contains(body, "\a") || !strings.Contains(body, "evil") {
		t.Errorf("управляющие символы в текстовом режиме: %q", body)
	}
}

// TestLegacyMouse: мышь в форматах X10 (Terminal.app) и urxvt 1015
// разбирается как мышь, а байты координат не превращаются в клавиши.
func TestLegacyMouse(t *testing.T) {
	// X10: щелчок левой кнопкой в столбце 10, строке 5; отпускание;
	// колесо вниз; затем обычная клавиша q.
	in := []byte{0x1b, '[', 'M', 32 + 0, 32 + 10, 32 + 5, 0x1b, '[', 'M', 32 + 3, 32 + 10, 32 + 5, 0x1b, '[', 'M', 32 + 65, 32 + 3, 32 + 4, 'q'}
	ks := parseKeys(in)
	if len(ks) != 4 {
		t.Fatalf("событий %d: %+v", len(ks), ks)
	}
	if k := ks[0]; k.Kind != KeyMouse || k.Button != 0 || k.X != 9 || k.Y != 4 || !k.Press {
		t.Errorf("щелчок: %+v", k)
	}
	if k := ks[1]; k.Kind != KeyMouse || k.Press {
		t.Errorf("отпускание: %+v", k)
	}
	if k := ks[2]; k.Kind != KeyMouse || k.Button != 65 || !k.Press {
		t.Errorf("колесо: %+v", k)
	}
	if k := ks[3]; k.Kind != KeyRune || k.Rune != 'q' {
		t.Errorf("клавиша после мыши: %+v", k)
	}
	// Щелчок с Shift (модификатор 4) — та же кнопка.
	if k := parseKeys([]byte{0x1b, '[', 'M', 32 + 4, 33, 33})[0]; k.Kind != KeyMouse || k.Button != 0 || !k.Press {
		t.Errorf("Shift+щелчок: %+v", k)
	}
	// urxvt 1015.
	ks = parseKeys([]byte("\x1b[32;10;5M\x1b[35;10;5M\x1b[97;3;4M"))
	if len(ks) != 3 || ks[0].Kind != KeyMouse || ks[0].X != 9 || ks[0].Y != 4 || !ks[0].Press || ks[1].Press || ks[2].Button != 65 {
		t.Errorf("urxvt: %+v", ks)
	}
	// Обрезанная последовательность не порождает клавиш.
	if k := parseKeys([]byte{0x1b, '[', 'M', 32}); len(k) != 1 || k[0].Kind != KeyUnknown {
		t.Errorf("обрезанная: %+v", k)
	}
	// Щелчок в X10 действительно выбирает панель.
	a, _ := newTestApp(t, 160, 45)
	screen(a) // координаты панелей появляются при отрисовке
	pr := a.rects[pProcs]
	for _, k := range parseKeys([]byte{0x1b, '[', 'M', 32, byte(32 + pr.x + 4), byte(32 + pr.y + 1)}) {
		a.handleKey(k)
	}
	if a.focus != pProcs {
		t.Errorf("щелчок X10 не выбрал панель: %d", a.focus)
	}
}

// TestMetricsPanel: панель «Метрики» показывает ряды, подробности —
// график и текущие значения, клавиша w меняет окно.
func TestMetricsPanel(t *testing.T) {
	sc, ar, mc, nl := demoEnv(t)
	// Два замера: по разнице счётчиков считаются проценты и скорости.
	now := time.Now()
	if _, err := mc.Collect(now); err != nil {
		t.Fatal(err)
	}
	if _, err := mc.Collect(now.Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	src, err := NewLocalSource(sc, ar, mc, nl != nil, "test", true, i18n.T("tui.source_demo"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Close)
	a := New(Options{Source: src, Out: &bytes.Buffer{}, Lang: i18n.RU})
	a.w, a.h = 170, 50
	a.load()
	if !a.hasMetrics() {
		t.Fatal("панель метрик не появилась")
	}
	press(a, r('0'), Key{Kind: KeyTab}) // одиннадцатая панель
	if a.focus != pMetrics {
		t.Fatalf("0 → %d, нужны «Метрики»", a.focus)
	}
	s := screen(a)
	for _, want := range []string{"[11] Метрики", "Процессор, %", "Steal"} {
		if !strings.Contains(s, want) {
			t.Errorf("на экране нет %q:\n%s", want, s)
		}
	}
	// В «Сводке» — строка «Ресурсы» с текущими значениями.
	press(a, r('1'))
	if sv := screen(a); !strings.Contains(sv, "Ресурсы") || !strings.Contains(sv, "steal") {
		t.Errorf("в сводке нет строки ресурсов:\n%s", sv)
	}
	press(a, r('0'), Key{Kind: KeyTab})
	// Подробности выбранного ряда: график и разделы.
	press(a, Key{Kind: KeyEnter})
	s = screen(a)
	for _, want := range []string{"График за окно", "Разделы", "/var"} {
		if !strings.Contains(s, want) {
			t.Errorf("в подробностях нет %q:\n%s", want, s)
		}
	}
	// w переключает окно: час → сутки.
	press(a, r('w'))
	if a.mrange != "24h" {
		t.Errorf("окно после w: %q", a.mrange)
	}
	if !strings.Contains(screen(a), "сутки") {
		t.Errorf("окно не показано:\n%s", screen(a))
	}
	// Признак заполненного раздела виден в «Системе».
	if !strings.Contains(screen(a), "Метрики") {
		t.Error("панель метрик исчезла")
	}
	a.focusPanel(pSys)
	found := false
	for _, f := range a.data.System {
		if f.ID == "disk_almost_full" {
			found = true
		}
	}
	if !found {
		t.Error("признак disk_almost_full из метрик не попал в системные находки")
	}
}

func TestSectionPanelOrder(t *testing.T) {
	a, _ := newTestApp(t, 120, 35)
	a.load()
	a.data.Status.Panels = &view.Panels{Logins: true, Learning: true, Changes: true, Timeline: true}
	a.data.Status.Fail2ban = &view.Fail2banBrief{}
	want := []panelID{pStatus, pSusp, pProcs, pNet, pPorts, pLoad, pUFW, pSys, pAudit,
		pAuth, pF2B, pLearning, pMetrics, pHist, pChanges, pTimeline, pScanner}
	if got := a.visible(); !slices.Equal(got, want) {
		t.Fatalf("порядок панелей %v, ожидался %v", got, want)
	}
}

func TestNetworkPanelOrder(t *testing.T) {
	a, _ := newTestApp(t, 80, 24)
	a.load()
	panels := []panelID{pNet, pPorts, pLoad, pUFW}
	for i, active := range panels {
		press(a, r('4'+rune(i)))
		s := screen(a)
		if a.focus != active || a.err != nil {
			t.Fatal(active, a.focus, a.err)
		}
		prev := -1
		for j, p := range panels {
			label := fmt.Sprintf("[%d] %s", 4+j, a.panelTitle(p))
			pos := strings.Index(s, label)
			if pos <= prev || strings.Count(s, label) != 1 || strings.Contains(s, "› "+label) != (p == active) {
				t.Fatalf("нарушен порядок или выбор %s:\n%s", label, s)
			}
			prev = pos
		}
		press(a, Key{Kind: KeyTab})
		if want := []panelID{pPorts, pLoad, pUFW, pSys}[i]; a.focus != want {
			t.Fatalf("Tab от %v → %v, ожидалась %v", active, a.focus, want)
		}
		press(a, Key{Kind: KeyBackTab})
		if a.focus != active {
			t.Fatal("Shift+Tab", active, a.focus)
		}
	}
	screen(a)
	row := a.rects[pLoad]
	press(a, Key{Kind: KeyMouse, Button: 0, Press: true, X: 3, Y: row.y})
	if a.focus != pLoad || !strings.Contains(screen(a), "› [6] Сетевая нагрузка") {
		t.Fatal("не выбрана строка сетевой нагрузки")
	}
	press(a, Key{Kind: KeyEnter}, Key{Kind: KeyMouse, Button: 0, Press: true, X: 3, Y: row.y})
	if a.inMain || a.focus != pLoad {
		t.Fatal("клик по активной строке не вернул фокус")
	}
}

func TestPanelOrderWithoutOptionalSources(t *testing.T) {
	a, _ := newTestApp(t, 80, 24)
	a.focus = pNet
	a.load()
	a.data.Status.Net = nil
	a.data.Status.Metrics = nil
	a.data.Status.Fail2ban = nil
	a.data.Status.Panels = &view.Panels{}
	if got := a.visible(); !slices.Equal(got, []panelID{pStatus, pSusp, pProcs, pNet, pPorts, pUFW, pSys, pAudit, pHist, pScanner}) {
		t.Fatal(got)
	}
	for _, height := range []int{a.minHeight(), 24} {
		a.h = height
		s := screen(a)
		if !strings.Contains(s, "[6] UFW") || strings.Contains(s, "Сетевая нагрузка") || a.rects[pNet].h < 3 {
			t.Fatal(s)
		}
	}
}

// TestNetLoadPanel: панель «Сетевая нагрузка» показывает порты,
// источники и счётчики, сводный признак виден в «Сводке».
func TestNetLoadPanel(t *testing.T) {
	sc, ar, mc, nl := demoEnv(t)
	now := time.Now()
	// Два замера счётчиков и два сканирования: признакам нужно
	// удержание, а по соединениям — два сканирования подряд.
	if _, err := mc.Collect(now); err != nil {
		t.Fatal(err)
	}
	if _, err := mc.Collect(now.Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	src, err := NewLocalSource(sc, ar, mc, nl != nil, "test", true, i18n.T("tui.source_demo"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Close)
	a := New(Options{Source: src, Out: &bytes.Buffer{}, Lang: i18n.RU})
	a.w, a.h = 170, 52
	if err := src.Rescan(); err != nil {
		t.Fatal(err)
	}
	a.load()
	if !a.hasNet() {
		t.Fatal("панель сетевой нагрузки не появилась")
	}
	press(a, r('6'))
	s := screen(a)
	for _, want := range []string{"[6] Сетевая нагрузка", "443", "Источники соединений", "Счётчики ядра", "203.0.113"} {
		if !strings.Contains(s, want) {
			t.Errorf("на экране нет %q:\n%s", want, s)
		}
	}
	// Доверенная сеть помечена и не даёт признака (в списке источников
	// она может быть ниже видимой области, поэтому проверяем данные).
	var trusted string
	for _, src := range a.data.Net.TopSources {
		if src.Trusted {
			trusted = src.Addr
		}
	}
	if trusted == "" {
		t.Error("доверенный источник не помечен")
	}
	a.focusPanel(pSys)
	for _, f := range a.data.System {
		if f.Path == trusted {
			t.Errorf("признак по доверенному источнику: %+v", f)
		}
	}
	// В «Сводке» — строка сети с числом признаков.
	press(a, r('1'))
	if sv := screen(a); !strings.Contains(sv, "сеть:") {
		t.Errorf("в сводке нет строки сети:\n%s", sv)
	}
	// Признаки сетевой нагрузки попали в системные находки.
	a.focusPanel(pSys)
	var ids []string
	for _, f := range a.data.System {
		if strings.HasPrefix(f.ID, "net_") {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		t.Error("признаков net_* в системных находках нет")
	}
}

func TestSelfCheckInLocalOverview(t *testing.T) {
	sc := demoScanner(t)
	m := selfcheck.New(selfcheck.Options{HostRoot: t.TempDir(), Executable: "/missing", Progress: sc.LastSuccess, Interval: time.Hour, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	sc.SetSelfCheck(m)
	src, err := NewLocalSource(sc, nil, nil, false, "test", false, i18n.L("test"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	d, err := src.Fetch()
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Status.Warnings) == 0 {
		t.Fatal("self-check warning lost")
	}
	found := false
	for _, f := range d.System {
		if f.ID == "self_check_unavailable" {
			found = true
		}
	}
	if !found {
		t.Fatal("self-check finding lost")
	}
	a := New(Options{Source: src, Lang: i18n.RU})
	a.data = d
	b := &lb{w: 200, lang: i18n.RU}
	a.overview(b)
	if !strings.Contains(fmt.Sprint(b.lines), "Самоконтроль") {
		t.Fatal("overview hides warning")
	}
}

func TestUFWPanelAndPIDTiming(t *testing.T) {
	a, out := newTestApp(t, 160, 55)
	if a.data.UFW == nil || a.data.UFW.State != "enabled" {
		t.Fatal("missing local UFW report")
	}
	press(a, r('8'))
	if a.focus != pUFW || a.panelNum(pF2B)+1 != a.panelNum(pUFW) {
		t.Fatal("UFW not after fail2ban")
	}
	text := screen(a)
	for _, want := range []string{"[8] UFW", "Политика входящего трафика", "DROP", "Сохранённая конфигурация UFW"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s", want)
		}
	}
	for i, f := range a.ufwFiles {
		if f.Path == "/etc/ufw/user.rules" {
			a.lists[pUFW].cursor = i + 1
			break
		}
	}
	if text = screen(a); !strings.Contains(text, "--dport 22") {
		t.Fatal("selected rule content missing")
	}
	out.Reset()
	press(a, r('y'))
	if copied := osc52Text(t, out.String()); copied != "/etc/ufw/user.rules" {
		t.Fatal(copied)
	}
	out.Reset()
	press(a, r('Y'))
	if copied := osc52Text(t, out.String()); !strings.Contains(copied, "/etc/ufw/user.rules") {
		t.Fatal(copied)
	}
	a.data.Status.Warnings = []i18n.Msg{i18n.T("rule.rootkit_sweep_running.title", "00:02:15", "00:05:40", 28)}
	a.focusPanel(pStatus)
	if text = screen(a); !strings.Contains(text, "00:02:15") || !strings.Contains(text, "00:05:40") {
		t.Fatal("PID timers missing from overview")
	}
}

func TestLocalActivePanel(t *testing.T) {
	a, _ := newTestApp(t, 140, 40)
	a.load()
	d := a.data
	if len(d.Procs) == 0 || d.System != nil || d.Audit != nil || d.Metrics != nil || !a.hasMetrics() {
		t.Fatal("unexpected work on first panel")
	}
	a.load()
	if a.data != d {
		t.Fatal("unchanged process list rebuilt")
	}
	for _, p := range []panelID{pNet, pPorts, pUFW, pF2B, pMetrics, pHist, pSys, pAudit, pLoad, pProcs, pStatus, pSusp} {
		a.focusPanel(p)
		if a.err != nil || a.data.panel != p || p != pStatus && a.count(p) == 0 {
			t.Fatalf("panel %v not loaded: %v", p, a.err)
		}
		if p != pSusp && p != pProcs && a.data.Procs != nil {
			t.Fatalf("unexpected processes on %v", p)
		}
		a.render()
	}
}

func TestDashboardAcrossSizesAndModes(t *testing.T) {
	a, out := newTestApp(t, 80, 24)
	a.focus = pStatus
	a.load()
	for _, size := range [][2]int{{80, 24}, {120, 35}, {160, 45}} {
		a.w, a.h = size[0], size[1]
		for range 3 {
			s := screen(a)
			for _, text := range []string{"CRITICAL", "HIGH", "⚠", "Обзор", "Процессы", "Сеть", "Безопасность", "Ресурсы", "История", "Сканер"} {
				if !strings.Contains(s, text) {
					t.Fatal(size, text, s)
				}
			}
			for range 5 {
				press(a, r('P'))
				if !strings.Contains(screen(a), "CRITICAL") {
					t.Fatal("profile hid critical")
				}
			}
			press(a, r('D'))
		}
	}
	press(a, r('['))
	if a.focus != pScanner || !strings.Contains(screen(a), "RSS") {
		t.Fatal(screen(a))
	}
	a.draw()
	out.Reset()
	a.draw()
	if out.Len() != 0 {
		t.Fatal("unchanged frame")
	}
	press(a, r(']'), Key{Kind: KeyEnter})
	if a.focus != pSusp {
		t.Fatal("overview link", a.focus)
	}
	press(a, r('3'), Key{Kind: KeyDown})
	before, _ := a.selectedProc()
	press(a, r('s'))
	if p, _ := a.selectedProc(); p.Key != before.Key {
		t.Fatal("selection moved", p.Key, before.Key)
	}
	for i, p := range a.data.Procs {
		if p.Key == before.Key {
			a.data.Procs = append(a.data.Procs[:i], a.data.Procs[i+1:]...)
			break
		}
	}
	a.rebuild()
	if !strings.Contains(a.msg, before.Key) {
		t.Fatal(a.msg)
	}
}

func TestMetricDisplayAndEarlyPeak(t *testing.T) {
	a := New(Options{})
	now := time.Now()
	pts := []metrics.Point{{T: now, Avg: 12, Max: 99}, {T: now.Add(time.Second), Avg: 12, Max: 13}, {T: now.Add(time.Minute), Avg: 12, Max: 13}}
	for _, rng := range []string{metrics.RangeDay, metrics.RangeMonth} {
		a.data = &Data{Metrics: &metrics.View{Now: &metrics.Sample{}, Range: rng, Current: map[string]float64{"cpu": 87}, Series: map[string][]metrics.Point{"cpu": pts}}}
		a.buildMetrics()
		row := a.mrows[0]
		if row.Avg != 12 || a.metricNow(row) != "87.0" {
			t.Fatal(row)
		}
		delete(a.data.Metrics.Current, "cpu")
		if a.metricNow(row) != "—" {
			t.Fatal("missing now")
		}
	}
	if got := []rune(metricSpark(pts, 4)); len(got) != 4 || got[0] != '█' || got[1] != '·' {
		t.Fatal(string(got))
	}
	if got := []rune(spark([]int{0, 60, 0, 1, 1, 1, 1, 1}, 2)); got[0] != '█' {
		t.Fatal(string(got))
	}
}
