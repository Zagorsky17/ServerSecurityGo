// Пакет scanner связывает сбор данных (procfs), анализ (detect) и
// историю (history): периодически делает снимок процессов и хранит
// последний результат для веб-интерфейса.
//
// Сканер только читает: он не завершает процессы, не удаляет файлы и не
// блокирует соединения.
package scanner

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/advanced"
	"github.com/Zagorsky17/ServerSecurityGo/internal/authlog"
	"github.com/Zagorsky17/ServerSecurityGo/internal/baseline"
	"github.com/Zagorsky17/ServerSecurityGo/internal/detect"
	"github.com/Zagorsky17/ServerSecurityGo/internal/exposure"
	"github.com/Zagorsky17/ServerSecurityGo/internal/fail2ban"
	"github.com/Zagorsky17/ServerSecurityGo/internal/fsinspect"
	"github.com/Zagorsky17/ServerSecurityGo/internal/history"
	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/integrity"
	"github.com/Zagorsky17/ServerSecurityGo/internal/investigate"
	"github.com/Zagorsky17/ServerSecurityGo/internal/learning"
	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
	"github.com/Zagorsky17/ServerSecurityGo/internal/netload"
	"github.com/Zagorsky17/ServerSecurityGo/internal/procfs"
	"github.com/Zagorsky17/ServerSecurityGo/internal/redact"
	"github.com/Zagorsky17/ServerSecurityGo/internal/rootkit"
	"github.com/Zagorsky17/ServerSecurityGo/internal/selfcheck"
	"github.com/Zagorsky17/ServerSecurityGo/internal/telemetry"
	"github.com/Zagorsky17/ServerSecurityGo/internal/ufw"
)

// Options — параметры сканера.
type Options struct {
	// Quick оставляет тяжёлые обходы неполными, сохраняя их предупреждения.
	Quick     bool
	Advanced  *advanced.Runner
	Learning  *learning.Tracker
	Inventory *fsinspect.Runner
	Auth      *authlog.Collector
	Recent    bool
	FS        *procfs.FS
	Detect    detect.Config
	History   *history.Store
	Interval  time.Duration
	Logger    *slog.Logger
	// BeforeScan вызывается перед каждым сканированием (демо-режим
	// использует его, чтобы «оживлять» поддельные процессы).
	BeforeScan func()
	// Hostname переопределяет имя хоста (для демо).
	Hostname string
	// Demo — данные поддельные: предупреждения о правах неактуальны.
	Demo bool
	// LogDays — за сколько дней разбирать журнал fail2ban
	// (SSG_AUTH_LOG_DAYS); 0 — fail2ban.DefaultDays.
	LogDays int
	// NetLoad — наблюдение за сетевой нагрузкой: отчёт строится по
	// таблицам сокетов этого сканирования, счётчики ядра снимает
	// горутина метрик. nil — наблюдение выключено.
	NetLoad *netload.Monitor
	// Metrics — метрики сервера: их признаки (steal_high,
	// disk_almost_full) попадают в системные находки, а оттуда в
	// историю, «Систему» и scan. nil — сбор метрик выключен.
	Metrics   MetricsSource
	Rootkit   *rootkit.Checker
	Integrity *integrity.Runner
}

// MetricsSource — то, что сканеру нужно от метрик: сборщик работает
// своей горутиной с другим интервалом, сканирование только забирает
// готовые признаки.
type MetricsSource interface {
	Findings() []model.SystemFinding
}

// Scanner — периодический сканер процессов.
type Scanner struct {
	scans           telemetry.Meter
	backgroundTasks []*telemetry.Meter
	usage           processUsage
	recent          *model.RecentReport
	opt             Options
	mu              sync.RWMutex
	snap            *model.Snapshot
	lastSuccess     time.Time
	owners          integrity.OwnerCache
	combined        *model.Snapshot
	combinedSelf    []model.SystemFinding
	taskNotice      i18n.Msg
	self            *selfcheck.Monitor
	baselines       *baseline.Monitor
	seq             atomic.Uint64
	rescan          chan struct{}
	scanMu          sync.Mutex // сканирования не должны пересекаться
	f2b             *fail2ban.Collector
	// sockDropped — сколько сокетов не вошло в предел на этом
	// сканировании (под scanMu: сканирования не пересекаются).
	sockDropped      int
	packetIncomplete bool
	netIssues        []i18n.Msg
}

// New создаёт сканер.
func New(opt Options) *Scanner {
	if opt.Interval <= 0 {
		opt.Interval = 30 * time.Second
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	opt.Detect.ScanInterval = opt.Interval
	s := &Scanner{opt: opt, rescan: make(chan struct{}, 1), f2b: fail2ban.NewCollector()}
	if opt.Recent {
		s.recent = &model.RecentReport{Incomplete: true, Warnings: []i18n.Msg{i18n.T("warn.recent_pending")}}
	}
	s.usage.sample()
	return s
}

// SetMetrics подключает метрики после создания сканера (их сборщик
// создаётся отдельно, со своим интервалом и каталогом данных).
func (s *Scanner) SetMetrics(m MetricsSource) { s.opt.Metrics = m }

// SetSelfCheck вызывается до запуска фоновых задач.
func (s *Scanner) SetSelfCheck(m *selfcheck.Monitor) { s.self = m }

func (s *Scanner) LastSuccess() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSuccess
}

func (s *Scanner) Healthy(now time.Time) bool {
	return selfcheck.Fresh(now, s.LastSuccess(), s.opt.Interval)
}

func (s *Scanner) SelfFindings() []model.SystemFinding {
	if s.self == nil {
		return nil
	}
	return s.self.Findings()
}

// Snapshot возвращает последний снимок (nil до первого сканирования).
func (s *Scanner) Snapshot() *model.Snapshot {
	findings := s.SelfFindings()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap == nil || len(findings) == 0 && s.recent == nil && s.taskNotice.IsZero() {
		return s.snap
	}
	if s.combined != nil && s.combined.Seq == s.snap.Seq && s.combined.Recent == s.recent && reflect.DeepEqual(s.combinedSelf, findings) {
		return s.combined
	}
	out := *s.snap
	out.Recent = s.recent
	if len(findings) > 0 {
		out.System = append(out.System[:len(out.System):len(out.System)], findings...)
		out.Warnings = out.Warnings[:len(out.Warnings):len(out.Warnings)]
		for _, f := range findings {
			out.Warnings = append(out.Warnings, f.Title)
		}
	}
	if !s.taskNotice.IsZero() {
		out.Warnings = append(out.Warnings[:len(out.Warnings):len(out.Warnings)], s.taskNotice)
	}
	s.combined, s.combinedSelf = &out, findings
	return &out
}

// Inventory возвращает последний инвентарь, не дожидаясь следующего скана процессов.
func (s *Scanner) Inventory() *model.FileInventory {
	if s.opt.Inventory == nil {
		return nil
	}
	return s.opt.Inventory.Report()
}

// InventoryUpdates используется единственным исполнителем аудита.
func (s *Scanner) InventoryUpdates() <-chan struct{} {
	if s.opt.Inventory == nil {
		return nil
	}
	return s.opt.Inventory.Updates()
}

// History возвращает хранилище истории.
func (s *Scanner) History() *history.Store { return s.opt.History }

// Interval возвращает период сканирования.
func (s *Scanner) InventoryInterval() time.Duration {
	if s.opt.Inventory != nil {
		return s.opt.Inventory.Interval()
	}
	return 0
}

func (s *Scanner) Interval() time.Duration { return s.opt.Interval }

// Rescan просит выполнить внеочередное сканирование (не блокирует).
func (s *Scanner) Rescan() {
	select {
	case s.rescan <- struct{}{}:
	default:
	}
}

// Run выполняет сканирование сразу и затем по таймеру до отмены ctx.
func (s *Scanner) Run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	startTasks := !s.opt.Quick
	if s.self != nil {
		workers.Add(1)
		go func() { defer workers.Done(); s.self.Run(ctx) }()
	}
	t := time.NewTicker(s.opt.Interval)
	defer t.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.scanOnce(ctx); err != nil && ctx.Err() == nil {
			s.opt.Logger.Error(i18n.S("log.scan_error"), "err", err)
		} else if startTasks && ctx.Err() == nil {
			startTasks = false
			workers.Add(1)
			go func() { defer workers.Done(); s.background(ctx) }()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.rescan:
		}
	}
}

// ScanOnce выполняет одно полное сканирование.
func (s *Scanner) ScanOnce() (*model.Snapshot, error) { return s.scanOnce(context.Background()) }
func (s *Scanner) scanOnce(runCtx context.Context) (result *model.Snapshot, scanErr error) {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	s.scans.Start(i18n.T("tui.panel.procs"), s.opt.Interval)
	defer func() { s.scans.Finish(scanErr != nil) }()
	if s.opt.BeforeScan != nil {
		s.opt.BeforeScan()
	}
	start := time.Now()
	s.sockDropped = 0
	s.packetIncomplete = false
	snap, err := s.collect(runCtx, start)
	if err != nil {
		return nil, err
	}

	hist := s.opt.History
	// Поверхность атаки оценивается до анализа процессов: правило
	// exposure берёт из неё опасные публичные порты.
	addrs := s.opt.FS.LocalAddrs()
	snap.Exposure = exposure.Build(exposure.Input{Procs: snap.Processes, Sockets: snap.Sockets, Addrs: addrs,
		HostRoot: s.opt.FS.HostRoot, Allowed: s.opt.Detect.Allowed})
	if s.sockDropped > 0 {
		s.netIssues = append(s.netIssues, i18n.T("warn.table_dropped", s.sockDropped))
	}
	if len(s.netIssues) > 0 {
		snap.Exposure.Incomplete = true
		snap.Exposure.Warnings = append(snap.Exposure.Warnings, s.netIssues...)
	}
	snap.Warnings = append(snap.Warnings, snap.Exposure.Warnings...)
	paths := map[string]bool{}
	for _, p := range snap.Processes {
		paths[p.Exe] = true
	}
	owners, ownerErr := s.owners.Lookup(runCtx, s.opt.FS.HostRoot, paths)
	if runCtx.Err() != nil {
		return nil, runCtx.Err()
	}
	hist.Observe(start, snap.Processes)
	ctx := &detect.Context{Owners: owners, Cfg: s.opt.Detect, ByPID: pidMap(snap.Processes), Counters: hist.Counters, Now: start, Exposed: exposedByInode(snap.Exposure)}
	advancedMissing := 0
	if s.opt.Advanced != nil {
		advancedMissing = s.opt.Advanced.Apply(snap.Processes)
	}
	detect.Analyze(snap.Processes, ctx)
	snap.System = append(detect.SystemChecksWithContext(s.opt.FS.HostRoot, start, s.opt.Detect, owners, snap.Processes), exposure.SystemFindings(snap.Exposure)...)
	if ownerErr != nil {
		snap.System = append(snap.System, model.SystemFinding{Path: "/var/lib/dpkg", Risk: model.RiskInfo, Finding: model.Finding{ID: "package_ownership_unavailable", Title: i18n.T("rule.package_ownership_unavailable.title"), Category: model.CatInfo, Recommendation: i18n.T("rule.package_ownership_unavailable.rec")}})
	}
	if snap.Exposure.Incomplete {
		snap.System = append(snap.System, model.SystemFinding{Risk: model.RiskInfo, Finding: model.Finding{ID: "network_inventory_unavailable", Category: model.CatInfo, Title: i18n.T("warn.table_incomplete"), Evidence: s.netIssues}})
	}
	if s.packetIncomplete {
		snap.System = append(snap.System, model.SystemFinding{Risk: model.RiskInfo, Finding: model.Finding{ID: "packet_inventory_unavailable", Category: model.CatInfo, Title: i18n.T("warn.packet_incomplete")}})
	}
	snap.System = append(snap.System, detect.PromiscuousInterfaces(s.opt.FS.HostRoot, snap.Processes, owners)...)
	if s.opt.Advanced != nil {
		af := s.opt.Advanced.Findings()
		if advancedMissing > 0 {
			af = append(af, model.SystemFinding{Risk: model.RiskInfo, Finding: model.Finding{ID: "advanced_process_pending", Category: model.CatInfo, Title: i18n.T("warn.advanced_process_pending", advancedMissing)}})
		}
		snap.System = append(snap.System, af...)
		for _, p := range snap.Processes {
			for i := range p.Findings {
				if p.Findings[i].ID == "web_spawns_shell" {
					n := 0
					for _, f := range af {
						if f.ID == "webshell_pattern" && n < 5 {
							p.Findings[i].Evidence = append(p.Findings[i].Evidence, i18n.T("ev.webshell_related", f.Path))
							n++
						}
					}
				}
			}
		}
	}
	snap.UFW = ufw.Read(s.opt.FS.HostRoot)
	// fail2ban: из журнала читаются только новые строки, а сводка
	// пересчитывается, лишь когда что-то изменилось (и не чаще раза в
	// минуту без изменений).
	var f2bFindings []model.SystemFinding
	snap.Fail2ban, f2bFindings = s.f2b.Build(fail2ban.Input{HostRoot: s.opt.FS.HostRoot, Procs: snap.Processes, Exposure: snap.Exposure,
		Now: start, Days: s.opt.LogDays, Allowed: s.opt.Detect.Allowed})
	snap.System = append(snap.System, f2bFindings...)
	if m := s.opt.Metrics; m != nil {
		snap.System = append(snap.System, m.Findings()...)
	}
	// Сетевая нагрузка: таблицы сокетов уже прочитаны, остаётся собрать
	// агрегаты по портам и источникам и сверить их с порогами.
	if nl := s.opt.NetLoad; nl != nil {
		snap.NetLoad = nl.Build(netload.Input{Now: start, Incomplete: snap.Exposure.Incomplete, Sockets: snap.Sockets, Dropped: s.sockDropped, Addrs: addrs})
		snap.System = append(snap.System, nl.Findings()...)
	}
	if s.opt.Rootkit != nil {
		snap.System = append(snap.System, s.opt.Rootkit.Check(runCtx)...)
	}
	if s.opt.Inventory != nil {
		snap.Inventory = s.opt.Inventory.Report()
		snap.System = append(snap.System, s.opt.Inventory.Findings()...)
	}
	if s.opt.Integrity != nil {
		snap.System = append(snap.System, s.opt.Integrity.Findings()...)
	}
	if s.baselines != nil {
		snap.System = append(snap.System, s.baselines.PortFindings(snap)...)
	}
	for _, f := range snap.System {
		if f.Incomplete() {
			snap.Warnings = append(snap.Warnings, f.Title)
		}
	}
	if s.opt.Auth != nil {
		snap.Auth = s.opt.Auth.Build(start, snap.Processes)
		snap.System = append(snap.System, snap.Auth.Findings...)
		snap.Warnings = append(snap.Warnings, snap.Auth.Warnings...)
	}
	events := hist.Record(start, snap.Processes, snap.System)
	investigate.Attach(snap, hist.Events(2000)...)
	if s.opt.Learning != nil {
		snap.Learning = s.opt.Learning.Observe(start, snap.Processes)
	}

	snap.Stats = stats(snap)
	snap.Duration = time.Since(start)
	snap.Seq = s.seq.Add(1)

	for _, e := range events {
		// В журнал пишем только факт и уровень, без командной строки.
		if (e.Type == model.EvStarted || e.Type == model.EvRiskUp || e.Type == model.EvSystem) && e.Risk >= model.RiskHigh {
			s.opt.Logger.Warn(i18n.S("log.high_risk"), "type", e.Type, "pid", e.PID, "name", e.Name, "risk", e.Risk.String(), "key", e.Key)
		}
	}
	s.opt.Logger.Debug(i18n.S("log.scan_done"), "processes", len(snap.Processes), "duration", snap.Duration.Round(time.Millisecond).String(), "events", len(events))

	s.mu.Lock()
	s.snap = snap
	s.lastSuccess = time.Now()
	s.mu.Unlock()
	return s.Snapshot(), nil
}

// exposedByInode — опасные публичные порты по inode сокета (для правила
// exposure). Указатели ссылаются на элементы rep.Entries, которые после
// построения отчёта не меняются.
func exposedByInode(rep *model.ExposureReport) map[uint64]*model.Exposure {
	m := map[uint64]*model.Exposure{}
	for i := range rep.Entries {
		if e := &rep.Entries[i]; e.Inode != 0 && e.FindingID != "" {
			m[e.Inode] = e
		}
	}
	return m
}

func pidMap(procs []*model.Process) map[int]*model.Process {
	m := make(map[int]*model.Process, len(procs))
	for _, p := range procs {
		m[p.PID] = p
	}
	return m
}

// Бюджет одного сканирования на данные, которые задают сами процессы.
// Лимиты одного процесса (procfs.Limits) не спасают от тысяч процессов:
// когда общий бюджет исчерпан, остальные читаются с минимальными
// лимитами. Обрезка командной строки видна как признак cmdline_truncated.
// Переменные, а не константы — чтобы тест мог уменьшить бюджет.
var (
	// Обычному серверу хватает десятков КБ; 2 МБ — запас для Java и
	// контейнеров. Правила и маскирование секретов проходят по строке
	// регулярными выражениями, и бюджет ограничивает ещё и время
	// сканирования (≈1 с на 2 МБ).
	scanCmdlineBudget = 2 << 20 // байт командных строк на сканирование
	minCmdline        = 512     // столько читается и после исчерпания бюджета
	scanEnvBudget     = 32 << 20
	scanMapsBudget    = 32 << 20
	scanFilesBudget   = 50_000 // записей Process.Files на сканирование
)

// collect читает все процессы и сокеты.
func (s *Scanner) collect(ctx context.Context, now time.Time) (*model.Snapshot, error) {
	fs := s.opt.FS
	pids, err := fs.PIDs()
	if err != nil {
		return nil, i18n.Errorf("err.read_path", fs.Root, err)
	}
	boot, err := fs.BootTime()
	if err != nil {
		s.opt.Logger.Warn(i18n.S("log.boot_time"), "err", err)
	}
	users := fs.Users()
	memTotal := fs.MemTotal()

	snap := &model.Snapshot{Time: now, ByKey: map[string]*model.Process{}}
	snap.Host = s.hostInfo(boot, memTotal)

	raws := make([]*procfs.Raw, 0, len(pids))
	readErrors := 0
	bpfBudget := 2048
	cmdBudget, filesBudget, mapsBudget, envBudget := scanCmdlineBudget, scanFilesBudget, scanMapsBudget, scanEnvBudget
	for _, pid := range pids {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lim := procfs.Limits{BPF: min(bpfBudget, 128), Cmdline: min(fs.MaxCmdline, max(cmdBudget, minCmdline)), Files: min(fs.MaxFiles, filesBudget), Maps: min(1<<20, max(0, mapsBudget)), Env: min(8<<20, max(0, envBudget))}
		if fs.MaxCmdline <= 0 {
			lim.Cmdline = min(procfs.DefaultMaxCmdline, max(cmdBudget, minCmdline))
		}
		raw, err := fs.ReadProcessLimits(pid, boot, lim)
		if err != nil {
			if !errors.Is(err, procfs.ErrGone) {
				readErrors++
			}
			continue
		}
		p := raw.Proc
		bpfBudget -= raw.BPFReads
		mapsBudget -= raw.MapsBytes
		envBudget -= raw.EnvBytes
		for _, a := range raw.RawArgs {
			cmdBudget -= len(a) + 1
		}
		filesBudget -= len(p.Files)
		if name, ok := users[p.UID]; ok {
			p.User = name
		} else {
			p.User = strconv.Itoa(p.UID)
		}
		// Маскируем секреты сразу и отбрасываем исходные аргументы. Затереть
		// их байты в памяти Go не позволяет (строки неизменяемы, сборщик
		// мусора их не обнуляет): маскирование защищает интерфейс, историю
		// и журналы, но не память процесса. Поэтому в юните LimitCORE=0 —
		// при падении службы дамп памяти с секретами не создаётся.
		p.Args = redact.Args(raw.RawArgs)
		p.Cmdline = redact.Join(p.Args)
		clear(raw.RawArgs)
		raw.RawArgs = nil
		if p.Args == nil {
			p.Args = []string{}
		}
		if memTotal > 0 {
			p.MemPercent = float64(p.RSSBytes) / float64(memTotal) * 100
		}
		// Старые ядра без PF_KTHREAD в выводе: потомки kthreadd (PID 2)
		// без exe и cmdline — потоки ядра.
		if !p.Kernel && p.PPID == 2 && p.Exe == "" && len(p.Args) == 0 {
			p.Kernel = true
		}
		raws = append(raws, raw)
	}

	procs := make([]*model.Process, len(raws))
	byPID := make(map[int]*model.Process, len(raws))
	for i, r := range raws {
		procs[i] = r.Proc
		byPID[r.Proc.PID] = r.Proc
	}

	// Дерево: список потомков.
	for _, p := range procs {
		p.Children = []int{}
	}
	for _, p := range procs {
		if par := byPID[p.PPID]; par != nil && p.PPID != p.PID {
			par.Children = append(par.Children, p.PID)
		}
	}

	// Пространства имён: сравниваем с PID 1 (init хоста или контейнера,
	// в котором работает сканер).
	if init := byPID[1]; init != nil {
		for _, p := range procs {
			for _, n := range []string{"pid", "net", "mnt", "user"} {
				if a, b := p.Namespaces[n], init.Namespaces[n]; a != "" && b != "" && a != b {
					p.ForeignNS = append(p.ForeignNS, n)
				}
			}
		}
	}

	snap.Sockets = s.attachSockets(ctx, raws)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	snap.Processes = procs
	for _, p := range procs {
		snap.ByKey[p.Key] = p
	}
	snap.Warnings = s.warnings(snap, readErrors)
	return snap, nil
}

// attachSockets читает таблицы сокетов каждого сетевого пространства
// имён и связывает сокеты с процессами по inode из /proc/PID/fd.
func (s *Scanner) attachSockets(ctx context.Context, raws []*procfs.Raw) []model.Socket {
	fs := s.opt.FS
	nsPID := map[string]int{}
	for _, r := range raws {
		ns := r.Proc.Namespaces["net"]
		if _, ok := nsPID[ns]; !ok && ns != "" {
			nsPID[ns] = r.Proc.PID
		}
	}
	// Inode сокетов уникальны в пределах системы, поэтому одна карта на
	// все пространства имён.
	byInode := map[uint64]*model.Socket{}
	packetBudget := 10000
	packetNamespaces := 128
	var tables procfs.SocketTables
	readTables := func(pid int, ns string) {
		if ctx.Err() != nil {
			return
		}
		fs.AppendNetTables(ctx, pid, ns, &tables)
		var packet []model.Socket
		if packetBudget <= 0 || packetNamespaces <= 0 {
			s.packetIncomplete = true
		} else {
			packetNamespaces--
			var err error
			packet, err = fs.ReadPacketTable(pid, ns)
			if err != nil {
				s.packetIncomplete = true
			}
			if len(packet) > packetBudget {
				packet = packet[:packetBudget]
				s.packetIncomplete = true
			}
			packetBudget -= len(packet)
		}
		for _, sk := range packet {
			if sk.Inode != 0 {
				byInode[sk.Inode] = &sk
			}
		}
	}
	if len(nsPID) == 0 {
		readTables(0, "")
	}
	nsList := make([]string, 0, len(nsPID))
	for ns := range nsPID {
		nsList = append(nsList, ns)
	}
	sort.Strings(nsList)
	for _, ns := range nsList {
		readTables(nsPID[ns], ns)
	}

	s.sockDropped, s.netIssues = tables.Dropped, tables.Issues
	// Таблицы больше не растут. Индекс ссылается на строки без копий сокетов.
	for i := range tables.Sockets {
		sk := &tables.Sockets[i]
		if sk.Inode != 0 && byInode[sk.Inode] == nil {
			byInode[sk.Inode] = sk
		}
	}
	all := make([]model.Socket, 0, len(tables.Sockets)+10000-packetBudget)
	for _, r := range raws {
		p := r.Proc
		inodes := make([]uint64, 0, len(r.SocketInodes))
		for ino := range r.SocketInodes {
			inodes = append(inodes, ino)
		}
		sort.Slice(inodes, func(i, j int) bool { return inodes[i] < inodes[j] })
		for _, ino := range inodes {
			row := byInode[ino]
			if row == nil {
				continue
			}
			sk := *row
			sk.PID, sk.ProcKey, sk.ProcName, sk.User = p.PID, p.Key, p.Name, p.User
			p.Sockets = append(p.Sockets, sk)
			if row.PID == 0 {
				*row = sk
			}
		}
	}
	// В общий список попадают и сокеты без владельца, в том числе с нулевым inode.
	for _, sk := range byInode {
		if sk.Proto != "unix" {
			all = append(all, *sk)
		}
	}
	for _, sk := range tables.Sockets {
		if sk.Inode == 0 && sk.Proto != "unix" {
			all = append(all, sk)
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].State != all[j].State {
			return all[i].State == "LISTEN"
		}
		if all[i].LocalPort != all[j].LocalPort {
			return all[i].LocalPort < all[j].LocalPort
		}
		return all[i].PID < all[j].PID
	})
	return all
}

func (s *Scanner) hostInfo(boot time.Time, memTotal uint64) model.HostInfo {
	fs := s.opt.FS
	h := model.HostInfo{BootTime: boot, IsRoot: os.Geteuid() == 0, MemTotal: memTotal, Kernel: fs.KernelRelease()}
	h.Hostname = s.opt.Hostname
	if h.Hostname == "" {
		h.Hostname, _ = os.Hostname()
	}
	if data, err := os.ReadFile(fs.HostPath("etc/os-release")); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				h.OS = strings.Trim(v, `"`)
			}
		}
	}
	if _, err := os.Stat(fs.HostPath(".dockerenv")); err == nil {
		h.InContainer = true
	}
	if data, err := os.ReadFile(fs.Root + "/1/cgroup"); err == nil {
		if rt, _ := procfs.DetectContainer(string(data)); rt != "" {
			h.InContainer = true
		}
	}
	return h
}

func (s *Scanner) warnings(snap *model.Snapshot, readErrors int) []i18n.Msg {
	var w []i18n.Msg
	if !snap.Host.IsRoot && !s.opt.Demo {
		w = append(w, i18n.T("warn.not_root"))
	}
	if snap.Host.InContainer {
		w = append(w, i18n.T("warn.in_container"))
	}
	restricted := 0
	for _, p := range snap.Processes {
		if len(p.Access) > 0 {
			restricted++
		}
	}
	if restricted > 0 {
		w = append(w, i18n.T("warn.restricted", restricted))
	}
	if readErrors > 0 {
		w = append(w, i18n.T("warn.read_errors", readErrors))
	}
	return w
}

func stats(snap *model.Snapshot) model.Stats {
	st := model.Stats{Total: len(snap.Processes), ByRisk: map[string]int{}, Sockets: len(snap.Sockets)}
	for _, r := range []model.Risk{model.RiskInfo, model.RiskLow, model.RiskMedium, model.RiskHigh, model.RiskCritical} {
		st.ByRisk[r.String()] = 0
	}
	st.PublicPorts, st.DangerousPorts = exposure.Stats(snap.Exposure)
	if nl := snap.NetLoad; nl != nil {
		st.NetAlerts = len(nl.Active)
	}
	for _, p := range snap.Processes {
		if p.Kernel {
			st.Kernel++
		}
		if len(p.Access) > 0 {
			st.Restricted++
		}
		st.ByRisk[p.Risk.String()]++
	}
	return st
}

func (s *Scanner) SetBaselines(m *baseline.Monitor) { s.baselines = m }
func (s *Scanner) Changes() *model.ChangesReport {
	if s.baselines == nil {
		return nil
	}
	return s.baselines.Report()
}

func (s *Scanner) Diagnostics(audit any) *telemetry.Report {
	cpu, rss := s.usage.sample()
	out := &telemetry.Report{CPU: cpu, RSS: rss}
	add := func(m interface{ Timing() telemetry.Task }) {
		if t := m.Timing(); !t.Started.IsZero() {
			out.Tasks = append(out.Tasks, t)
		}
	}
	add(&s.scans)
	for _, v := range []any{s.opt.Metrics, audit} {
		if m, ok := v.(interface{ Timing() telemetry.Task }); ok {
			add(m)
		}
	}
	if s.self != nil {
		add(s.self)
	}
	if s.baselines != nil {
		add(s.baselines)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.backgroundTasks {
		add(m)
	}
	return out
}
