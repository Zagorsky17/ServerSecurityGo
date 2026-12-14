package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/audit"
	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/investigate"
	"github.com/Zagorsky17/ServerSecurityGo/internal/metrics"
	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
	"github.com/Zagorsky17/ServerSecurityGo/internal/scanner"
	"github.com/Zagorsky17/ServerSecurityGo/internal/view"
)

// Data — всё, что нужно интерфейсу для одного кадра.
type Data struct {
	panel    panelID
	partial  bool
	Learning *model.LearningReport
	Changes  *model.ChangesReport
	Auth     *model.AuthReport
	Timeline []model.TimelineEvent
	Status   view.Status
	Procs    []view.Summary
	Sockets  []model.Socket
	Events   []model.Event // новые первыми
	System   []model.SystemFinding
	// Exposure — открытые порты; nil, если служба старой версии без
	// /api/exposure.
	Exposure *model.ExposureReport
	// Audit — настройки безопасности; nil, если служба старой версии без
	// /api/audit.
	Audit *view.AuditView
	// Fail2ban — состояние fail2ban; nil, если fail2ban не установлен или
	// служба старой версии без /api/fail2ban. Панель есть, только когда
	// Installed.
	Fail2ban *model.Fail2banReport
	UFW      *model.UFWReport
	// Metrics — метрики сервера за выбранное окно; nil — сбор выключен
	// или служба старой версии без /api/metrics.
	Metrics *metrics.View
	// Net — сетевая нагрузка; nil — наблюдение выключено или служба
	// старой версии без /api/netload.
	Net *view.NetLoadView
}

// Source — откуда интерфейс берёт данные: из запущенной службы (через
// Unix-сокет) или из собственного сканера (служба не запущена, демо).
type Source interface {
	Fetch() (*Data, error)
	Detail(key string) (*view.Detail, error)
	Rescan() error
	// RunAudit — «Проверить сейчас» для настроек безопасности.
	RunAudit() error
	// SetRange задаёт окно графиков метрик (metrics.Range*).
	SetRange(rng string)
	// Describe — короткое описание источника для строки состояния.
	Describe() i18n.Msg
	Close()
}

// ---------------------------------------------------------------------
// Локальный источник: собственный сканер в этом же процессе
// ---------------------------------------------------------------------

// LocalSource сканирует процессы сам. История хранится только в памяти
// и живёт, пока открыт интерфейс: файлы истории службы не трогаются,
// чтобы не мешать ей.
type LocalSource struct {
	workers   sync.WaitGroup
	sc        *scanner.Scanner
	netOn     bool               // наблюдение за сетевой нагрузкой включено
	audit     *audit.Runner      // nil — аудит выключен
	met       *metrics.Collector // nil — метрики выключены
	rng       atomic.Value       // окно графиков (строка)
	auditDone chan struct{}
	cancel    context.CancelFunc
	version   string
	demo      bool
	note      i18n.Msg
}

// NewLocalSource запускает сканер в фоне и ждёт первого снимка. Аудит
// (ar может быть nil) выполняется сразу, затем по таймеру, запросу и обновлению инвентаря.
func NewLocalSource(sc *scanner.Scanner, ar *audit.Runner, mc *metrics.Collector, netOn bool, version string, demo bool, note i18n.Msg) (*LocalSource, error) {
	if mc != nil && mc.Sample() == nil {
		_, _ = mc.Collect(time.Now())
	}
	if _, err := sc.ScanOnce(); err != nil {
		return nil, err
	}
	if ar != nil {
		ar.RunOnce()
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &LocalSource{sc: sc, audit: ar, met: mc, netOn: netOn, cancel: cancel, version: version, demo: demo, note: note}
	if mc != nil {
		l.workers.Add(1)
		go func() { defer l.workers.Done(); mc.Run(ctx) }()
	}
	l.workers.Add(1)
	go func() {
		defer l.workers.Done()
		// Первый снимок уже есть: ждём интервал, затем Run сканирует сразу
		// и дальше по таймеру.
		select {
		case <-ctx.Done():
			return
		case <-time.After(sc.Interval()):
		}
		sc.Run(ctx)
	}()
	if ar != nil {
		l.auditDone = make(chan struct{})
		go func() { defer close(l.auditDone); ar.Run(ctx) }()
	}
	l.rng.Store(metrics.RangeHour)
	return l, nil
}

// SetRange задаёт окно графиков метрик.
func (l *LocalSource) SetRange(rng string) { l.rng.Store(metrics.ValidRange(rng)) }

func (l *LocalSource) metricsView() *metrics.View {
	if l.met == nil {
		return nil
	}
	rng, _ := l.rng.Load().(string)
	v := l.met.View(rng)
	return &v
}

// Закрытые панели не загружают подробные отчёты. Старая служба
// не перечисляет доступные разделы, для неё сохраняется полный запрос.
func (d *Data) wants(p panelID) bool {
	if !d.partial || p == d.panel {
		return true
	}
	switch d.panel {
	case pUFW:
		return p == pPorts
	case pSusp:
		return p == pProcs
	}
	return false
}

func (d *Data) reuse(prev *Data) bool {
	if prev == nil || !prev.partial || !d.partial || prev.panel != d.panel || d.Status.Seq == 0 || d.Status.Seq != prev.Status.Seq || !d.Status.Time.Equal(prev.Status.Time) {
		return false
	}
	switch d.panel {
	case pSusp, pProcs, pNet, pPorts, pUFW, pF2B, pLoad, pLearning, pAuth:
		prev.Status = d.Status
		return true
	}
	return false
}

func (l *LocalSource) Fetch() (*Data, error) { return l.fetchPanel(nPanels, nil) }
func (l *LocalSource) fetchPanel(panel panelID, prev *Data) (*Data, error) {
	snap := l.sc.Snapshot()
	if snap == nil {
		return nil, i18n.Errorf("err.first_scan_running")
	}
	st := view.BuildStatus(view.Status{Version: l.version, Demo: l.demo, Interval: l.sc.Interval().Seconds()}, snap)
	st.Stale = !l.sc.Healthy(time.Now())
	st.CheckJournal(l.sc.History().Journal())
	changes := l.sc.Changes()
	st.Panels.Changes = changes != nil
	var auditInterval time.Duration
	if l.audit != nil {
		auditInterval = l.audit.Interval()
		st.Audit = view.BuildAuditBrief(true, l.audit.Running(), l.audit.Report())
	}
	if l.met != nil {
		st.Metrics = l.met.Brief()
	}
	st.Latest = l.sc.History().Events(3)
	if l.audit != nil {
		st.Diagnostics = l.sc.Diagnostics(l.audit)
	} else {
		st.Diagnostics = l.sc.Diagnostics(nil)
	}
	st.CheckSources(snap, auditInterval, l.sc.InventoryInterval())
	d := &Data{Status: st, panel: panel, partial: panel != nPanels}
	if d.reuse(prev) {
		return prev, nil
	}
	if d.wants(pAudit) {
		av := view.BuildAudit(false, false, 0, nil)
		if l.audit != nil {
			av = view.BuildAudit(true, l.audit.Running(), auditInterval, l.audit.Report())
		}
		d.Audit = &av
	}
	if d.wants(pHist) || d.wants(pTimeline) && st.Panels.Timeline {
		ev := l.sc.History().Events(2000)
		slices.Reverse(ev)
		if d.wants(pHist) {
			d.Events = ev
		}
		if d.wants(pTimeline) && st.Panels.Timeline {
			d.Timeline = investigate.Timeline(snap, ev, snap.Recent, time.Now().Add(-48*time.Hour))
		}
	}
	if d.wants(pAuth) {
		d.Auth = snap.Auth
	}
	if d.wants(pChanges) {
		d.Changes = changes
	}
	if d.wants(pLearning) {
		d.Learning = snap.Learning
	}
	if d.wants(pProcs) {
		d.Procs = view.SummarizeAll(snap)
	}
	if d.wants(pNet) {
		d.Sockets = snap.Sockets
	}
	if d.wants(pSys) {
		d.System = view.SortedSystem(snap)
	}
	if d.wants(pUFW) {
		d.UFW = snap.UFW
	}
	if d.wants(pPorts) {
		d.Exposure = view.Exposure(snap)
	}
	if d.wants(pMetrics) {
		d.Metrics = l.metricsView()
	}
	if d.wants(pLoad) && l.netOn {
		nv := view.NetLoad(snap.NetLoad, true)
		d.Net = &nv
	}
	if d.wants(pF2B) && st.Fail2ban != nil {
		d.Fail2ban = view.Fail2ban(snap)
	}
	return d, nil
}

func (l *LocalSource) RunAudit() error {
	if l.audit == nil {
		return i18n.Errorf("web.err.audit_disabled")
	}
	l.audit.RunOnce()
	return nil
}

func (l *LocalSource) Detail(key string) (*view.Detail, error) {
	snap := l.sc.Snapshot()
	if snap == nil {
		return nil, i18n.Errorf("err.no_data")
	}
	d, ok := view.BuildDetail(snap, l.sc.History(), key)
	if !ok {
		return nil, i18n.Errorf("err.process_not_found")
	}
	return &d, nil
}

func (l *LocalSource) Rescan() error {
	_, err := l.sc.ScanOnce()
	return err
}

func (l *LocalSource) Describe() i18n.Msg { return l.note }

func (l *LocalSource) Close() {
	l.cancel()
	l.workers.Wait()
	if l.auditDone != nil {
		<-l.auditDone
	}
}

// ---------------------------------------------------------------------
// Источник-служба: API запущенной службы через локальный Unix-сокет
// ---------------------------------------------------------------------

// RemoteSource читает данные у службы. Так интерфейс видит полную
// историю (с момента установки), а не только текущий сеанс.
type RemoteSource struct {
	path    string
	rng     atomic.Value // окно графиков метрик (строка)
	client  *http.Client
	system  cachedReport[systemReport]
	ufw     cachedReport[*model.UFWReport]
	changes cachedReport[*model.ChangesReport]
	audit   cachedReport[view.AuditView]
}

// DialSocket подключается к Unix-сокету службы и проверяет, что она
// отвечает. Ошибка означает, что служба не запущена (или старой версии
// без сокета) — тогда используется локальный сканер.
func DialSocket(path string) (*RemoteSource, error) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		MaxIdleConns: 2,
	}
	r := &RemoteSource{path: path, client: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
	r.rng.Store(metrics.RangeHour)
	var st view.Status
	if err := r.get("/api/status", &st); err != nil {
		return nil, err
	}
	return r, nil
}

// errNotFound — у службы нет такого метода API (старая версия).
var errNotFound = errors.New("not found")

// get выполняет GET и декодирует JSON. Хост в URL условный: соединение
// всё равно идёт в Unix-сокет.
func (r *RemoteSource) get(path string, v any) error {
	resp, err := r.request(path, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func (r *RemoteSource) request(path, etag string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, "http://serversecuritygo"+path, nil)
	if err != nil {
		return nil, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotModified {
		return resp, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && !strings.HasPrefix(path, "/api/process/") {
		return nil, errNotFound
	}
	var e struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&e)
	if e.Error == "" {
		e.Error = resp.Status
	}
	return nil, errors.New(e.Error)
}

func (r *RemoteSource) Fetch() (*Data, error) { return r.fetchPanel(nPanels, nil) }
func (r *RemoteSource) fetchPanel(panel panelID, prev *Data) (*Data, error) {
	d := &Data{}
	if err := r.get("/api/status", &d.Status); err != nil {
		return nil, err
	}
	if !d.Status.Ready {
		return nil, i18n.Errorf("err.service_first_scan")
	}
	d.panel, d.partial = panel, panel != nPanels && d.Status.Panels != nil
	if d.partial && panel == pStatus {
		return d, nil
	}
	if d.reuse(prev) {
		return prev, nil
	}
	var procs struct {
		Processes []view.Summary `json:"processes"`
	}
	var conns struct {
		Sockets []model.Socket `json:"sockets"`
	}
	var evs struct {
		Events []model.Event `json:"events"`
	}
	for _, q := range []struct {
		panel panelID
		path  string
		v     any
	}{{pProcs, "/api/processes", &procs}, {pNet, "/api/connections", &conns}, {pHist, "/api/events?limit=2000", &evs}} {
		if !d.wants(q.panel) {
			continue
		}
		if err := r.get(q.path, q.v); err != nil {
			return nil, fmt.Errorf("%s: %w", q.path, err)
		}
	}
	d.Procs, d.Sockets, d.Events = procs.Processes, conns.Sockets, evs.Events
	var err error
	if d.wants(pSys) {
		sys, err := fetchReport(r, "/api/system", &r.system)
		if err != nil {
			return nil, fmt.Errorf("/api/system: %w", err)
		}
		d.System = sys.Findings
	}
	if d.wants(pPorts) {
		// Открытые порты появились в новой версии: служба, обновлённая
		// позже терминала, отвечает 404 — тогда панель просто пустая.
		var exp struct {
			Exposure *model.ExposureReport `json:"exposure"`
		}
		if err := r.get("/api/exposure", &exp); err != nil && !errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("/api/exposure: %w", err)
		}
		d.Exposure = exp.Exposure
		if d.Status.Panels == nil && d.Exposure != nil {
			d.Status.Ports = &view.PortBrief{Firewall: d.Exposure.Firewall, Addrs: d.Exposure.Addrs}
		}
	}
	if d.wants(pUFW) {
		if d.UFW, err = fetchReport(r, "/api/ufw", &r.ufw); err != nil && !errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("/api/ufw: %w", err)
		}

	}
	// fail2ban запрашивается, только если он установлен: так говорит сводка
	// в /api/status (старая служба сводки не присылает — раздела нет).
	if d.wants(pF2B) && d.Status.Fail2ban != nil {
		var f model.Fail2banReport
		if err := r.get("/api/fail2ban", &f); err == nil && f.Installed {
			d.Fail2ban = &f
		} else if err != nil && !errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("/api/fail2ban: %w", err)
		}
	}
	// Метрики запрашиваются, только если служба их собирает (сводка в
	// /api/status): иначе раздела нет.
	if d.wants(pMetrics) && d.Status.Metrics != nil {
		rng, _ := r.rng.Load().(string)
		var mv metrics.View
		if err := r.get("/api/metrics?range="+url.QueryEscape(rng), &mv); err == nil && mv.Enabled {
			d.Metrics = &mv
		} else if err != nil && !errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("/api/metrics: %w", err)
		}
	}
	// Сетевая нагрузка запрашивается, только если служба наблюдает
	// (сводка в /api/status).
	if d.wants(pLoad) && d.Status.Net != nil {
		var nv view.NetLoadView
		if err := r.get("/api/netload", &nv); err == nil && nv.Enabled {
			d.Net = &nv
		} else if err != nil && !errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("/api/netload: %w", err)
		}
	}
	if d.wants(pAuth) {
		var auth struct {
			Report *model.AuthReport `json:"report"`
		}
		if err := r.get("/api/logins", &auth); err != nil && !errors.Is(err, errNotFound) {
			return nil, err
		}
		d.Auth = auth.Report
	}
	if d.wants(pTimeline) {
		var timeline struct {
			Events []model.TimelineEvent `json:"events"`
		}
		if err := r.get("/api/timeline", &timeline); err != nil && !errors.Is(err, errNotFound) {
			return nil, err
		}
		d.Timeline = timeline.Events
	}
	if d.wants(pLearning) {
		if err := r.get("/api/learning", &d.Learning); err != nil && !errors.Is(err, errNotFound) {
			return nil, err
		}
	}
	if d.wants(pChanges) {
		if d.Changes, err = fetchReport(r, "/api/changes", &r.changes); err != nil && !errors.Is(err, errNotFound) {
			return nil, err
		}
	}
	if d.wants(pAudit) {
		av, err := fetchReport(r, "/api/audit", &r.audit)
		if err == nil {
			d.Audit = &av
			if d.Status.Panels == nil {
				d.Status.Audit = av.Brief()
			}
		} else if !errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("/api/audit: %w", err)
		}
	}
	return d, nil
}

func (r *RemoteSource) Detail(key string) (*view.Detail, error) {
	var d view.Detail
	if err := r.get("/api/process/"+url.PathEscape(key), &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (r *RemoteSource) Rescan() error {
	resp, err := r.client.Post("http://serversecuritygo/api/rescan", "application/json", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return errors.New(resp.Status)
	}
	return nil
}

func (r *RemoteSource) RunAudit() error {
	resp, err := r.client.Post("http://serversecuritygo/api/audit/run", "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return errors.New(e.Error)
	}
	return nil
}

// SetRange задаёт окно графиков метрик.
func (r *RemoteSource) SetRange(rng string) { r.rng.Store(metrics.ValidRange(rng)) }

func (r *RemoteSource) Describe() i18n.Msg { return i18n.T("tui.source_service", r.path) }

func (r *RemoteSource) Close() { r.client.CloseIdleConnections() }
