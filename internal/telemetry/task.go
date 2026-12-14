// Пакет telemetry хранит счётчики текущего запуска без журнала отдельных замеров.
package telemetry

import (
	"sync"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
)

type Report struct {
	CPU   *float64 `json:"cpu"`
	RSS   uint64   `json:"rss"`
	Tasks []Task   `json:"tasks"`
}

type Task struct {
	Name     i18n.Msg  `json:"name"`
	Started  time.Time `json:"started"`
	Running  bool      `json:"running"`
	Period   float64   `json:"period"`
	Interval float64   `json:"interval"`
	Runs     uint64    `json:"runs"`
	Missed   uint64    `json:"missed"`
	Errors   uint64    `json:"errors"`
	Failed   bool      `json:"failed"`
	Average  float64   `json:"averageMs"`
	Max      float64   `json:"maxMs"`
	Last     float64   `json:"lastMs"`
	Pressure bool      `json:"pressure"`
}

type Meter struct {
	mu   sync.Mutex
	task Task
}

func (m *Meter) Timing() Task {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.task
}

// В одном исполнителе запуски последовательны. Пропуски оцениваем по полным интервалам.
func (m *Meter) Start(name i18n.Msg, period time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	t := &m.task
	if !t.Started.IsZero() {
		elapsed := now.Sub(t.Started)
		t.Interval = elapsed.Seconds()
		if period > 0 && elapsed/period > 1 {
			t.Missed += uint64(elapsed/period - 1)
		}
	}
	t.Name, t.Started, t.Period, t.Running, t.Pressure = name, now, period.Seconds(), true, false
}

func (m *Meter) Slow() {
	m.mu.Lock()
	m.task.Pressure = true
	m.mu.Unlock()
}

func (m *Meter) Finish(failed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := &m.task
	t.Running = false
	t.Runs++
	t.Last = time.Since(t.Started).Seconds() * 1000
	t.Average += (t.Last - t.Average) / float64(t.Runs)
	t.Max = max(t.Max, t.Last)
	t.Failed = failed
	if failed {
		t.Errors++
	}
}
