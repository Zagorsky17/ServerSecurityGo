package scanner

import (
	"context"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/investigate"
	"github.com/Zagorsky17/ServerSecurityGo/internal/metrics"
	"github.com/Zagorsky17/ServerSecurityGo/internal/pace"
	"github.com/Zagorsky17/ServerSecurityGo/internal/telemetry"
)

type task struct {
	name   i18n.Msg
	period time.Duration
	run    func(context.Context) bool
	meter  telemetry.Meter
	next   time.Time
	urgent bool
}

func (s *Scanner) busy() bool {
	m, ok := s.opt.Metrics.(interface {
		Sample() *metrics.Sample
		Interval() time.Duration
	})
	if !ok {
		return false
	}
	v := m.Sample()
	if v == nil || time.Since(v.Time) > 3*m.Interval() {
		return false
	}
	if v.CPU.Busy >= 85 || v.Mem.Percent >= 90 || v.PSI != nil && (v.PSI.IO >= 10 || v.PSI.Mem >= 10) {
		return true
	}
	for _, d := range v.Disks {
		if d.BusyPct >= 85 {
			return true
		}
	}
	return false
}

func (s *Scanner) notice(msg i18n.Msg) {
	s.mu.Lock()
	s.taskNotice = msg
	s.combined = nil
	s.mu.Unlock()
}

func (s *Scanner) background(ctx context.Context) {
	var tasks []task
	if s.opt.Recent {
		tasks = append(tasks, task{name: i18n.T("tui.source.recent"), period: time.Hour, run: func(ctx context.Context) bool {
			now := time.Now()
			recent := investigate.Recent(ctx, s.opt.FS.HostRoot, now.Add(-7*24*time.Hour), now)
			if ctx.Err() == nil {
				s.mu.Lock()
				s.recent = recent
				s.mu.Unlock()
			}
			return recent.Incomplete
		}})
	}
	if a := s.opt.Advanced; a != nil {
		tasks = append(tasks, task{name: i18n.T("tui.task.advanced"), period: time.Hour, urgent: true, run: func(ctx context.Context) bool {
			a.Scan(ctx, s.Snapshot())
			for _, f := range a.Findings() {
				if f.Incomplete() {
					return true
				}
			}
			return false
		}})
	}
	if r := s.opt.Rootkit; r != nil {
		tasks = append(tasks, task{name: i18n.T("tui.task.rootkit"), period: r.Interval(), urgent: true, run: func(ctx context.Context) bool { return r.Sweep(ctx) != nil }})
	}
	if f := s.opt.Inventory; f != nil {
		tasks = append(tasks, task{name: i18n.T("tui.source.inventory"), period: f.Interval(), run: func(ctx context.Context) bool { rep := f.RunOnce(ctx); return rep == nil || rep.Incomplete }})
	}
	if i := s.opt.Integrity; i != nil {
		tasks = append(tasks, task{name: i18n.T("tui.task.integrity"), period: i.Interval(), run: func(ctx context.Context) bool { return i.Check(ctx) != nil }})
	}
	s.runTasks(ctx, tasks)
}

// Один тяжёлый обход за раз. При одинаковом сроке сначала проверяем
// процессы с высоким риском. Просроченные задачи сохраняют очередь.
func (s *Scanner) runTasks(ctx context.Context, tasks []task) {
	defer s.notice(i18n.Msg{})
	s.mu.Lock()
	s.backgroundTasks = nil
	for i := range tasks {
		s.backgroundTasks = append(s.backgroundTasks, &tasks[i].meter)
	}
	s.mu.Unlock()
	for len(tasks) > 0 && ctx.Err() == nil {
		high := false
		if snap := s.Snapshot(); snap != nil {
			high = snap.Stats.ByRisk["HIGH"]+snap.Stats.ByRisk["CRITICAL"] > 0
		}
		first := &tasks[0]
		for i := range tasks {
			t := &tasks[i]
			if t.next.Before(first.next) || high && t.next.Equal(first.next) && t.urgent && !first.urgent {
				first = t
			}
		}
		if delay := time.Until(first.next); delay > 0 {
			s.notice(i18n.Msg{})
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		var waiting []i18n.Msg
		now := time.Now()
		for i := range tasks {
			if &tasks[i] != first && !tasks[i].next.After(now) {
				waiting = append(waiting, tasks[i].name)
			}
		}
		var queue i18n.Msg
		if len(waiting) > 0 {
			queue = i18n.T("warn.task_queue", first.name, i18n.Join(", ", waiting...))
		}
		prev := false
		s.notice(queue)
		busy := func() bool {
			b := s.busy()
			if b != prev {
				msg := queue
				if b {
					first.meter.Slow()
					msg = i18n.Join(" ", queue, i18n.T("warn.task_pressure", first.name))
				}
				s.notice(msg)
				prev = b
			}
			return b
		}
		first.meter.Start(first.name, first.period)
		busy()
		first.meter.Finish(first.run(pace.WithPressure(ctx, busy)))
		first.next = time.Now().Add(first.period)
	}
}
