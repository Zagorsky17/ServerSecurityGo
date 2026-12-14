package scanner

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type processUsage struct {
	mu   sync.Mutex
	prev time.Time
	used int64
	cpu  *float64
	rss  uint64
}

// Процент одного ядра за интервал между запросами, общий для всех клиентов.
func (u *processUsage) sample() (*float64, uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now()
	dt := now.Sub(u.prev)
	if dt < time.Second {
		return u.cpu, u.rss
	}
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err == nil {
		used := r.Utime.Nano() + r.Stime.Nano()
		if !u.prev.IsZero() {
			percent := 100 * float64(used-u.used) / float64(dt)
			u.cpu = &percent
		}
		u.used, u.prev = used, now
	} else {
		u.cpu = nil
	}
	u.rss = 0
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) > 1 {
			if pages, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				u.rss = pages * uint64(os.Getpagesize())
			}
		}
	}
	return u.cpu, u.rss
}
