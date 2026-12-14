package scanner

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestScannerUsageSampling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var u processUsage
		if cpu, rss := u.sample(); cpu != nil || rss == 0 {
			t.Fatalf("first sample: cpu=%v rss=%d", cpu, rss)
		}
		time.Sleep(time.Second)
		cpu, rss := u.sample()
		if cpu == nil || *cpu < 0 || rss == 0 {
			t.Fatal(cpu, rss)
		}
		time.Sleep(999 * time.Millisecond)
		if cached, mem := u.sample(); cached != cpu || mem != rss {
			t.Fatal("second client reset the shared measurement")
		}
		time.Sleep(time.Millisecond)
		if next, _ := u.sample(); next == nil || next == cpu {
			t.Fatal("sample did not refresh")
		}
	})
}
