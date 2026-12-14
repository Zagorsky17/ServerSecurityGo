//go:build !linux

package scanner

type processUsage struct{}

func (*processUsage) sample() (*float64, uint64) { return nil, 0 }
