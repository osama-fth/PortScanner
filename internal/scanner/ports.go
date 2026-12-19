package scanner

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	MinPort = 1
	MaxPort = 65535
)

// PortRange returns a sorted slice containing every port in [start, end].
func PortRange(start, end int) ([]int, error) {
	if start < MinPort || end > MaxPort || start > end {
		return nil, fmt.Errorf("intervallo porte non valido %d-%d: valori ammessi %d-%d con start <= end", start, end, MinPort, MaxPort)
	}

	ports := make([]int, 0, end-start+1)
	for p := start; p <= end; p++ {
		ports = append(ports, p)
	}
	return ports, nil
}

// ParsePorts parses a comma-separated list of ports and inclusive ranges
// (e.g. "22,80,443,8000-8100") into a sorted, deduplicated slice.
func ParsePorts(spec string) ([]int, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("specifica porte vuota")
	}

	seen := make(map[int]struct{})
	for _, rawSegment := range strings.Split(trimmed, ",") {
		seg := strings.TrimSpace(rawSegment)
		if seg == "" {
			return nil, fmt.Errorf("segmento porta vuoto in %q", spec)
		}

		if strings.Contains(seg, "-") {
			parts := strings.Split(seg, "-")
			if len(parts) != 2 {
				return nil, fmt.Errorf("intervallo porte non valido %q", seg)
			}
			start, err := parseSinglePort(parts[0])
			if err != nil {
				return nil, fmt.Errorf("porta iniziale non valida in %q: %w", seg, err)
			}
			end, err := parseSinglePort(parts[1])
			if err != nil {
				return nil, fmt.Errorf("porta finale non valida in %q: %w", seg, err)
			}
			if start > end {
				return nil, fmt.Errorf("intervallo porte invertito %q", seg)
			}
			for p := start; p <= end; p++ {
				seen[p] = struct{}{}
			}
			continue
		}

		p, err := parseSinglePort(seg)
		if err != nil {
			return nil, err
		}
		seen[p] = struct{}{}
	}

	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	return ports, nil
}

func parseSinglePort(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("porta vuota")
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("porta non numerica %q", raw)
	}
	if p < MinPort || p > MaxPort {
		return 0, fmt.Errorf("porta fuori intervallo %d (ammessi %d-%d)", p, MinPort, MaxPort)
	}
	return p, nil
}
