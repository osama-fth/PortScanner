package scanner

import (
	"slices"
	"testing"
)

func TestParsePorts_ValidSpecs(t *testing.T) {
	tests := []struct {
		name string
		spec string
		want []int
	}{
		{
			name: "single port",
			spec: "80",
			want: []int{80},
		},
		{
			name: "comma separated list sorted and deduplicated",
			spec: "443, 22, 80, 22",
			want: []int{22, 80, 443},
		},
		{
			name: "range and single ports with overlap",
			spec: "80, 8000-8002, 8001, 443",
			want: []int{80, 443, 8000, 8001, 8002},
		},
		{
			name: "boundary ports",
			spec: "1,65535",
			want: []int{1, 65535},
		},
		{
			name: "single element range",
			spec: "53-53",
			want: []int{53},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePorts(tc.spec)
			if err != nil {
				t.Fatalf("ParsePorts(%q) unexpected error: %v", tc.spec, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ParsePorts(%q) = %v, want %v", tc.spec, got, tc.want)
			}
		})
	}
}

func TestParsePorts_InvalidSpecs(t *testing.T) {
	invalid := []struct {
		name string
		spec string
	}{
		{"empty string", ""},
		{"whitespace only", "   "},
		{"port zero", "0"},
		{"negative port", "-1"},
		{"port above 65535", "65536"},
		{"inverted range", "100-50"},
		{"range out of bounds", "1-70000"},
		{"trailing comma", "80,443,"},
		{"empty segment", "80,,443"},
		{"non-numeric", "http"},
		{"malformed range", "80-90-100"},
		{"incomplete range", "80-"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePorts(tc.spec)
			if err == nil {
				t.Fatalf("ParsePorts(%q) expected error, got %v", tc.spec, got)
			}
		})
	}
}

func TestPortRange_ValidAndInvalid(t *testing.T) {
	got, err := PortRange(80, 82)
	if err != nil {
		t.Fatalf("PortRange(80, 82) unexpected error: %v", err)
	}
	want := []int{80, 81, 82}
	if !slices.Equal(got, want) {
		t.Fatalf("PortRange(80, 82) = %v, want %v", got, want)
	}

	invalidCases := [][2]int{
		{0, 80},
		{80, 65536},
		{100, 50},
		{-5, 10},
	}
	for _, c := range invalidCases {
		if _, err := PortRange(c[0], c[1]); err == nil {
			t.Fatalf("PortRange(%d, %d) expected error, got nil", c[0], c[1])
		}
	}
}
