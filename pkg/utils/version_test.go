package utils

import "testing"

func TestCompare(t *testing.T) {
	tests := []struct {
		v1, op, v2 string
		want       bool
	}{
		{"1.2.3", "<", "1.2.4", true},
		{"1.10", ">", "1.9", true},
		{"1.2", "==", "1.2.0", true},
		{"1.2", ">=", "1.2.0", true},
		{"1.2", "<=", "1.2.0", true},
		{"1.2.3", "<", "1.2.3", false},
		{"1.2.3", ">", "1.2.3", false},
		// numerically equal segments with different spellings
		{"1.0", "<=", "1.00", true},
		{"1.0", ">=", "1.00", true},
		{"3.05", "==", "3.5", true},
		{"3.05", ">=", "3.5", true},
		{"3.05", "<", "3.5", false},
		{"2023.01", "<=", "2023.1", true},
		// non-numeric segments fall back to string comparison
		{"1.2.a", "<", "1.2.b", true},
		{"1.2.b", ">=", "1.2.a", true},
		{"1.2", "!=", "1.2", false},
		{"", "<", "1.2", false},
	}
	for _, tt := range tests {
		if got := Compare(tt.v1, tt.op, tt.v2); got != tt.want {
			t.Errorf("Compare(%q, %q, %q) = %v, want %v", tt.v1, tt.op, tt.v2, got, tt.want)
		}
	}
}
