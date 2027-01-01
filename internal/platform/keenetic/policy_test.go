package keenetic

import "testing"

func TestPolicyTable(t *testing.T) {
	out := "  policy, name = Policy0, description = awg:\n      table4: 4096\n  policy, name = Policy1, description = qWDTT:\n      table4: 4097\n"
	for name, want := range map[string]int{"Policy0": 4096, "Policy1": 4097, "Policy": 0} {
		if got := policyTable(out, name); got != want {
			t.Errorf("%s: got %d, want %d", name, got, want)
		}
	}
}
