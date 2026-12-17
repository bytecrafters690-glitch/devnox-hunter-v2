package flags

import "testing"

func envOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestParseEnv(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want map[string]bool
	}{
		{"empty", nil, map[string]bool{}},
		{"plus", map[string]string{"ARTEX_FLAGS": "+postmortem_auto"}, map[string]bool{"postmortem_auto": true}},
		{"minus", map[string]string{"ARTEX_FLAGS": "-obs_retention"}, map[string]bool{"obs_retention": false}},
		{"eq_off", map[string]string{"ARTEX_FLAGS": "hardened_reports=off"}, map[string]bool{"hardened_reports": false}},
		{"eq_1", map[string]string{"ARTEX_FLAGS": "postmortem_auto=1"}, map[string]bool{"postmortem_auto": true}},
		{"mixed", map[string]string{"ARTEX_FLAGS": "+postmortem_auto, -obs_retention ,bogus_flag=on"},
			map[string]bool{"postmortem_auto": true, "obs_retention": false}},
		{"per_flag_wins", map[string]string{
			"ARTEX_FLAGS":              "-postmortem_auto",
			"ARTEX_FLAG_POSTMORTEM_AUTO": "1",
		}, map[string]bool{"postmortem_auto": true}},
		{"per_flag_off", map[string]string{"ARTEX_FLAG_OBS_RETENTION": "false"},
			map[string]bool{"obs_retention": false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseEnv(envOf(tc.env))
			for k, want := range tc.want {
				if got[k] != want {
					t.Fatalf("%s: got %v want %v (all=%v)", k, got[k], want, got)
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("unexpected keys: %v", got)
			}
		})
	}
}

func TestDefaults(t *testing.T) {
	d := Defaults()
	if d["postmortem_auto"] != false {
		t.Fatal("postmortem_auto must default off (legacy manual-only)")
	}
	if d["obs_retention"] != true || d["hardened_reports"] != true {
		t.Fatal("obs_retention/hardened_reports must default on (current behaviour)")
	}
}

func TestEnabledUnknown(t *testing.T) {
	if Enabled("no_such_flag") {
		t.Fatal("unknown flag must be false")
	}
}
