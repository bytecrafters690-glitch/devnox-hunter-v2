package verification

import "testing"

func TestOutcomeOfMapsEngineStatesWithoutUpgrading(t *testing.T) {
	cases := []struct {
		name string
		res  *Result
		err  error
		want Outcome
	}{
		{"confirmed", &Result{State: Confirmed}, nil, OutcomeConfirmed},
		{"likely", &Result{State: Likely}, nil, OutcomeLikely},
		{"suspected", &Result{State: Suspected}, nil, OutcomeLikely},
		{"rejected", &Result{State: Rejected}, nil, OutcomeNotReproduced},
		{"inconclusive", &Result{State: Inconclusive}, nil, OutcomeInconclusive},
		{"not tested without requests", &Result{State: NotTested, Requests: 0}, nil, OutcomeBlocked},
		{"not tested after requests", &Result{State: NotTested, Requests: 2}, nil, OutcomeBlocked},
		{"approval refused", &Result{State: NotTested, Refusal: RefusalApproval}, nil, OutcomeRequiresApproval},
		{"probe unsupported", &Result{State: NotTested, Refusal: RefusalUnsupported}, nil, OutcomeUnsupported},
		{"target refused", &Result{State: NotTested, Refusal: RefusalRefused}, nil, OutcomeBlocked},
		{"cancelled mid-run", &Result{State: NotTested, Refusal: RefusalCancelled, Requests: 1}, nil, OutcomeBlocked},
		{"engine failure", &Result{State: VerificationFailed}, nil, OutcomeFailed},
		{"transport error", nil, errString("dial refused"), OutcomeFailed},
		{"nil result", nil, nil, OutcomeFailed},
	}
	for _, tc := range cases {
		if got := OutcomeOf(tc.res, tc.err); got != tc.want {
			t.Errorf("%s: outcome = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestOutcomeConfidenceNeverRewardsAnUnrunCheck(t *testing.T) {
	a, ok := AdapterByID("http_differential")
	if !ok {
		t.Fatal("http_differential adapter missing")
	}
	if got := OutcomeConfidence(a, OutcomeConfirmed); got != a.Confidence {
		t.Fatalf("confirmed confidence = %.2f, want %.2f", got, a.Confidence)
	}
	if got := OutcomeConfidence(a, OutcomeLikely); got >= a.Confidence || got <= 0 {
		t.Fatalf("likely confidence = %.2f, must be lower than %.2f", got, a.Confidence)
	}
	if got := OutcomeConfidence(a, OutcomeInconclusive); got > 0.2 {
		t.Fatalf("inconclusive confidence = %.2f, want <= 0.2", got)
	}
	for _, o := range []Outcome{OutcomeBlocked, OutcomeFailed, OutcomeNotApplicable, OutcomeRequiresApproval, OutcomeUnsupported} {
		if got := OutcomeConfidence(a, o); got != 0 {
			t.Fatalf("%s confidence = %.2f, want 0", o, got)
		}
	}
}

func TestAdapterCatalogueEncodesSafetyGates(t *testing.T) {
	if err := ValidateCatalogue(); err != nil {
		t.Fatalf("shipped adapter contract is incomplete: %v", err)
	}
	seen := map[string]bool{}
	for _, a := range Adapters() {
		if a.ID == "" || a.Class == "" || a.Method == "" || a.Risk == "" {
			t.Fatalf("adapter lacks identity/risk metadata: %+v", a)
		}
		if a.Version != ContractVersion {
			t.Fatalf("adapter %s version = %q, want %q", a.ID, a.Version, ContractVersion)
		}
		if seen[a.ID] {
			t.Fatalf("duplicate adapter id %s", a.ID)
		}
		seen[a.ID] = true
		if a.Intrusive && !a.RequiresAuthorization {
			t.Fatalf("intrusive adapter %s must require authorization", a.ID)
		}
		if a.AllowedForAgent && a.Intrusive {
			t.Fatalf("intrusive adapter %s must not be agent-run unattended", a.ID)
		}
		if a.Method == MethodPassive && a.Probe != "" {
			t.Fatalf("passive adapter %s must not carry a probe", a.ID)
		}
		if a.Method != MethodPassive && a.Probe == "" {
			t.Fatalf("active adapter %s needs a probe", a.ID)
		}
		if a.Method != MethodPassive && (a.Resources.MaxRequests <= 0 || a.Resources.TimeoutSeconds <= 0) {
			t.Fatalf("active adapter %s needs explicit request/time bounds", a.ID)
		}
		if a.Cleanup == "" || a.SafeProfile == "" || a.EvidenceRule == "" || len(a.Uncertainty) == 0 {
			t.Fatalf("adapter %s must state cleanup, safe profile, evidence rule and uncertainty", a.ID)
		}
		if !a.Supported && a.UnsupportedReason == "" {
			t.Fatalf("unsupported adapter %s must say why", a.ID)
		}
	}
	if _, ok := AdapterByID("fixture_reflection"); !ok {
		t.Fatal("fixture_reflection adapter missing")
	}
	fixture, _ := AdapterByID("fixture_reflection")
	if !fixture.RequiresFixture || fixture.AllowedForAgent {
		t.Fatal("the fixture proof must be fixture-only and not agent-run")
	}
}

func TestIncompleteAdapterFailsValidation(t *testing.T) {
	base, _ := AdapterByID("http_reflection")
	cases := map[string]func(*Adapter){
		"missing version":       func(a *Adapter) { a.Version = "" },
		"missing cleanup":       func(a *Adapter) { a.Cleanup = "" },
		"missing safe profile":  func(a *Adapter) { a.SafeProfile = "" },
		"missing evidence rule": func(a *Adapter) { a.EvidenceRule = "" },
		"missing uncertainty":   func(a *Adapter) { a.Uncertainty = nil },
		"missing classes":       func(a *Adapter) { a.Classes = nil },
		"class not in classes":  func(a *Adapter) { a.Classes = []string{"other"} },
		"intrusive unapproved":  func(a *Adapter) { a.Intrusive = true; a.RequiresAuthorization = false },
		"unsupported no reason": func(a *Adapter) { a.Supported = false; a.UnsupportedReason = "" },
		"active without bounds": func(a *Adapter) { a.Resources = AdapterResources{} },
		"unknown method":        func(a *Adapter) { a.Method = "magic" },
	}
	for name, mutate := range cases {
		a := base
		mutate(&a)
		if err := Validate(a); err == nil {
			t.Fatalf("%s: incomplete adapter must fail validation", name)
		}
	}
	if err := Validate(base); err != nil {
		t.Fatalf("the unmodified adapter must validate: %v", err)
	}
}

func TestAdapterForClassPrefersTheLeastIntrusiveCheck(t *testing.T) {
	got, ok := AdapterForClass("sql injection", false)
	if !ok || got.Intrusive {
		t.Fatalf("intrusive check selected without approval: %+v", got)
	}
	if got.ID == "" {
		t.Fatal("selection lost the passive fallback")
	}
	got, ok = AdapterForClass("sql injection", true)
	if !ok || !got.Intrusive || !got.RequiresAuthorization {
		t.Fatalf("approved selection = %+v, want an authorized intrusive adapter", got)
	}
}

func TestOutcomeValidation(t *testing.T) {
	for _, o := range []Outcome{OutcomeConfirmed, OutcomeLikely, OutcomeNotReproduced, OutcomeInconclusive,
		OutcomeNotApplicable, OutcomeBlocked, OutcomeRequiresApproval, OutcomeUnsupported, OutcomeFailed} {
		if !ValidOutcome(string(o)) {
			t.Fatalf("%s must be storable", o)
		}
	}
	if ValidOutcome("maybe") || ValidOutcome("") {
		t.Fatal("unknown outcomes must be refused")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
