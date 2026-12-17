package server

import "testing"

func TestTargetGateDefault(t *testing.T) {
	if v := targetGateDefault(nil); v != nil {
		t.Fatal("omitted target_gate must default off for a new campaign")
	}
	off := false
	if v := targetGateDefault(&off); v == nil || *v {
		t.Fatal("an explicit false must opt the campaign out")
	}
	on := true
	if v := targetGateDefault(&on); v == nil || !*v {
		t.Fatal("an explicit true must stay on")
	}
}
