package server

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/advtool"
)

// The Empire REST credentials are captured into memory before the startup scrub
// removes them from the environment, so the client keeps working while no child
// process (agent shell, custom tool) can read them.
func TestEmpireCredentialsCapturedBeforeScrub(t *testing.T) {
	t.Cleanup(func() { advtool.SetEmpireCredentials("", "") })
	for _, k := range secretEnv {
		t.Setenv(k, "probe-"+k)
	}
	t.Setenv("ARTEX_EMPIRE_USER", "empireadmin")
	t.Setenv("ARTEX_EMPIRE_PASSWORD", "password123")

	if !isSecretName("ARTEX_EMPIRE_USER") || !isSecretName("ARTEX_EMPIRE_PASSWORD") {
		t.Fatal("the Empire credentials must be in secretEnv")
	}
	captureToolCredentials()
	if !advtool.EmpireCredentialsConfigured() {
		t.Fatal("captureToolCredentials did not hand the values to the REST client")
	}
	ScrubSecretEnv()
	if os.Getenv("ARTEX_EMPIRE_USER") != "" || os.Getenv("ARTEX_EMPIRE_PASSWORD") != "" {
		t.Fatal("the Empire credentials are still in the process environment")
	}
	if !advtool.EmpireCredentialsConfigured() {
		t.Fatal("the captured credentials must survive the scrub in memory")
	}
}
