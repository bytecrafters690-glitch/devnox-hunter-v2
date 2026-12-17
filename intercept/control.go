package intercept

import "errors"

// ControlError reports whether err was produced by a platform target control
// (the pin gate, a block rule, a rendered-URL or redirect decision) rather than
// by the target. Callers use it to keep a refused request out of security
// verdicts: a target the platform refused to reach says nothing about whether
// the target is vulnerable.
func ControlError(err error) bool {
	var d *dialError
	var r *redirectError
	return errors.As(err, &d) || errors.As(err, &r)
}
