// Package bizlogic implements the Step 10 business-logic state machine:
// flow extraction from http_sequences, state transition tracking, and
// mutation suggestion (coupon stacking, cart tamper, checkout bypass, etc.).
package bizlogic

import (
	"encoding/json"
	"regexp"
	"strings"
)

// FlowType is the business intent of a sequence.
type FlowType string

const (
	FlowCart       FlowType = "cart"
	FlowCheckout   FlowType = "checkout"
	FlowInvite     FlowType = "invite"
	FlowCoupon     FlowType = "coupon"
	FlowOrder      FlowType = "order"
	FlowRegistration FlowType = "registration"
	FlowPasswordReset FlowType = "password_reset"
)

// MutationType is the tamper attack type.
type MutationType string

const (
	MutationCouponStacking   MutationType = "coupon_stacking"
	MutationNegativeQuantity MutationType = "negative_quantity"
	MutationPriceTamper      MutationType = "price_tamper"
	MutationQuantityTamper   MutationType = "quantity_tamper"
	MutationBypassValidation MutationType = "bypass_validation"
	MutationInviteAbuse      MutationType = "invite_abuse"
	MutationCartTamper       MutationType = "cart_tamper"
)

// Flow represents a business flow extracted from an http_sequence.
type Flow struct {
	Type        FlowType        `json:"type"`
	Description string          `json:"description"`
	Variables   map[string]any  `json:"variables"`
	Steps       []FlowStep      `json:"steps"`
	State       map[string]any  `json:"state"`
}

// FlowStep is one step in a business flow.
type FlowStep struct {
	Index          int            `json:"index"`
	URL            string         `json:"url"`
	Method         string         `json:"method"`
	TransitionType string         `json:"transition_type"` // add_item, remove_item, apply_coupon, checkout
	Params         map[string]any `json:"params"`
	Extracted      map[string]string `json:"extracted"`
	Body           string         `json:"body"` // request body
	Response       string         `json:"response"` // response body preview
}

// Mutation is a suggested tamper attack.
type Mutation struct {
	Type            MutationType  `json:"type"`
	TargetState     map[string]any `json:"target_state"`
	RequestTemplate map[string]any `json:"request_template"` // http_sequence step with tampered values
	Confidence      float64       `json:"confidence"`
	Why             string        `json:"why"`
}

// Analyzer extracts business flows from http_sequence JSON.
type Analyzer struct {
	// pattern detectors per flow type
	cartURLPatterns      []*regexp.Regexp
	checkoutURLPatterns  []*regexp.Regexp
	couponURLPatterns    []*regexp.Regexp
	inviteURLPatterns    []*regexp.Regexp
}

// NewAnalyzer creates a flow analyzer with default patterns.
func NewAnalyzer() *Analyzer {
	return &Analyzer{
		cartURLPatterns:      compilePatterns(`/cart`, `/basket`, `/bag`, `/add.*item`, `/remove.*item`),
		checkoutURLPatterns:  compilePatterns(`/checkout`, `/order`, `/purchase`, `/pay`),
		couponURLPatterns:    compilePatterns(`/coupon`, `/promo`, `/discount`, `/voucher`),
		inviteURLPatterns:    compilePatterns(`/invite`, `/referral`, `/share`),
	}
}

func compilePatterns(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, regexp.MustCompile(`(?i)`+p))
	}
	return out
}

// ClassifyFlow determines the business intent of a sequence from its URLs.
func (a *Analyzer) ClassifyFlow(sequenceJSON json.RawMessage) FlowType {
	var seq struct {
		Steps []struct {
			URL string `json:"url"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(sequenceJSON, &seq); err != nil {
		return ""
	}
	for _, step := range seq.Steps {
		if a.matchesAny(step.URL, a.cartURLPatterns) {
			return FlowCart
		}
		if a.matchesAny(step.URL, a.checkoutURLPatterns) {
			return FlowCheckout
		}
		if a.matchesAny(step.URL, a.couponURLPatterns) {
			return FlowCoupon
		}
		if a.matchesAny(step.URL, a.inviteURLPatterns) {
			return FlowInvite
		}
	}
	return ""
}

// ExtractFlowFull extracts full flow with steps, params, and transition types.
func (a *Analyzer) ExtractFlowFull(sequenceJSON json.RawMessage) (FlowType, []FlowStep) {
	var seq struct {
		Steps []struct {
			Method   string         `json:"method"`
			URL      string         `json:"url"`
			Headers  map[string]string `json:"headers"`
			Body     string         `json:"body"`
			Extract  map[string]string `json:"extract"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(sequenceJSON, &seq); err != nil {
		return "", nil
	}
	steps := make([]FlowStep, 0, len(seq.Steps))
	flowType := FlowType("")
	for i, step := range seq.Steps {
		tt := a.classifyTransition(step.URL, step.Method, step.Body)
		if flowType == "" && tt != "" {
			flowType = a.classifyFlowFromTransition(tt)
		}
		params := a.parseBodyParams(step.Body)
		steps = append(steps, FlowStep{
			Index:          i,
			URL:            step.URL,
			Method:         step.Method,
			TransitionType: tt,
			Params:         params,
			Extracted:      step.Extract,
			Body:           step.Body,
			Response:       "",
		})
	}
	if flowType == "" && len(steps) > 0 {
		flowType = FlowType("generic")
	}
	return flowType, steps
}

func (a *Analyzer) classifyTransition(url, method, body string) string {
	lowerURL := strings.ToLower(url)
	if strings.Contains(lowerURL, "add") || strings.Contains(lowerURL, "item") {
		return "add_item"
	}
	if strings.Contains(lowerURL, "remove") || strings.Contains(lowerURL, "delete") {
		return "remove_item"
	}
	if strings.Contains(lowerURL, "coupon") || strings.Contains(lowerURL, "promo") {
		return "apply_coupon"
	}
	if strings.Contains(lowerURL, "checkout") || strings.Contains(lowerURL, "pay") || strings.Contains(lowerURL, "order") {
		return "checkout"
	}
	if strings.Contains(lowerURL, "invite") || strings.Contains(lowerURL, "referral") {
		return "invite"
	}
	if strings.Contains(lowerURL, "login") {
		return "login"
	}
	if strings.Contains(lowerURL, "register") || strings.Contains(lowerURL, "signup") {
		return "register"
	}
	return ""
}

func (a *Analyzer) classifyFlowFromTransition(tt string) FlowType {
	switch tt {
	case "add_item", "remove_item":
		return FlowCart
	case "checkout":
		return FlowCheckout
	case "apply_coupon":
		return FlowCoupon
	case "invite":
		return FlowInvite
	case "login":
		return FlowCart
	case "register":
		return FlowRegistration
	default:
		return ""
	}
}

func (a *Analyzer) parseBodyParams(body string) map[string]any {
	out := map[string]any{}
	if body == "" {
		return out
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err == nil {
		return m
	}
	for _, pair := range strings.Split(body, "&") {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 {
			out[kv[0]] = kv[1]
		}
	}
	return out
}

func (a *Analyzer) matchesAny(s string, patterns []*regexp.Regexp) bool {
	for _, p := range patterns {
		if p.MatchString(s) {
			return true
		}
	}
	return false
}

// SuggestMutations proposes tamper attacks for a flow.
func (a *Analyzer) SuggestMutations(flow Flow) []Mutation {
	var out []Mutation
	switch flow.Type {
	case FlowCart:
		out = append(out, a.cartMutations(flow)...)
	case FlowCheckout:
		out = append(out, a.checkoutMutations(flow)...)
	case FlowCoupon:
		out = append(out, a.couponMutations(flow)...)
	case FlowInvite:
		out = append(out, a.inviteMutations(flow)...)
	}
	return out
}

func (a *Analyzer) cartMutations(flow Flow) []Mutation {
	var out []Mutation
	// Negative quantity
	for _, step := range flow.Steps {
		if strings.Contains(step.URL, "add") || strings.Contains(step.URL, "item") {
			if qty, ok := step.Params["quantity"].(float64); ok && qty > 0 {
				tampered := map[string]any{
					"method": step.Method,
					"url":    step.URL,
					"body":   tamperJSONBody(step.Params, "quantity", -1),
				}
				out = append(out, Mutation{
					Type:            MutationNegativeQuantity,
					TargetState:     map[string]any{"cart_quantity": -1},
					RequestTemplate: tampered,
					Confidence:      0.6,
					Why:             "negative quantity may cause refund or balance manipulation",
				})
			}
		}
	}
	// Price tamper
	for _, step := range flow.Steps {
		if price, ok := step.Params["price"].(float64); ok && price > 0 {
			tampered := map[string]any{
				"method": step.Method,
				"url":    step.URL,
				"body":   tamperJSONBody(step.Params, "price", 0.01),
			}
			out = append(out, Mutation{
				Type:            MutationPriceTamper,
				TargetState:     map[string]any{"item_price": 0.01},
				RequestTemplate: tampered,
				Confidence:      0.5,
				Why:             "tamper item price to minimum value",
			})
		}
	}
	return out
}

func (a *Analyzer) checkoutMutations(flow Flow) []Mutation {
	var out []Mutation
	// Coupon stacking
	for _, step := range flow.Steps {
		if strings.Contains(step.URL, "coupon") || strings.Contains(step.URL, "promo") {
			tampered := map[string]any{
				"method": step.Method,
				"url":    step.URL,
				"body":   tamperJSONBody(step.Params, "coupon", "STACKED-ANOTHER"),
			}
			out = append(out, Mutation{
				Type:            MutationCouponStacking,
				TargetState:     map[string]any{"coupons_applied": 2},
				RequestTemplate: tampered,
				Confidence:      0.4,
				Why:             "apply multiple coupons in sequence or duplicate request",
			})
		}
	}
	// Bypass validation
	for _, step := range flow.Steps {
		if strings.Contains(step.URL, "checkout") || strings.Contains(step.URL, "pay") {
			tampered := map[string]any{
				"method": step.Method,
				"url":    step.URL,
				"body":   tamperJSONBody(step.Params, "skip_validation", true),
			}
			out = append(out, Mutation{
				Type:            MutationBypassValidation,
				TargetState:     map[string]any{"validation_skipped": true},
				RequestTemplate: tampered,
				Confidence:      0.3,
				Why:             "inject skip_validation flag or bypass payment step",
			})
		}
	}
	return out
}

func (a *Analyzer) couponMutations(flow Flow) []Mutation {
	var out []Mutation
	// Coupon stacking is the primary coupon mutation
	return append(out, a.checkoutMutations(flow)...)
}

func (a *Analyzer) inviteMutations(flow Flow) []Mutation {
	var out []Mutation
	// Invite abuse: generate many invites or bypass one-per-user limit
	for _, step := range flow.Steps {
		if strings.Contains(step.URL, "invite") || strings.Contains(step.URL, "referral") {
			tampered := map[string]any{
				"method": step.Method,
				"url":    step.URL,
				"body":   tamperJSONBody(step.Params, "count", 100),
			}
			out = append(out, Mutation{
				Type:            MutationInviteAbuse,
				TargetState:     map[string]any{"invites_generated": 100},
				RequestTemplate: tampered,
				Confidence:      0.5,
				Why:             "request bulk invite generation or bypass rate limit",
			})
		}
	}
	return out
}

// tamperJSONBody modifies a JSON body (represented as map) by replacing a key.
// If the body is not JSON, returns the original as string.
func tamperJSONBody(params map[string]any, key string, newValue any) map[string]any {
	out := make(map[string]any, len(params))
	for k, v := range params {
		if k == key {
			out[k] = newValue
		} else {
			out[k] = v
		}
	}
	return out
}
