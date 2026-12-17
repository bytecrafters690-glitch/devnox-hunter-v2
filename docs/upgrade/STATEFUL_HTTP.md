# Phase 6 — Stateful HTTP testing

Status: implemented and verified on this host. Unit and agent tests pass;
traffic-package tests, including an end-to-end capture-tag test through the real
recording proxy, pass. No schema change: the phase reuses the existing traffic
store and evidence bindings.

The phase answers one question: can an agent run a real, ordered HTTP exchange —
login → token → next request — and have the *actual recorded traffic* of each
step available as evidence, without the model ever holding the session secret?

The model supplies the steps. Deterministic code owns everything else: which
URLs may be contacted, when a step may run, what a value becomes, what stops the
run, what the caller is allowed to see.

## 1. Pieces

| Piece | File | Role |
| --- | --- | --- |
| Sequence engine | `httpseq/httpseq.go` | Validation, templating, extraction, stop conditions, redacted preview. No network, no DB imports. |
| Agent tool | `agent/http_sequence_tool.go` | `http_sequence`: schema, transport, cookie jar, target gate, capture-tag use. |
| Capture tags | `traffic/capturetag.go` | Registers a tag, strips its header at the proxy, resolves it to the recorded exchange id. |
| Recording return | `traffic/traffic.go` | `record`/`recordViews` return the exchange id; the sink resolves the flow's tag with it. |
| Sink hooks | `traffic/rewrite_flow.go` | `noteRequestTag` on request, `resolveFlowTag` after recording, `dropFlowTag` when no exchange is produced. |
| Seed registry | `agent/toolcatalog.go` | `http_sequence` bound to planner, mainagent and pentest agents. |

No second proxy, no second session store. The cookie jar is per run and lives in
the tool process; recorded exchanges live in the existing SQLite traffic store.

## 2. One request = one recorded exchange

The sequence client uses a single `http.Client` with:

- its own `net/http/cookiejar`, so a login's `Set-Cookie` is sent on later steps;
- `CheckRedirect` returning `http.ErrUseLastResponse`, so a `3xx` is a result,
  not a hidden follow-up request.

Because redirects are not followed, every step is exactly one recorded exchange
and the next hop is an explicit, visible step. A `3xx` step reports its `Location`
and the cookies it set.

## 3. Capture-tag correlation (why not a second record)

The recording proxy names an exchange when it records it
(`<unix>-<seq%10000>`) and has no channel to tell the client. Calling the target
directly and then recording it separately would either duplicate traffic or
bypass the recording proxy — both unacceptable.

Instead, before each step the tool registers a random 128-bit tag and sends it in
`X-ARTEX-Capture-Tag`. In the proxy's request hook the sink:

1. removes every such header line from the request (the target never sees it,
   and it cannot be confused with an application header),
2. accepts the tag only when exactly one well-formed 32-hex value is present and
   the tag is live (registered, not released, not forged),
3. remembers the tag for that flow.

After the exchange is recorded, the sink resolves the tag with the exchange id.
The tool waits up to five seconds, then releases the tag either way. A tag is
single-use — `sync.Once` guarantees the first resolving exchange wins, so a tag
accidentally sent on two requests cannot rebind or panic — and short-lived.

When traffic capture is off, `SetSequenceCapture(nil)` is wired and the tool
**refuses to run**. A sequence whose steps would not be recorded cannot become
evidence, and the tool says so instead of producing text that looks like proof.

## 4. Tool semantics

Input:

```json
{
  "steps": [
    {"method": "GET",  "url": "https://app.example/login", "extract": {"csrf": "name=\"csrf\" value=\"([^\"]+)\""}},
    {"method": "POST", "url": "https://app.example/login",
     "headers": {"Content-Type": "application/x-www-form-urlencoded"},
     "body": "user={{user}}&csrf={{csrf}}"},
    {"method": "GET",  "url": "https://app.example/admin"}
  ],
  "variables": {"user": "alice"},
  "timeout_ms": 15000
}
```

Per step the result reports: index, method, rendered URL, status, duration,
content type, `Location`, body size and truncation flag, a redacted preview,
the **names** of cookies set, the **names** of variables extracted, the real
`traffic_id`, `recorded`, and `error` when the step failed.

The result never carries a header value, a cookie value, an extracted value, or
a response body.

### Deterministic controls

| Control | Rule |
| --- | --- |
| Validation | Whole sequence validated before anything is sent: 1..20 steps, absolute http/https URLs after rendering, token-only methods and header names, no CR/LF/NUL in header values or bodies, ≤200 headers, ≤32 extractions per step, ≤64 initial variables, patterns ≤512 bytes and must compile, values ≤8192 bytes, bodies ≤2 MiB. |
| Templating | `{{name}}` with letters, digits, `_`, `.`, `-`. A rendered string that still contains `{{`/`}}` is rejected as malformed. An unknown variable stops the run **before** that request is sent — a half-rendered target is never dispatched. |
| Extraction | Regex over this step's response body; first capture group, else the whole match. A pattern that does not match stops the sequence at that step. |
| Stop conditions | Transport/platform error, target-gate refusal, missing variable, extraction miss, value over the size cap, context cancellation. The first failure stops the run; no later step executes with stale state. |
| Non-2xx | A `4xx`/`5xx` is a completed step with its status, not an engine error; the model decides what it means. Only platform refusals and transport failures stop the run. |
| Redaction | Every known variable value of ≥4 bytes — initial variables and values extracted by any step — is replaced with `[redacted]` in each step's preview, longest first, before truncation to 512 runes. A token echoed by a later page is masked too. |
| Budgets | Per-request timeout 15 s default, 60 s cap, applied with `context.WithTimeout`; body read capped at 2 MiB + 1 byte to detect truncation. Requests are governed by the egress governor like every other platform client. |

## 5. Transport and security

`sequenceTransport` mirrors `verify_finding`:

- With a recording proxy configured (`SetProxy`, the same pair WebFetch/Bash
  use): the request goes through that proxy and exits via the global egress
  proxy. The proxy records it, which is what resolves the capture tag.
- Without a proxy: a plain egress-governed transport when the target gate is off
  for the run, or a cloned transport with `Proxy=nil`,
  `intercept.PinnedDialer("http_sequence", true)` and keep-alives disabled when
  the gate is on.

In every path the rendered URL is checked with
`intercept.GateRenderedURL(ctx, "http_sequence", url)` immediately before the
send, and a refusal is returned as the step's error — never as a target verdict.

The tool is a `writeTool`. `http_sequence` is deliberately **not** in
`intercept.noTargetTools`: like `verify_finding`, its URLs *are* targets, so the
early hook scans the arguments and each rendered URL is gated again at send time.
Header names owned by the transport (`Content-Length`, `Transfer-Encoding`,
`Connection`, `Proxy-Connection`, `Keep-Alive`, `Trailer`, `Upgrade`) are
dropped from model input so they cannot contradict the body actually written.

## 6. Evidence flow

```text
http_sequence step 2 → traffic_id 1723456789-17
      ↓ (model or operator)
report_finding traffic_refs: [{traffic_id: "1723456789-17", role: "proof"}]
  or bind_finding_traffic {finding_id, traffic_id, role}
      ↓
finding_traffic_bindings → evidence.Store reads the exchange, seals heads,
                           SHA-256 content addressing
```

The tool itself writes nothing. The id it returns is the same id the traffic UI,
reports and verification engine use, so a bound step is byte-identical to what
the proxy stored — no copy, no reformatting, no re-sending.

## 7. Tests

| Test | What it proves |
| --- | --- |
| `httpseq`: `TestRunCarriesExtractedValueIntoNextStep` | Step 1's csrf token is rendered into step 2's body; ids carried through. |
| `httpseq`: `TestRunStopsWhenExtractionMisses` | A non-matching pattern stops the run; no later step runs. |
| `httpseq`: `TestRunStopsOnSenderError` | A sender error ends the sequence. |
| `httpseq`: `TestUnknownVariableStopsBeforeSend` | A missing variable stops the run before the request is dispatched. |
| `httpseq`: `TestValidateRejectsBadInput` | Bad methods/headers/templates/patterns are rejected before sending. |
| `httpseq`: `TestRunRejectsRelativeURL` | Relative or non-http URLs are never sent. |
| `httpseq`: `TestLimitsCapSteps` | The step cap is enforced. |
| `httpseq`: `TestPreviewRedactsExtractedValue` | A token in the page is masked with `[redacted]`. |
| `httpseq`: `TestPreviewRedactsValuesFromEarlierSteps` | A token echoed by a later page is masked too. |
| `httpseq`: `TestCookiesAndFinalURLAreReported` | Cookie names (values withheld) and the `Location` are reported. |
| `httpseq`: `TestCancelledContextStops` | Cancellation stops the run. |
| `agent`: `TestHTTPSequenceCarriesSessionAndExtractionAsEvidence` | Two real steps against `httptest`: session cookie carried, csrf extracted and rendered, both steps return `traffic_id` and `recorded`, preview contains the page flag, result leaks neither the cookie nor the token, two tags registered. |
| `agent`: `TestHTTPSequenceRefusesWithoutCapture` | With capture off the tool refuses, naming traffic capture. |
| `agent`: `TestHTTPSequenceStopsWhenExtractionMisses` | One request only on an extraction miss. |
| `agent`: `TestHTTPSequenceSeededForAgents` | The tool is in planner/mainagent/worker sets and the pentest seed, with description and schema. |
| `traffic`: `TestCaptureTagBindsRecordedExchange` | Through the real recording proxy: the tag resolves to the recorded exchange id, the target never sees the header, the recorded request does not contain it, an unknown tag binds nothing, a reused tag keeps the first exchange, and an unrecorded (direct) request stays unresolved. |
| `agent`: `TestDomainToolsDeclareNoTarget` | `http_sequence` is exempt from the domain-tool assertion because it is a network tool, like `verify_finding`. |

Full traffic suite (all prior replay/rewrite/recording tests) passes with the
capture-tag hooks: 53 s, `ok`.

## 8. Limitations

- Sequences are bounded (20 steps, 2 MiB bodies, 512-rune previews). A larger
  flow is composed by the agent in several calls.
- Only the response body is searched for extractions; headers are readable by
  the model only through the status/type/location fields, not as values.
- The cookie jar is `net/http/cookiejar` policy: public-suffix style rules are
  not applied (no public-suffix list is embedded), which matches browsers only
  for ordinary hosts.
- Capture requires the recording proxy. A deployment running with traffic
  capture off gets a refusal, not an unrecorded sequence.
- A confirmed sequence is not a vulnerability verdict. Proving impact remains
  the verification engine's job (`verify_finding`), which consumes the same
  traffic ids.
