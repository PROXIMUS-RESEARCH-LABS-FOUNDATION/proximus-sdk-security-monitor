// SPDX-License-Identifier: Apache-2.0
package proximus

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type InspectedInput struct {
	Field string `json:"field"`
	Value string `json:"value"`
	Kind  string `json:"kind,omitempty"`
}
type ProviderDetection struct {
	ModelID  string `json:"model_id"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
}
type EdgeContext struct {
	Country    string   `json:"country,omitempty"`
	ASN        *uint32  `json:"asn,omitempty"`
	TLSVersion string   `json:"tls_version,omitempty"`
	RuleIDs    []string `json:"rule_ids,omitempty"`
	Action     string   `json:"action,omitempty"`
	BotScore   *int     `json:"bot_score,omitempty"`
	WAFScore   *int     `json:"waf_score,omitempty"`
}
type TrafficEvent struct {
	Edge                  *EdgeContext        `json:"edge,omitempty"`
	ProviderDetections    []ProviderDetection `json:"provider_detections,omitempty"`
	EventID               string              `json:"event_id"`
	RequestID             string              `json:"request_id"`
	OccurredAt            string              `json:"occurred_at"`
	Method                string              `json:"method"`
	Host                  string              `json:"host"`
	Route                 string              `json:"route"`
	Phase                 string              `json:"phase,omitempty"`
	Source                string              `json:"source,omitempty"`
	Scheme                string              `json:"scheme,omitempty"`
	ClientIP              string              `json:"client_ip,omitempty"`
	IPSource              string              `json:"ip_source,omitempty"`
	ActorRef              string              `json:"actor_ref,omitempty"`
	SessionRef            string              `json:"session_ref,omitempty"`
	KeyRef                string              `json:"key_ref,omitempty"`
	EdgeRequestID         string              `json:"edge_request_id,omitempty"`
	TraceID               string              `json:"trace_id,omitempty"`
	Deployment            string              `json:"deployment,omitempty"`
	Status                int                 `json:"status,omitempty"`
	DurationMS            float64             `json:"duration_ms,omitempty"`
	RequestBytes          int64               `json:"request_bytes,omitempty"`
	ResponseBytes         int64               `json:"response_bytes,omitempty"`
	Inputs                []InspectedInput    `json:"inputs,omitempty"`
	Signals               []string            `json:"signals,omitempty"`
	AuthenticationSubject string              `json:"authentication_subject,omitempty"`
	Enforcement           string              `json:"enforcement,omitempty"`
	DecisionID            string              `json:"decision_id,omitempty"`
	Inspection            string              `json:"inspection,omitempty"`
	AuthorizedTest        bool                `json:"authorized_test"`
}
type FindingExplanation struct {
	Title          string   `json:"title"`
	Summary        string   `json:"summary"`
	Evidence       string   `json:"evidence"`
	Impact         string   `json:"impact"`
	SeverityReason string   `json:"severity_reason"`
	Remediation    []string `json:"remediation"`
	Verification   []string `json:"verification"`
	Limitation     string   `json:"limitation"`
}
type TrafficDetection struct {
	Explanation     *FindingExplanation `json:"explanation,omitempty"`
	ModelID         string              `json:"model_id"`
	DetectorID      string              `json:"detector_id"`
	DetectorVersion int                 `json:"detector_version"`
	Severity        string              `json:"severity"`
	Confidence      string              `json:"confidence"`
	Stage           string              `json:"stage"`
	Evidence        map[string]any      `json:"evidence"`
}
type TrafficDecision struct {
	OK              bool               `json:"ok"`
	Status          int                `json:"status"`
	ID              string             `json:"id"`
	EventID         string             `json:"event_id"`
	RequestID       string             `json:"request_id"`
	Environment     string             `json:"environment"`
	Action          string             `json:"action"`
	Mode            string             `json:"mode"`
	Detections      []TrafficDetection `json:"detections"`
	CatalogVersion  string             `json:"catalog_version"`
	DetectorVersion string             `json:"detector_version"`
	PolicyRevision  int                `json:"policy_revision"`
	Coverage        map[string]any     `json:"coverage"`
	ReceivedAt      string             `json:"received_at"`
	Replayed        bool               `json:"replayed"`
	Error           string             `json:"error,omitempty"`
}

func NewTrafficEvent(method, host, route string) TrafficEvent {
	return TrafficEvent{EventID: RequestID(), RequestID: RequestID(), OccurredAt: time.Now().UTC().Format(time.RFC3339Nano), Method: method, Host: host, Route: route, Phase: "request", IPSource: "unavailable", Inspection: "metadata_only"}
}
func (e TrafficEvent) body() (map[string]any, error) {
	if !match(`^[A-Za-z0-9_.:-]{1,128}$`, e.EventID) || !match(`^[A-Za-z0-9_.:-]{1,128}$`, e.RequestID) || !match(`^/[^?#\r\n]*$`, e.Route) || len(e.Route) > 512 || len(e.Inputs) > 24 {
		return nil, invalid("Invalid traffic IDs, route template or input count.")
	}
	selected := make([]InspectedInput, 0, len(e.Inputs))
	for _, input := range e.Inputs {
		if match(`(?i)password|passwd|secret|token|cookie|authorization|private.?key|seed|mnemonic|card.?number|cvv|cvc|api.?key|access.?key|one.?time.?pass|security.?code|(^|[^a-z])(pin|pan|otp|totp|mfa|2fa|iban|pwd)([^a-z]|$)|card.?pan|card.?pin|pin.?code|otp.?code`, input.Field) || input.Kind == "code" {
			continue
		}
		if !match(`^[A-Za-z0-9_.\[\]-]{1,100}$`, input.Field) || len([]rune(input.Value)) > 4096 {
			return nil, invalid("Invalid inspected field or value length.")
		}
		selected = append(selected, input)
	}
	e.Inputs = selected
	if len(selected) == 0 && e.Inspection == "complete" {
		e.Inspection = "metadata_only"
	}
	b, err := encode(e, 60000)
	if err != nil {
		return nil, err
	}
	var body map[string]any
	err = decode(b, &body)
	return body, err
}
func (m *SecurityMonitor) validateTraffic(d TrafficDecision, e TrafficEvent) error {
	env := "production"
	if strings.HasPrefix(m.apiKey, "prox_test_") {
		env = "sandbox"
	}
	if !d.OK || d.EventID != e.EventID || d.RequestID != e.RequestID || d.Environment != env || !oneOf(d.Action, "observe", "challenge", "block") || !oneOf(d.Mode, "observe", "enforce") || !match(`^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`, d.ID) {
		return fail("INVALID_RESPONSE", "Invalid monitoring decision.")
	}
	return nil
}
func (m *SecurityMonitor) MonitoringConfiguration(ctx context.Context) (map[string]any, error) {
	var result map[string]any
	err := m.trafficClient().Request(ctx, "GET", "/v1/integrations/"+m.integrationID+"/monitoring", nil, "", &result)
	return result, err
}
func (m *SecurityMonitor) EvaluateTraffic(ctx context.Context, event TrafficEvent) (TrafficDecision, error) {
	var result TrafficDecision
	event.Phase = "request"
	event.Enforcement = "none"
	if event.DecisionID != "" {
		return result, invalid("A new evaluation cannot reference a previous decision.")
	}
	body, err := event.body()
	if err != nil {
		return result, err
	}
	err = m.trafficClient().Request(ctx, "POST", "/v1/integrations/"+m.integrationID+"/traffic/evaluate", body, "", &result)
	if err == nil {
		err = m.validateTraffic(result, event)
	}
	return result, err
}
func (m *SecurityMonitor) ReportTraffic(ctx context.Context, events []TrafficEvent) ([]TrafficDecision, error) {
	if len(events) < 1 || len(events) > 25 {
		return nil, invalid("Send 1-25 traffic events.")
	}
	seen := map[string]bool{}
	bodies := []map[string]any{}
	for _, e := range events {
		if seen[e.EventID] {
			return nil, invalid("Use unique event IDs.")
		}
		seen[e.EventID] = true
		b, err := e.body()
		if err != nil {
			return nil, err
		}
		bodies = append(bodies, b)
	}
	var result struct {
		Receipts []TrafficDecision `json:"receipts"`
	}
	err := m.trafficClient().Request(ctx, "POST", "/v1/integrations/"+m.integrationID+"/traffic", map[string]any{"events": bodies}, "", &result)
	if err != nil {
		return nil, err
	}
	if len(result.Receipts) != len(events) {
		return nil, fail("INVALID_RESPONSE", "Invalid monitoring receipts.")
	}
	for i, d := range result.Receipts {
		if d.OK {
			if err = m.validateTraffic(d, events[i]); err != nil {
				return nil, err
			}
		} else if d.EventID != events[i].EventID || d.Status < 400 || d.Status > 599 {
			return nil, fail("INVALID_RESPONSE", "Invalid monitoring failure receipt.")
		}
	}
	return result.Receipts, nil
}

type TrafficMiddlewareOptions struct {
	Route         string
	Enforce       bool
	FailOpen      bool
	Deadline      time.Duration
	Context       func(*http.Request, *TrafficEvent) error
	Signals       func(*http.Request, int) []string
	Challenge     http.Handler
	OnError       func(error)
	AwaitDelivery bool // wait for receipt in short-lived jobs
}
type monitoredResponse struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *monitoredResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *monitoredResponse) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *monitoredResponse) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	n, e := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, e
}

// MonitorHTTP accepts identity and selected inputs only from your trusted Context callback.
// Calls are bounded by Deadline. A failed check blocks by default. Report failures go to OnError.
func (m *SecurityMonitor) MonitorHTTP(next http.Handler, o TrafficMiddlewareOptions) http.Handler {
	slots := make(chan struct{}, 64)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		event := NewTrafficEvent(r.Method, r.Host, o.Route)
		event.Scheme = "http"
		if r.TLS != nil {
			event.Scheme = "https"
		}
		deadline := o.Deadline
		if deadline <= 0 {
			deadline = 400 * time.Millisecond
		}
		reportError := func(e error) {
			if o.OnError != nil {
				o.OnError(e)
			}
		}
		out := &monitoredResponse{ResponseWriter: w}
		enforcement := "observed"
		var decision TrafficDecision
		var err error
		if o.Context != nil {
			err = o.Context(r, &event)
		}
		if err == nil && o.Enforce {
			ctx, cancel := context.WithTimeout(r.Context(), deadline)
			decision, err = m.EvaluateTraffic(ctx, event)
			cancel()
		}
		w.Header().Set("X-Proximus-Request-ID", event.RequestID)
		if err != nil {
			reportError(err)
			enforcement = "failed"
			if !o.Enforce || o.FailOpen {
				next.ServeHTTP(out, r)
			} else {
				http.Error(out, "Request could not be completed.", 503)
			}
		} else if decision.Action == "block" {
			enforcement = "blocked"
			http.Error(out, "Request blocked.", 403)
		} else if decision.Action == "challenge" {
			if o.Challenge != nil {
				enforcement = "challenged"
				o.Challenge.ServeHTTP(out, r)
			} else {
				enforcement = "blocked"
				http.Error(out, "Additional verification required.", 403)
			}
		} else {
			next.ServeHTTP(out, r)
		}
		if out.status == 0 {
			out.status = 200
		}
		event.EventID = RequestID()
		event.Phase = "response"
		event.Status = out.status
		event.ResponseBytes = out.bytes
		event.DurationMS = float64(time.Since(started).Microseconds()) / 1000
		event.Enforcement = enforcement
		event.DecisionID = decision.ID
		if decision.ID != "" {
			event.Inputs = nil
			event.Inspection = "metadata_only"
		}
		if o.Signals != nil {
			event.Signals = o.Signals(r, out.status)
		}
		// Copy mutable slices before returning control to application code.
		body, encodeErr := event.body()
		if encodeErr != nil {
			reportError(encodeErr)
			return
		}
		raw, encodeErr := encode(body, 60000)
		if encodeErr != nil {
			reportError(encodeErr)
			return
		}
		var stable TrafficEvent
		if err := decode(raw, &stable); err != nil {
			reportError(err)
			return
		}
		parent := context.WithoutCancel(r.Context())
		deliver := func() {
			ctx, cancel := context.WithTimeout(parent, deadline)
			defer cancel()
			receipts, err := m.ReportTraffic(ctx, []TrafficEvent{stable})
			if err != nil {
				reportError(err)
			} else if !receipts[0].OK {
				reportError(fmt.Errorf("monitoring outcome: HTTP %d", receipts[0].Status))
			}
		}
		if o.AwaitDelivery {
			deliver()
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); deliver() }()
		default:
			reportError(fmt.Errorf("monitoring outcome queue full"))
		}
	})
}

// trafficClient preserves explicit endpoints and shares the existing connection pool.
func (m *SecurityMonitor) trafficClient() *Client {
	client := *m.Client
	if client.baseURL == "https://api.proximus.sh" {
		client.baseURL = "https://api.v1.proximus.sh/monitor"
	}
	return &client
}
