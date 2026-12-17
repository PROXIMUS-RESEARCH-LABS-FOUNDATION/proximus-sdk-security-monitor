// SPDX-License-Identifier: Apache-2.0
package proximus

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const MonitorVersion = "0.3.0-alpha.4"

type MonitorEvent struct {
	EventID         string `json:"event_id"`
	EventType       string `json:"event_type"`
	Severity        string `json:"severity"`
	Message         string `json:"message"`
	TransactionHash string `json:"transaction_hash,omitempty"`
}

func (e MonitorEvent) Body() (map[string]any, error) {
	if err := identifier(e.EventID); err != nil {
		return nil, err
	}
	if e.Severity == "" {
		e.Severity = "info"
	}
	if !oneOf(e.EventType, "heartbeat", "transaction", "alert") || !oneOf(e.Severity, "info", "warning", "critical") || e.EventType == "alert" && e.Severity == "info" || e.EventType == "heartbeat" && (e.Severity != "info" || e.TransactionHash != "") {
		return nil, invalid("Invalid monitoring event.")
	}
	if len([]rune(e.Message)) > 500 {
		return nil, invalid("Message exceeds 500 characters.")
	}
	if e.TransactionHash != "" {
		if err := text(e.TransactionHash, "transaction hash", 256); err != nil {
			return nil, err
		}
	}
	b, err := encode(e, 4096)
	if err != nil {
		return nil, err
	}
	var body map[string]any
	err = decode(b, &body)
	return body, err
}

type SecurityMonitor struct {
	*Client
	integrationID string
}

func NewSecurityMonitor(options Options, integrationID string) (*SecurityMonitor, error) {
	if !match(`^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`, integrationID) {
		return nil, invalid("Invalid integration UUID.")
	}
	client, e := NewClient(options)
	if e != nil {
		return nil, e
	}
	return &SecurityMonitor{client, integrationID}, nil
}
func (m *SecurityMonitor) Record(ctx context.Context, event MonitorEvent) (map[string]any, error) {
	body, e := event.Body()
	if e != nil {
		return nil, e
	}
	var receipt map[string]any
	e = m.Request(ctx, "POST", "/v1/integrations/"+m.integrationID+"/events", body, "", &receipt)
	if e != nil {
		return nil, e
	}
	if receipt["ok"] != true {
		return nil, fail("INVALID_RESPONSE", "Invalid event receipt.")
	}
	return receipt, nil
}
func (m *SecurityMonitor) Heartbeat(ctx context.Context, eventID string) (map[string]any, error) {
	if eventID == "" {
		eventID = RequestID()
	}
	return m.Record(ctx, MonitorEvent{EventID: eventID, EventType: "heartbeat", Message: "sdk/v1/go/" + MonitorVersion})
}

// StartHeartbeat returns an idempotent stop function. The context cancels in-flight HTTP calls.
func (m *SecurityMonitor) StartHeartbeat(ctx context.Context, interval time.Duration, onError func(error)) (context.CancelFunc, error) {
	if interval == 0 {
		interval = time.Minute
	}
	if interval < 10*time.Second || interval > 240*time.Second || onError == nil {
		return nil, invalid("Provide onError and interval 10-240 seconds.")
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		for {
			if ctx.Err() != nil {
				return
			}
			_, e := m.Heartbeat(ctx, "")
			if e != nil && ctx.Err() == nil {
				onError(e)
			}
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return cancel, nil
}

type SandboxCase struct {
	Name     string
	Action   Action
	Expected Verdict
}
type SandboxResult struct {
	Name      string  `json:"name"`
	RequestID string  `json:"request_id"`
	Passed    bool    `json:"passed"`
	Verdict   Verdict `json:"verdict,omitempty"`
	Error     string  `json:"error,omitempty"`
	LatencyMS int64   `json:"latency_ms"`
}
type SandboxOptions struct {
	Authorized  bool
	Concurrency int
}

func RunSandboxChecks(ctx context.Context, client *Client, cases []SandboxCase, options SandboxOptions) ([]SandboxResult, error) {
	if !options.Authorized || !strings.HasPrefix(client.apiKey, "prox_test_") {
		return nil, invalid("Explicit authorization and a sandbox key are required.")
	}
	if options.Concurrency == 0 {
		options.Concurrency = 1
	}
	if options.Concurrency < 1 || options.Concurrency > 5 || len(cases) < 1 || len(cases) > 100 {
		return nil, invalid("Use 1-100 cases and concurrency 1-5.")
	}
	stable := make([]SandboxCase, len(cases))
	ids := map[string]bool{}
	for i, c := range cases {
		a, e := c.Action.snapshot()
		if e != nil {
			return nil, e
		}
		if e = text(c.Name, "case name", 128); e != nil {
			return nil, e
		}
		if ids[a.RequestID] || !oneOf(string(c.Expected), "allow", "challenge", "block") {
			return nil, invalid("Invalid expected verdict or duplicate ID.")
		}
		ids[a.RequestID] = true
		stable[i] = SandboxCase{c.Name, a, c.Expected}
	}
	results := make([]SandboxResult, len(stable))
	var next atomic.Int64
	var stop atomic.Bool
	var wg sync.WaitGroup
	for worker := 0; worker < options.Concurrency; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(stable) {
					return
				}
				c := stable[i]
				result := SandboxResult{Name: c.Name, RequestID: c.Action.RequestID}
				if stop.Load() || ctx.Err() != nil {
					result.Error = "CANCELLED"
					results[i] = result
					continue
				}
				start := time.Now()
				r, e := client.Review(ctx, c.Action)
				if e == nil && r.Environment != "sandbox" {
					stop.Store(true)
					e = fail("ENVIRONMENT_MISMATCH", "Production response; tests stopped.")
				}
				if e != nil {
					result.Error = "ERROR"
					var apiError *Error
					if errors.As(e, &apiError) {
						result.Error = apiError.Code
						if apiError.Status == 401 || apiError.Status == 403 || apiError.Status == 429 {
							stop.Store(true)
						}
					} else if ctx.Err() != nil {
						result.Error = "CANCELLED"
					}
				} else {
					result.Verdict = r.Verdict
					result.Passed = r.Verdict == c.Expected
				}
				result.LatencyMS = time.Since(start).Milliseconds()
				results[i] = result
			}
		}()
	}
	wg.Wait()
	return results, nil
}
