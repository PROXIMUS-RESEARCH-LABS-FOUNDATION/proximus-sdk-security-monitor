package proximus

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTrafficMiddlewareAndReceiptBinding(t *testing.T) {
	action := "block"
	env := "sandbox"
	var events []TrafficEvent
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path[len(r.URL.Path)-9:] == "/evaluate" {
			raw, _ := json.Marshal(body)
			var e TrafficEvent
			json.Unmarshal(raw, &e)
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": "10000000-0000-4000-8000-000000000001", "event_id": e.EventID, "request_id": e.RequestID, "environment": env, "action": action, "mode": "enforce", "detections": []any{}})
		} else {
			var batch []TrafficEvent
			json.Unmarshal(body["events"], &batch)
			events = append(events, batch...)
			json.NewEncoder(w).Encode(map[string]any{"receipts": []any{map[string]any{"ok": false, "event_id": batch[0].EventID, "status": 503, "error": "unavailable"}}})
		}
	}))
	defer server.Close()
	m, err := NewSecurityMonitor(Options{APIKey: "prox_test_fixture", BaseURL: server.URL}, "10000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	failures := 0
	h := m.MonitorHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(201) }), TrafficMiddlewareOptions{Route: "/login", Enforce: true, Deadline: time.Second, OnError: func(error) { failures++ }})
	for _, a := range []string{"block", "challenge", "observe"} {
		action = a
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "https://example.test/login", nil))
		want := 403
		if a == "observe" {
			want = 201
		}
		if w.Code != want {
			t.Fatalf("%s: %d", a, w.Code)
		}
	}
	if calls != 1 || failures != 3 || len(events) != 3 {
		t.Fatalf("calls %d failures %d events %d", calls, failures, len(events))
	}
	env = "production"
	if _, err = m.EvaluateTraffic(context.Background(), NewTrafficEvent("POST", "example.test", "/login")); err == nil {
		t.Fatal("wrong environment accepted")
	}
}
func TestTrafficRedaction(t *testing.T) {
	e := NewTrafficEvent("POST", "example.test", "/login")
	e.Inputs = []InspectedInput{{Field: "password", Value: "secret"}, {Field: "q", Value: "hello"}}
	body, err := e.body()
	if err != nil {
		t.Fatal(err)
	}
	if len(body["inputs"].([]any)) != 1 {
		t.Fatal("secret retained")
	}
	e.Route = "/login?secret=value"
	if _, err = e.body(); err == nil {
		t.Fatal("query retained")
	}
}

func TestDetectionExplanationCompatibility(t *testing.T) {
	for _, raw := range []string{`{"model_id":"sql"}`, `{"model_id":"sql","explanation":{"title":"SQL Injection","remediation":["Use bound parameters"],"verification":["Repeat the controlled test"]}}`} {
		var detection TrafficDetection
		if err := json.Unmarshal([]byte(raw), &detection); err != nil {
			t.Fatal(err)
		}
		if len(raw) > 30 && (detection.Explanation == nil || len(detection.Explanation.Remediation) != 1) {
			t.Fatal("remediation missing")
		}
	}
}
