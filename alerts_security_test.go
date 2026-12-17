package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type webhookTransport func(*http.Request) (*http.Response, error)

func (f webhookTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestWebhookEndpointSafety(t *testing.T) {
	for _, u := range []string{"http://example.com/secret", "https://user:secret@example.com", "https://", "%"} {
		if e := deliverWebhook(context.Background(), u, nil, http.DefaultTransport); e == nil {
			t.Errorf("accepted invalid endpoint")
		}
	}
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed redirect") }))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	if e := deliverWebhook(context.Background(), origin.URL, []byte("test"), origin.Client().Transport); e == nil {
		t.Fatal("accepted redirect")
	}
	e := deliverWebhook(context.Background(), "https://example.com/secret", nil, webhookTransport(func(r *http.Request) (*http.Response, error) { return nil, errors.New(r.URL.String()) }))
	if e == nil || strings.Contains(e.Error(), "secret") {
		t.Fatalf("secret was not protected: %v", e)
	}
}
