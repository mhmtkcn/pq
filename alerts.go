// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"
)

// scoreState is what the monitor remembers between runs, per domain.
type scoreState map[string]HistoryPoint

func loadState(path string) scoreState {
	st := scoreState{}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

func (st scoreState) save(path string) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(path, b, 0o644)
}

// scoreDrops compares new results with the remembered ones and returns a
// message for every domain whose score fell by at least minDrop points.
func scoreDrops(st scoreState, reports []*Report, minDrop int) []string {
	var out []string
	for _, r := range reports {
		if r.Overall == StError {
			continue // an outage isn't a regression in the configuration
		}
		if prev, ok := st[r.Domain]; ok && prev.Score-r.Score.Value >= minDrop {
			msg := fmt.Sprintf("%s: post-quantum readiness dropped from %d/100 (%s) to %d/100 (%s) since %s.", r.Domain, prev.Score, prev.Grade, r.Score.Value, r.Score.Grade, prev.At.Format("2 Jan 2006"))
			if len(r.Actions) > 0 {
				msg += " Top fix: " + r.Actions[0].Text
			}
			out = append(out, msg)
		}
		st[r.Domain] = HistoryPoint{At: r.CheckedAt, Score: r.Score.Value, Grade: r.Score.Grade, Overall: r.Overall}
	}
	return out
}

// postWebhook sends the alerts as {"text": ...}, which Slack, Mattermost,
// Google Chat and Teams workflow webhooks all accept.
func postWebhook(url string, msgs []string) error {
	text := "PQ Ready alert\n"
	for _, m := range msgs {
		text += "• " + m + "\n"
	}
	body, _ := json.Marshal(map[string]string{"text": text})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return deliverWebhook(ctx, url, body, http.DefaultTransport)
}

// deliverWebhook never sends alerts over cleartext or to a redirect target.
// Do not return transport errors: they may contain the secret endpoint URL.
func deliverWebhook(ctx context.Context, raw string, body []byte, transport http.RoundTripper) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid HTTPS webhook endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("webhook delivery failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook answered HTTP %d", resp.StatusCode)
	}
	return nil
}
