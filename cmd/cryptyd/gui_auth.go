package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"cryptyd/internal/actor"
	"cryptyd/internal/config"
	"cryptyd/internal/store"
)

func guiLaunchURL() (string, error) {
	st, err := store.OpenReadOnly(config.DataDir())
	if err != nil {
		return "", err
	}
	cfg := st.Settings()
	if err := waitForAPI(cfg.APIPort); err != nil {
		return "", err
	}
	code, err := mintLoginCode(cfg.APIPort, st.APIToken())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("http://127.0.0.1:%d/?code=%s&actor=%s", cfg.APIPort, url.QueryEscape(code), url.QueryEscape(actor.CurrentUsername())), nil
}

func mintLoginCode(port int, apiToken string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/auth/code", port), bytes.NewReader(nil))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login code request failed: %s", res.Status)
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		return "", err
	}
	if body.Code == "" {
		return "", fmt.Errorf("login code missing")
	}
	return body.Code, nil
}
