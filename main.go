package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const DefaultTokenSecret = "test_token_secret_or_megaplay_secret"
const TokenTtlSec = 90

func extractPathKey(rawUrl string) string {
	re := regexp.MustCompile(`/([a-f0-9]{32})/([a-f0-9]{32})/`)
	matches := re.FindStringSubmatch(rawUrl)
	if len(matches) < 3 {
		return ""
	}
	return strings.ToLower(matches[1] + "/" + matches[2])
}

func generateToken(pathKey string, secret string, ttlSec int) (string, int64) {
	now := time.Now().Unix()
	expiresAt := now + int64(ttlSec)
	payload := fmt.Sprintf("%d|%s", expiresAt, pathKey)

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	sig := mac.Sum(nil)

	tokenPayloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return tokenPayloadB64 + "." + sigB64, expiresAt
}

func cleanUrlWithoutToken(rawUrl string) string {
	parsed, err := url.Parse(rawUrl)
	if err != nil {
		return rawUrl
	}
	q := parsed.Query()
	q.Del("token")
	q.Del("t")
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

func proxyHandler(w http.ResponseWriter, r *http.Request) {
	rawUrl := r.URL.Query().Get("url")
	if rawUrl == "" {
		http.Error(w, "Missing ?url= parameter", http.StatusBadRequest)
		return
	}

	cleaned := cleanUrlWithoutToken(rawUrl)

	targetUrl := cleaned
	if strings.Contains(targetUrl, "master.m3u8") && !strings.Contains(targetUrl, "t=") {
		sep := "?"
		if strings.Contains(targetUrl, "?") {
			sep = "&"
		}
		targetUrl = targetUrl + sep + "t=sub"
	}

	pathKey := extractPathKey(targetUrl)
	secret := os.Getenv("TOKEN_SECRET")
	if secret == "" {
		secret = DefaultTokenSecret
	}

	if pathKey != "" {
		token, _ := generateToken(pathKey, secret, TokenTtlSec)
		sep := "?"
		if strings.Contains(targetUrl, "?") {
			sep = "&"
		}
		targetUrl = targetUrl + sep + "token=" + url.QueryEscape(token)
	}

	w.Header().Set("Access-Control-Allow-Origin", "*")
	http.Redirect(w, r, targetUrl, http.StatusFound)
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "10000"
	}

	http.HandleFunc("/proxy", proxyHandler)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("MegaPlay Go Proxy & Token Signer is running. Use /proxy?url=..."))
	})

	log.Printf("MegaPlay Go Proxy listening on port %s...", port)
	if err := http.ListenAndServe(":"+port, nil); err != nil {
		log.Fatal(err)
	}
}
