package main

import (
	"net/url"
	"strings"
)

// noiseSchemes are browser-internal schemes that never represent a real
// third-party or document origin; reports using them are dropped.
var noiseSchemes = []string{
	"chrome-extension:",
	"moz-extension:",
	"safari-extension:",
	"safari-web-extension:",
	"about:",
	"webkit-masked-url:",
}

// isNoise reports whether blocked-uri uses a browser-internal scheme.
func isNoise(blockedURI string) bool {
	lower := strings.ToLower(blockedURI)
	for _, scheme := range noiseSchemes {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	return false
}

// resolveDirective prefers effective-directive, falls back to the first
// whitespace token of violated-directive ("style-src 'self'" -> "style-src"),
// and reports "unknown" when both are empty.
func resolveDirective(b reportBody) string {
	if effective := strings.TrimSpace(b.EffectiveDirective); effective != "" {
		return effective
	}
	if tokens := strings.Fields(b.ViolatedDirective); len(tokens) > 0 {
		return tokens[0]
	}
	return "unknown"
}

// resolveBlockedOrigin normalizes blocked-uri into a stable origin label.
func resolveBlockedOrigin(blockedURI, documentURI string) string {
	switch blockedURI {
	case "inline":
		return "unsafe-inline"
	case "eval":
		return "unsafe-eval"
	}
	if strings.TrimSpace(blockedURI) == "" {
		return "unknown"
	}

	lower := strings.ToLower(blockedURI)
	for _, scheme := range []string{"data:", "blob:", "filesystem:"} {
		if strings.HasPrefix(lower, scheme) {
			return scheme
		}
	}

	u, err := url.Parse(blockedURI)
	if err != nil || u.Scheme == "" || u.Host == "" {
		// Not a hierarchical URL with a host (e.g. "ht!tp://::", "javascript:...").
		return "invalid"
	}
	origin := originOf(u)
	if docOrigin := documentOrigin(documentURI); docOrigin != "" && docOrigin == origin {
		return "self"
	}
	return origin
}

// originOf renders scheme://host[:port] with the host lowercased and default
// ports (:80 http, :443 https) dropped; non-default ports are kept.
func originOf(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && !isDefaultPort(scheme, port) {
		host += ":" + port
	}
	return scheme + "://" + host
}

func isDefaultPort(scheme, port string) bool {
	return (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
}

// documentOrigin returns the normalized origin of document-uri, or "" when it
// is missing or unparseable (in which case nothing can equal "self").
func documentOrigin(documentURI string) string {
	if strings.TrimSpace(documentURI) == "" {
		return ""
	}
	u, err := url.Parse(documentURI)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return originOf(u)
}

// resolveDisposition passes through the only two values the contract defines
// and maps everything else (missing included) to "unknown".
func resolveDisposition(disposition string) string {
	if disposition == "report" || disposition == "enforce" {
		return disposition
	}
	return "unknown"
}

// truncateRunes cuts s to at most n characters (runes), keeping the head.
// The cut happens on a rune boundary, so the result is always valid UTF-8
// (SEC-03 record field caps).
func truncateRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}
