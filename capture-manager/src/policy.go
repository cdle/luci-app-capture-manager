package main

import (
	"errors"
	"net"
	"slices"
	"strings"
)

func validateDomainPattern(pattern string) (string, error) {
	value := canonical(pattern)
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = value[2:]
	}
	if value == "" || len(value) > 253 || strings.ContainsAny(value, " \t\r\n/") {
		return "", errors.New("invalid domain")
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return "", errors.New("domain needs at least two labels")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid domain label")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", errors.New("domain uses ASCII letters, digits and hyphens only")
			}
		}
	}
	if wildcard {
		return "*." + value, nil
	}
	return value, nil
}

func domainMatches(patterns []string, host string) bool {
	host = canonical(host)
	if host == "" {
		return false
	}
	for _, pattern := range patterns {
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:]
			if strings.HasSuffix(host, suffix) {
				remainder := strings.TrimSuffix(host, suffix)
				labels := strings.Split(remainder, ".")
				if len(labels) != 0 && labels[0] != "" && !slices.Contains(labels, "") {
					return true
				}
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}

func validMAC(value string) (string, error) {
	parsed, err := net.ParseMAC(value)
	if err != nil || len(parsed) != 6 || parsed[0]&1 != 0 {
		return "", errors.New("expected a unicast MAC address")
	}
	text := parsed.String()
	if text == "00:00:00:00:00:00" || text == "ff:ff:ff:ff:ff:ff" {
		return "", errors.New("reserved MAC address")
	}
	return text, nil
}
