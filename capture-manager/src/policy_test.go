package main

import "testing"

func TestDomainPatternsAndMatching(t *testing.T) {
	for input, want := range map[string]string{
		"Example.COM.":    "example.com",
		"*.Example.com.":  "*.example.com",
		"a-b.example.org": "a-b.example.org",
	} {
		got, err := validateDomainPattern(input)
		if err != nil || got != want {
			t.Fatalf("%q -> %q, %v (want %q)", input, got, err, want)
		}
	}
	for _, bad := range []string{"", "localhost", "*.", "a..b.example", "-a.example", "*.*.example", "a_b.example", "example.com/path"} {
		if _, err := validateDomainPattern(bad); err == nil {
			t.Errorf("accepted invalid domain %q", bad)
		}
	}
	if !domainMatches([]string{"example.com"}, "EXAMPLE.COM.") || domainMatches([]string{"example.com"}, "a.example.com") {
		t.Fatal("exact policy matching is wrong")
	}
	if !domainMatches([]string{"*.example.com"}, "a.example.com") ||
		!domainMatches([]string{"*.example.com"}, "a.b.example.com") ||
		domainMatches([]string{"*.example.com"}, "example.com") {
		t.Fatal("wildcard policy matching is wrong")
	}
	if !scriptDomainMatches([]string{"example.com"}, "api.example.com") ||
		!scriptDomainMatches([]string{"example.com"}, "example.com") ||
		scriptDomainMatches([]string{"example.com"}, "notexample.com") {
		t.Fatal("script suffix matching is wrong")
	}
}

func TestValidMACRejectsReservedAddresses(t *testing.T) {
	if mac, err := validMAC("02:AA:BB:CC:DD:EE"); err != nil || mac != "02:aa:bb:cc:dd:ee" {
		t.Fatalf("valid MAC rejected: %q, %v", mac, err)
	}
	for _, bad := range []string{"", "02:00:00:00:00", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "not-a-mac"} {
		if _, err := validMAC(bad); err == nil {
			t.Errorf("accepted invalid MAC %q", bad)
		}
	}
}
