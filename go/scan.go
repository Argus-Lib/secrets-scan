// Package argussecrets — detect secrets via entropy + known patterns.
package argussecrets

import (
	"math"
	"regexp"
)

type rule struct {
	id  string
	pat *regexp.Regexp
}

var knownRules = []rule{
	{"AWS_ACCESS_KEY", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"GITHUB_TOKEN", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{"SLACK_TOKEN", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{"GOOGLE_API_KEY", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"PRIVATE_KEY_BLOCK", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	{"JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"STRIPE_KEY", regexp.MustCompile(`\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)},
	{"BEARER_AUTH", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*`)},
}

func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := map[rune]int{}
	runes := []rune(s)
	for _, r := range runes {
		freq[r]++
	}
	var ent float64
	for _, count := range freq {
		p := float64(count) / float64(len(runes))
		ent -= p * math.Log2(p)
	}
	return ent
}

func Scan(text string) []string {
	var found []string
	for _, r := range knownRules {
		if r.pat.MatchString(text) {
			found = append(found, r.id)
		}
	}
	return found
}
