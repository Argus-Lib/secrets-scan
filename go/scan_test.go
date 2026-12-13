package argussecrets

import (
	"encoding/json"
	"os"
	"testing"
)

func TestVectors(t *testing.T) {
	b, _ := os.ReadFile("../spec/vectors/secrets-v1.json")
	var v struct {
		Cases []struct {
			Name   string   `json:"name"`
			Text   string   `json:"text"`
			Expect []string `json:"expect"`
		} `json:"cases"`
		Entropy []struct {
			Text    string  `json:"text"`
			Entropy float64 `json:"entropy"`
		} `json:"entropy"`
	}
	json.Unmarshal(b, &v)
	for _, c := range v.Cases {
		found := Scan(c.Text)
		for _, want := range c.Expect {
			ok := false
			for _, f := range found { if f == want { ok = true } }
			if !ok { t.Errorf("%s missing %s", c.Name, want) }
		}
		if len(c.Expect) == 0 && len(found) > 0 { t.Errorf("%s false positive %v", c.Name, found) }
	}
	for _, e := range v.Entropy {
		got := ShannonEntropy(e.Text)
		if got < e.Entropy-0.001 || got > e.Entropy+0.001 { t.Errorf("entropy %s: %f want %f", e.Text, got, e.Entropy) }
	}
}
