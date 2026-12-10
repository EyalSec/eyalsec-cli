package sarif

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Run "go test ./sarif -update" after a deliberate change to the output, then
// validate the golden files against the SARIF schema: tools/validate_sarif.py.
var update = flag.Bool("update", false, "rewrite the golden files")

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func indent(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := json.Indent(&out, bytes.TrimSpace(b), "", "  "); err != nil {
		t.Fatal(err)
	}
	out.WriteByte('\n')
	return out.Bytes()
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGolden(t *testing.T) {
	for _, name := range []string{"export-python", "export-empty", "export-two-products"} {
		t.Run(name, func(t *testing.T) {
			out, _, err := ForCodeScanning(read(t, name+".sarif"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			got := indent(t, out)
			golden := filepath.Join("testdata", name+".golden.sarif")
			if *update {
				if err := os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s differs from its golden file; run: go test ./sarif -update\n%s", name, got)
			}
		})
	}
}

func TestPythonExport(t *testing.T) {
	out, info, err := ForCodeScanning(read(t, "export-python.sarif"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if info.Results != 4 || info.Truncated || len(info.Tools) != 1 || info.Tools[0] != "es-python" {
		t.Fatalf("info = %+v", info)
	}
	log := decode(t, out)
	if log["version"] != "2.1.0" || !strings.Contains(log["$schema"].(string), "sarif-schema-2.1.0") {
		t.Fatalf("version/schema: %v %v", log["version"], log["$schema"])
	}
	run := log["runs"].([]any)[0].(map[string]any)
	d := run["tool"].(map[string]any)["driver"].(map[string]any)
	if d["name"] != "es-python" || d["informationUri"] != "https://eyalsec.com" || d["organization"] != "EyalSec" {
		t.Errorf("driver = %v %v %v", d["name"], d["informationUri"], d["organization"])
	}
	if full := d["fullDescription"].(map[string]any)["text"].(string); !strings.HasPrefix(full, "es-python is runtime application self-protection (RASP)") {
		t.Errorf("fullDescription = %q", full)
	}

	// One rule per sink, each keeping the server's CWE tags, and pointing at
	// the guide for its class.
	wantHelp := map[string]string{
		"os system":        "https://eyalsec.com/docs/python-command-injection",
		"sqlite execute":   "https://eyalsec.com/docs/python-sql-injection",
		"open":             "https://eyalsec.com/docs/python-path-traversal-ssrf",
		"subprocess shell": "https://eyalsec.com/docs/python-command-injection",
	}
	wantCWE := map[string]string{
		"os system": "external/cwe/cwe-78", "sqlite execute": "external/cwe/cwe-89",
		"open": "external/cwe/cwe-22", "subprocess shell": "external/cwe/cwe-78",
	}
	rules := d["rules"].([]any)
	if len(rules) != len(wantHelp) {
		t.Fatalf("%d rules", len(rules))
	}
	for _, r := range rules {
		rule := r.(map[string]any)
		id := rule["id"].(string)
		if rule["helpUri"] != wantHelp[id] {
			t.Errorf("%s helpUri = %v", id, rule["helpUri"])
		}
		tags, _ := json.Marshal(rule["properties"].(map[string]any)["tags"])
		if !strings.Contains(string(tags), wantCWE[id]) {
			t.Errorf("%s tags = %s", id, tags)
		}
	}

	results := run["results"].([]any)
	first := results[0].(map[string]any)
	if first["partialFingerprints"].(map[string]any)["eyalsecEventKey/v1"] != "3f2a9c0d5b7e41a6c8d2e0f19b4a7c55" {
		t.Error("the server's fingerprint must be kept as it is")
	}
	loc := first["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
	if loc["artifactLocation"].(map[string]any)["uri"] != "app/tools.py" || loc["region"].(map[string]any)["startLine"] != float64(31) {
		t.Errorf("location = %v", loc)
	}

	// The call path, outermost call first, ending at the operation.
	flows := first["codeFlows"].([]any)
	steps := flows[0].(map[string]any)["threadFlows"].([]any)[0].(map[string]any)["locations"].([]any)
	if len(steps) != 3 {
		t.Fatalf("%d steps", len(steps))
	}
	var uris, msgs []string
	for _, s := range steps {
		l := s.(map[string]any)["location"].(map[string]any)
		uris = append(uris, l["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"].(string))
		msgs = append(msgs, l["message"].(map[string]any)["text"].(string))
	}
	if got := strings.Join(uris, " > "); got != "file:///usr/lib/python3.13/site-packages/flask/app.py > app/views.py > app/tools.py" {
		t.Errorf("path = %s", got)
	}
	if msgs[0] != "Call 1 of 3 on the path: dispatch_request" || msgs[2] != "Data from socket reached os system here, in ping" {
		t.Errorf("messages = %q", msgs)
	}
	// The stack itself is untouched: a step is a copy, not the same object.
	frame := first["stacks"].([]any)[0].(map[string]any)["frames"].([]any)[0].(map[string]any)["location"].(map[string]any)
	if _, has := frame["message"]; has {
		t.Error("the stack frame gained a message")
	}

	// A frame with no function name still makes a step.
	second := results[1].(map[string]any)
	steps = second["codeFlows"].([]any)[0].(map[string]any)["threadFlows"].([]any)[0].(map[string]any)["locations"].([]any)
	if m := steps[0].(map[string]any)["location"].(map[string]any)["message"].(map[string]any)["text"]; m != "Call 1 of 2 on the path" {
		t.Errorf("message = %v", m)
	}
	// One frame, or none, is a location and not a path.
	for _, i := range []int{2, 3} {
		if _, has := results[i].(map[string]any)["codeFlows"]; has {
			t.Errorf("result %d has a codeFlow", i)
		}
	}
}

func TestEveryLocationIsInTheCheckout(t *testing.T) {
	for _, c := range []struct {
		uri, want string
		rewritten bool
	}{
		{"eyalsec://machine/web-01", "machine/web-01", true},
		{"eyalsec://machine/my%20box", "machine/my%20box", true},
		{"https://app.example.com/static/app.js?v=3#top", "app.example.com/static/app.js", true},
		{"chrome-extension://abcdefgh/content.js", "abcdefgh/content.js", true},
		{"file:///srv/app/x.py", "file:///srv/app/x.py", false},
		{"FILE:///srv/app/x.py", "FILE:///srv/app/x.py", false},
		{"app/tools.py", "app/tools.py", false},
		{"https://", "https://", false},
	} {
		got, ok := withoutScheme(c.uri)
		if !ok {
			got = c.uri
		}
		if got != c.want || ok != c.rewritten {
			t.Errorf("withoutScheme(%q) = %q, %v; want %q, %v", c.uri, got, ok, c.want, c.rewritten)
		}
	}

	// In a whole file: the result's location, with the exported URI kept.
	out, _, err := ForCodeScanning(read(t, "export-python.sarif"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), `"artifactLocation":{"uri":"eyalsec://`) {
		t.Error("a location still has the eyalsec scheme")
	}
	var found bool
	for _, r := range decode(t, out)["runs"].([]any)[0].(map[string]any)["results"].([]any) {
		pl := r.(map[string]any)["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
		if pl["artifactLocation"].(map[string]any)["uri"] == "machine/worker-02" {
			found = true
			if got := pl["properties"].(map[string]any)["exported_uri"]; got != "eyalsec://machine/worker-02" {
				t.Errorf("properties.exported_uri = %v", got)
			}
		}
	}
	if !found {
		t.Error("no result is located at machine/worker-02")
	}
}

func TestCategory(t *testing.T) {
	ids := func(name, category string) string {
		t.Helper()
		out, _, err := ForCodeScanning(read(t, name), Options{Category: category})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range decode(t, out)["runs"].([]any) {
			got = append(got, r.(map[string]any)["automationDetails"].(map[string]any)["id"].(string))
		}
		return strings.Join(got, " ")
	}
	for _, c := range []struct{ file, category, want string }{
		{"export-python.sarif", "", "eyalsec/python/"},
		{"export-python.sarif", "es-python/ci-myrepo", "es-python/ci-myrepo/"},
		{"export-python.sarif", "/nightly/", "nightly/"},
		{"export-two-products.sarif", "nightly", "nightly/browser/ nightly/python/"},
		{"export-empty.sarif", "nightly", "nightly/"},
	} {
		if got := ids(c.file, c.category); got != c.want {
			t.Errorf("%s with category %q: ids = %q, want %q", c.file, c.category, got, c.want)
		}
	}
}

func TestTwoProductsBecomeTwoRuns(t *testing.T) {
	out, info, err := ForCodeScanning(read(t, "export-two-products.sarif"), Options{DocsBase: "https://eyalsec.example/"})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Truncated || info.Results != 2 || strings.Join(info.Tools, ",") != "es-chromium,es-python" {
		t.Fatalf("info = %+v", info)
	}
	runs := decode(t, out)["runs"].([]any)
	if len(runs) != 2 {
		t.Fatalf("%d runs", len(runs))
	}
	wantID := []string{"eyalsec/browser/", "eyalsec/python/"}
	wantRule := []string{"Element.innerHTML", "pickle loads"}
	for i, r := range runs {
		run := r.(map[string]any)
		if id := run["automationDetails"].(map[string]any)["id"]; id != wantID[i] {
			t.Errorf("run %d id = %v", i, id)
		}
		rules := run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
		results := run["results"].([]any)
		if len(rules) != 1 || len(results) != 1 {
			t.Fatalf("run %d: %d rules, %d results", i, len(rules), len(results))
		}
		res := results[0].(map[string]any)
		if rules[0].(map[string]any)["id"] != wantRule[i] || res["ruleId"] != wantRule[i] || res["ruleIndex"] != float64(0) {
			t.Errorf("run %d: rule %v, result %v at index %v", i, rules[0].(map[string]any)["id"], res["ruleId"], res["ruleIndex"])
		}
		if run["properties"].(map[string]any)["exported"] != float64(1) {
			t.Errorf("run %d exported = %v", i, run["properties"].(map[string]any)["exported"])
		}
		if _, ok := run["invocations"]; !ok {
			t.Errorf("run %d lost the truncation notice", i)
		}
	}
	// Only es-python rules point at the Python guides, at the address given.
	chromium := runs[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
	if chromium["rules"].([]any)[0].(map[string]any)["helpUri"] != "https://eyalsec.com/docs/events#impact-tags" {
		t.Error("an es-chromium rule's helpUri changed")
	}
	if _, has := chromium["fullDescription"]; has {
		t.Error("es-chromium got es-python's description")
	}
	python := runs[1].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
	if got := python["rules"].([]any)[0].(map[string]any)["helpUri"]; got != "https://eyalsec.example/docs/python-deserialization-code-injection" {
		t.Errorf("helpUri = %v", got)
	}
	if python["informationUri"] != "https://eyalsec.example" {
		t.Errorf("informationUri = %v", python["informationUri"])
	}
}

func TestEmptyExport(t *testing.T) {
	out, info, err := ForCodeScanning(read(t, "export-empty.sarif"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if info.Results != 0 || len(info.Tools) != 1 || info.Tools[0] != "es-python" {
		t.Fatalf("info = %+v", info)
	}
	run := decode(t, out)["runs"].([]any)[0].(map[string]any)
	if r, ok := run["results"].([]any); !ok || len(r) != 0 {
		t.Errorf("results must stay an empty array, got %v", run["results"])
	}
}

func TestRunningTwiceChangesNothing(t *testing.T) {
	for _, name := range []string{"export-python.sarif", "export-two-products.sarif"} {
		once, _, err := ForCodeScanning(read(t, name), Options{})
		if err != nil {
			t.Fatal(err)
		}
		twice, _, err := ForCodeScanning(once, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(once, twice) {
			t.Errorf("%s: a second pass changed the file", name)
		}
	}
}

func TestNumbersAreKeptExactly(t *testing.T) {
	in := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"EyalSec","rules":[]}},"results":[` +
		`{"ruleId":"open","message":{"text":"x"},"properties":{"event_id":9007199254740993,"agent":"es-python","agent_kind":"python"}}]}]}`
	out, _, err := ForCodeScanning([]byte(in), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"event_id":9007199254740993`) {
		t.Errorf("a large event id was rounded: %s", out)
	}
}

func TestRefusesWhatIsNotSARIF(t *testing.T) {
	for _, in := range []string{
		``, `not json`, `[]`, `{"count":0,"events":[]}`, `{"version":"2.0.0","runs":[]}`,
		`{"version":"2.1.0"}`, `{"version":"2.1.0","runs":[1]}`,
	} {
		if _, _, err := ForCodeScanning([]byte(in), Options{}); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
	// A valid file with no runs is passed through.
	out, _, err := ForCodeScanning([]byte(`{"version":"2.1.0","runs":[]}`), Options{})
	if err != nil || !strings.Contains(string(out), `"runs":[]`) {
		t.Errorf("%s %v", out, err)
	}
}

func TestUnknownShapesAreLeftAlone(t *testing.T) {
	// No product named anywhere: the server's tool name stays. Odd values
	// where objects are expected must not panic.
	in := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"EyalSec","rules":[null,7]}},` +
		`"results":[null,{"ruleId":"x","stacks":[{"frames":[null,{"location":null}]}]},{"stacks":"no"}]}]}`
	out, info, err := ForCodeScanning([]byte(in), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if info.Tools[0] != "EyalSec" || strings.Contains(string(out), "codeFlows") {
		t.Errorf("%+v %s", info, out)
	}
}
