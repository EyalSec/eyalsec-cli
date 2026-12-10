// Package sarif prepares the SARIF 2.1.0 file of an EyalSec events export
// (POST /api/events_export?format=sarif) for code scanning tools such as
// GitHub code scanning and DefectDojo.
//
// The server's file is the authority on what was found: the rules, their CWE
// tags, the locations and the fingerprints are kept exactly as it wrote them.
// ForCodeScanning adds what a code scanning tool shows best:
//
//   - one run per product, with the product as the tool, so es-python findings
//     are filed under the tool "es-python";
//   - a helpUri per rule that opens the guide for that class of finding, where
//     the user guide has one;
//   - a codeFlow per result, built from the result's call path, so a viewer
//     that draws paths shows the calls that led to the operation.
//
// The package uses only the standard library and never talks to the network.
package sarif

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// DefaultDocsBase is where the user guide lives.
const DefaultDocsBase = "https://eyalsec.com"

// esPythonDescription says what es-python is, for a viewer that shows the
// tool's description.
const esPythonDescription = "es-python is runtime application self-protection (RASP) and interactive application " +
	"security testing (IAST) for Python, made by EyalSec. It runs your Django, Flask or FastAPI application, " +
	"worker, script or test suite unchanged and reports or blocks SQL injection, command injection, insecure " +
	"deserialization, path traversal and SSRF at the operation."

// Options changes how ForCodeScanning writes links.
type Options struct {
	// DocsBase is the address the guide links start with. Empty means
	// DefaultDocsBase.
	DocsBase string
	// Category names the analysis: it becomes each run's automationDetails.id
	// ("<Category>/", or "<Category>/<product>/" when the file holds more than
	// one product). A code host keeps one set of alerts per category, so two
	// jobs that upload for the same commit each need their own. Empty keeps
	// "eyalsec/<product>/".
	Category string
}

// Info describes the file ForCodeScanning produced.
type Info struct {
	Tools     []string // tool.driver.name of each run, in order
	Results   int      // results across every run
	Truncated bool     // the server stopped at its row limit
}

// guidePages maps the class of a rule (its "impact" property) to the page of
// the user guide that explains that class for Python programs.
var guidePages = map[string]string{
	"sqli":                   "/docs/python-sql-injection",
	"command injection":      "/docs/python-command-injection",
	"argument injection":     "/docs/python-command-injection",
	"path traversal":         "/docs/python-path-traversal-ssrf",
	"arbitrary file write":   "/docs/python-path-traversal-ssrf",
	"file deletion":          "/docs/python-path-traversal-ssrf",
	"ssrf":                   "/docs/python-path-traversal-ssrf",
	"unsafe deserialization": "/docs/python-deserialization-code-injection",
	"rce":                    "/docs/python-deserialization-code-injection",
}

type obj = map[string]any

// ForCodeScanning takes the SARIF file of an events export and returns it
// prepared for a code scanning tool, as compact JSON. Running it on its own
// output changes nothing.
func ForCodeScanning(in []byte, o Options) ([]byte, Info, error) {
	var info Info
	docs := strings.TrimRight(o.DocsBase, "/")
	if docs == "" {
		docs = DefaultDocsBase
	}

	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber() // event ids and counts stay exactly as the server wrote them
	var log obj
	if err := dec.Decode(&log); err != nil {
		return nil, info, fmt.Errorf("the export is not JSON: %w", err)
	}
	if v, _ := log["version"].(string); v != "2.1.0" {
		return nil, info, errors.New("the export is not a SARIF 2.1.0 file")
	}
	runs, ok := log["runs"].([]any)
	if !ok {
		return nil, info, errors.New("the export is not a SARIF 2.1.0 file: it has no runs")
	}

	var out []any
	for _, r := range runs {
		run, ok := r.(obj)
		if !ok {
			return nil, info, errors.New("the export is not a SARIF 2.1.0 file: a run is not an object")
		}
		if p, _ := run["properties"].(obj); p != nil {
			if t, _ := p["truncated"].(bool); t {
				info.Truncated = true
			}
		}
		for _, part := range splitByProduct(run) {
			nameTool(part, docs)
			linkRules(part, docs)
			for _, res := range results(part) {
				checkoutURIs(res)
				addCodeFlow(res)
				info.Results++
			}
			info.Tools = append(info.Tools, driverName(part))
			out = append(out, part)
		}
	}
	if cat := strings.Trim(o.Category, "/"); cat != "" {
		for _, r := range out {
			part := r.(obj)
			id := cat + "/"
			if len(out) > 1 {
				kind := prop(part["tool"].(obj)["driver"].(obj), "agent_kind")
				if kind == "" {
					kind = "other"
				}
				id += kind + "/"
			}
			part["automationDetails"] = obj{"id": id}
		}
	}
	log["runs"] = out
	if out == nil {
		log["runs"] = []any{}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(log); err != nil {
		return nil, info, err
	}
	return buf.Bytes(), info, nil
}

// checkoutURIs rewrites every location that is not a file. A code host places
// each result in the checkout, and GitHub refuses a whole upload when one
// location has another scheme: the export's "eyalsec://machine/web-01" for an
// event that names no file, or the script URL of a page event. Such a URI
// becomes a relative one without the scheme ("machine/web-01",
// "app.example.com/static/app.js"), which the host lists with no code view,
// and the URI as exported is kept beside it in properties.exported_uri.
func checkoutURIs(v any) {
	switch t := v.(type) {
	case obj:
		if al, _ := t["artifactLocation"].(obj); al != nil {
			if u, _ := al["uri"].(string); u != "" {
				if rel, ok := withoutScheme(u); ok {
					al["uri"] = rel
					props, _ := t["properties"].(obj)
					if props == nil {
						props = obj{}
						t["properties"] = props
					}
					props["exported_uri"] = u
				}
			}
		}
		for _, c := range t {
			checkoutURIs(c)
		}
	case []any:
		for _, c := range t {
			checkoutURIs(c)
		}
	}
}

// withoutScheme turns "scheme://host/path?query" into "host/path" for every
// scheme but file. ok is false for a file URI, a relative one, and one that
// would leave nothing.
func withoutScheme(u string) (rel string, ok bool) {
	i := strings.Index(u, "://")
	if i <= 0 || strings.EqualFold(u[:i], "file") {
		return "", false
	}
	for _, r := range u[:i] {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if !letter && !(r >= '0' && r <= '9') && r != '+' && r != '-' && r != '.' {
			return "", false
		}
	}
	rel = u[i+3:]
	if j := strings.IndexAny(rel, "?#"); j >= 0 {
		rel = rel[:j]
	}
	rel = strings.Trim(rel, "/")
	return rel, rel != ""
}

func results(run obj) []obj {
	list, _ := run["results"].([]any)
	out := make([]obj, 0, len(list))
	for _, r := range list {
		if m, ok := r.(obj); ok {
			out = append(out, m)
		}
	}
	return out
}

func driver(run obj) obj {
	tool, _ := run["tool"].(obj)
	d, _ := tool["driver"].(obj)
	return d
}

func driverName(run obj) string {
	n, _ := driver(run)["name"].(string)
	return n
}

func prop(o obj, key string) string {
	p, _ := o["properties"].(obj)
	s, _ := p[key].(string)
	return s
}

// splitByProduct returns the run as it is when every result came from one
// product, and otherwise one run per product, in the order the products first
// appear. Each part keeps only the rules its results use, and gets its own
// automationDetails.id, because a code host keeps one analysis per id.
func splitByProduct(run obj) []obj {
	res := results(run)
	var kinds []string
	seen := map[string]bool{}
	for _, r := range res {
		k := prop(r, "agent_kind")
		if !seen[k] {
			seen[k] = true
			kinds = append(kinds, k)
		}
	}
	if len(kinds) <= 1 {
		return []obj{run}
	}

	d := driver(run)
	rules, _ := d["rules"].([]any)
	parts := make([]obj, 0, len(kinds))
	for _, kind := range kinds {
		part := obj{}
		for k, v := range run {
			part[k] = v
		}
		nd := obj{}
		for k, v := range d {
			nd[k] = v
		}
		var (
			partRules   = []any{}
			partResults = []any{}
			newIndex    = map[int]int{}
			agent       string
		)
		for _, r := range res {
			if prop(r, "agent_kind") != kind {
				continue
			}
			if agent == "" {
				agent = prop(r, "agent")
			}
			if old, ok := ruleIndex(r); ok && old < len(rules) {
				idx, done := newIndex[old]
				if !done {
					idx = len(partRules)
					newIndex[old] = idx
					partRules = append(partRules, rules[old])
				}
				r["ruleIndex"] = json.Number(fmt.Sprint(idx))
			}
			partResults = append(partResults, r)
		}
		nd["rules"] = partRules
		nd["properties"] = obj{"agent": agent, "agent_kind": kind}
		part["tool"] = obj{"driver": nd}
		part["results"] = partResults
		id := kind
		if id == "" {
			id = "other"
		}
		part["automationDetails"] = obj{"id": "eyalsec/" + id + "/"}
		if p, _ := run["properties"].(obj); p != nil {
			np := obj{}
			for k, v := range p {
				np[k] = v
			}
			if _, ok := np["exported"]; ok {
				np["exported"] = json.Number(fmt.Sprint(len(partResults)))
			}
			part["properties"] = np
		}
		parts = append(parts, part)
	}
	return parts
}

func ruleIndex(result obj) (int, bool) {
	n, ok := result["ruleIndex"].(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil || i < 0 {
		return 0, false
	}
	return int(i), true
}

// product returns the product a run's results came from ("es-python"), or ""
// when the run does not say.
func product(run obj) string {
	for _, r := range results(run) {
		if a := prop(r, "agent"); a != "" {
			return a
		}
	}
	return prop(driver(run), "agent")
}

// nameTool files the run under its product. A run that names no product keeps
// the name the server gave it.
func nameTool(run obj, docs string) {
	d := driver(run)
	if d == nil {
		return
	}
	p := product(run)
	if !strings.HasPrefix(p, "es-") {
		return
	}
	d["name"] = p
	d["fullName"] = "EyalSec " + p
	d["organization"] = "EyalSec"
	d["informationUri"] = docs
	if p == "es-python" {
		d["shortDescription"] = obj{"text": "Runtime application self-protection (RASP) and interactive application security testing (IAST) for Python, by EyalSec."}
		d["fullDescription"] = obj{"text": esPythonDescription}
	}
}

// linkRules points each es-python rule at the guide for its class.
func linkRules(run obj, docs string) {
	if product(run) != "es-python" {
		return
	}
	rules, _ := driver(run)["rules"].([]any)
	for _, r := range rules {
		rule, ok := r.(obj)
		if !ok {
			continue
		}
		if page, ok := guidePages[prop(rule, "impact")]; ok {
			rule["helpUri"] = docs + page
		}
	}
}

// addCodeFlow gives a result a codeFlow built from its call path: the frames
// of its first stack, from the outermost call to the one that performed the
// operation. A result with fewer than two frames, or one that already has a
// codeFlow, is left as it is.
func addCodeFlow(res obj) {
	if _, has := res["codeFlows"]; has {
		return
	}
	stacks, _ := res["stacks"].([]any)
	if len(stacks) == 0 {
		return
	}
	stack, _ := stacks[0].(obj)
	frames, _ := stack["frames"].([]any)
	var locs []obj
	for _, f := range frames {
		frame, _ := f.(obj)
		loc, _ := frame["location"].(obj)
		if loc != nil {
			locs = append(locs, loc)
		}
	}
	if len(locs) < 2 {
		return
	}

	sink, _ := res["ruleId"].(string)
	if sink == "" {
		sink = "the operation"
	}
	what := "Untrusted data"
	if s := prop(res, "source"); s != "" {
		what = "Data from " + s
	}

	// A stack lists the innermost frame first; a path reads from the outside in.
	n := len(locs)
	steps := make([]any, 0, n)
	for i := n - 1; i >= 0; i-- {
		loc := clone(locs[i]).(obj)
		fn := functionName(loc)
		var text string
		switch {
		case i == 0 && fn != "":
			text = fmt.Sprintf("%s reached %s here, in %s", what, sink, fn)
		case i == 0:
			text = fmt.Sprintf("%s reached %s here", what, sink)
		case fn != "":
			text = fmt.Sprintf("Call %d of %d on the path: %s", n-i, n, fn)
		default:
			text = fmt.Sprintf("Call %d of %d on the path", n-i, n)
		}
		loc["message"] = obj{"text": text}
		steps = append(steps, obj{"location": loc})
	}
	res["codeFlows"] = []any{obj{
		"message":     obj{"text": "Call path to " + sink},
		"threadFlows": []any{obj{"locations": steps}},
	}}
}

func functionName(loc obj) string {
	ll, _ := loc["logicalLocations"].([]any)
	if len(ll) == 0 {
		return ""
	}
	first, _ := ll[0].(obj)
	name, _ := first["name"].(string)
	return name
}

// clone copies a decoded JSON value, so a step of a codeFlow never shares a
// map with the stack frame it was made from.
func clone(v any) any {
	switch t := v.(type) {
	case obj:
		c := make(obj, len(t))
		for k, x := range t {
			c[k] = clone(x)
		}
		return c
	case []any:
		c := make([]any, len(t))
		for i, x := range t {
			c[i] = clone(x)
		}
		return c
	}
	return v
}
