package fga

import (
	"encoding/json"
	"testing"
)

// TestCombinedModelJSON is the regression guard for the modular-model
// bootstrap: it combines the embedded fga.mod + module files exactly as
// `idp fga init` does, without needing a live OpenFGA. It catches a
// broken manifest, an unparseable module, or a duplicate type across
// modules at `go test` time instead of at deploy time.
func TestCombinedModelJSON(t *testing.T) {
	got, err := CombinedModelJSON()
	if err != nil {
		t.Fatalf("CombinedModelJSON: %v", err)
	}

	// Parse the protojson into the shape the OpenFGA API consumes so we
	// assert on structure, not substrings.
	var model struct {
		SchemaVersion   string `json:"schema_version"`
		TypeDefinitions []struct {
			Type     string `json:"type"`
			Metadata struct {
				Module string `json:"module"`
			} `json:"metadata"`
		} `json:"type_definitions"`
	}
	if err := json.Unmarshal([]byte(got), &model); err != nil {
		t.Fatalf("combined model is not valid JSON: %v", err)
	}

	if model.SchemaVersion != "1.2" {
		t.Errorf("schema_version = %q, want 1.2 (modular models need 1.2)", model.SchemaVersion)
	}

	// Every type the tuple constants (types.go) reference must exist in
	// the combined model, attributed to the expected module. If a module
	// stops contributing a type, this fails loudly.
	wantModule := map[string]string{
		"user":     "core",
		"group":    "core",
		"folder":   "docs",
		"document": "docs",
	}
	gotModule := make(map[string]string, len(model.TypeDefinitions))
	for _, td := range model.TypeDefinitions {
		gotModule[td.Type] = td.Metadata.Module
	}

	for typ, mod := range wantModule {
		got, ok := gotModule[typ]
		if !ok {
			t.Errorf("type %q missing from combined model", typ)
			continue
		}
		if got != mod {
			t.Errorf("type %q attributed to module %q, want %q", typ, got, mod)
		}
	}
}

// TestLoadModelFromDir combines the same modules from disk (the dev
// fallback path) and asserts it agrees with the embedded path. Guards
// against the two readFile implementations drifting.
func TestLoadModelFromDir(t *testing.T) {
	fromDir, err := LoadModelFromDir("model")
	if err != nil {
		t.Fatalf("LoadModelFromDir: %v", err)
	}
	fromEmbed, err := CombinedModelJSON()
	if err != nil {
		t.Fatalf("CombinedModelJSON: %v", err)
	}
	if fromDir != fromEmbed {
		t.Errorf("on-disk combine != embedded combine; the two readFile paths have drifted")
	}
}
