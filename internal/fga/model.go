package fga

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"

	"github.com/openfga/language/pkg/go/transformer"
	"google.golang.org/protobuf/encoding/protojson"
	"gopkg.in/yaml.v3"
)

// The authorization model is authored as MODULAR MODELS: a set of .fga
// files combined via an fga.mod manifest, embedded here at build time so
// the binary can bootstrap a fresh OpenFGA store without shipping the
// files separately. See docs/authz-control-plane.md (Decision 1).
//
// Layout (internal/fga/model/):
//
//	fga.mod   — manifest: schema version + ordered contents list
//	core.fga  — module core: user, group (IdP-owned, shared)
//	docs.fga  — module docs: folder, document (docs-api-owned)
//
// A new app that onboards adds its own <app>.fga module and a line in
// fga.mod; nothing else in this file changes.
//
//go:embed model/*.fga model/fga.mod
var modelFS embed.FS

// modManifest is the parsed shape of fga.mod. Contents is the ordered
// list of module files that make up the combined model.
type modManifest struct {
	Schema   string   `yaml:"schema"`
	Contents []string `yaml:"contents"`
}

// CombinedModelJSON reads the embedded fga.mod manifest, combines the
// listed module files into a single authorization model, and returns it
// as protojson — the wire form the go-sdk's WriteAuthorizationModel body
// unmarshals from. Consumed by `idp fga init`.
//
// Combining happens in Go (via TransformModuleFilesToModel) rather than
// by shelling out to the `fga` CLI, so the single-binary bootstrap stays
// self-contained.
func CombinedModelJSON() (string, error) {
	return combineModules(func(name string) ([]byte, error) {
		return modelFS.ReadFile(filepath.Join("model", name))
	})
}

// LoadModelFromDir combines a modular model from a directory on disk
// (containing an fga.mod + its .fga files). Dev fallback for iterating
// on the model without rebuilding the binary; mirrors CombinedModelJSON
// but reads from dir instead of the embedded FS.
func LoadModelFromDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return combineModules(func(name string) ([]byte, error) {
		// #nosec G304 -- dir is a trusted operator-supplied model
		// directory loaded at startup, not attacker-controlled input.
		return os.ReadFile(filepath.Join(abs, name))
	})
}

// combineModules is the shared core: read fga.mod via readFile, read each
// listed module file the same way, run TransformModuleFilesToModel, and
// protojson-marshal the result. readFile abstracts embed.FS vs os so the
// embedded and on-disk paths share one implementation.
func combineModules(readFile func(name string) ([]byte, error)) (string, error) {
	manifestBytes, err := readFile("fga.mod")
	if err != nil {
		return "", fmt.Errorf("read fga.mod: %w", err)
	}
	var m modManifest
	if err := yaml.Unmarshal(manifestBytes, &m); err != nil {
		return "", fmt.Errorf("parse fga.mod: %w", err)
	}
	if m.Schema == "" {
		return "", fmt.Errorf("fga.mod: missing schema version")
	}
	if len(m.Contents) == 0 {
		return "", fmt.Errorf("fga.mod: empty contents")
	}

	modules := make([]transformer.ModuleFile, 0, len(m.Contents))
	for _, name := range m.Contents {
		b, rerr := readFile(name)
		if rerr != nil {
			return "", fmt.Errorf("read module %q: %w", name, rerr)
		}
		modules = append(modules, transformer.ModuleFile{
			Name:     name,
			Contents: string(b),
		})
	}

	model, err := transformer.TransformModuleFilesToModel(modules, m.Schema)
	if err != nil {
		return "", fmt.Errorf("combine modules: %w", err)
	}

	// protojson (not encoding/json) so proto field names + oneofs
	// serialize to the shape the OpenFGA API expects.
	jsonBytes, err := protojson.Marshal(model)
	if err != nil {
		return "", fmt.Errorf("marshal combined model: %w", err)
	}
	return string(jsonBytes), nil
}
