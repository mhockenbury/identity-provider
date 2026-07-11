package fga

// Type prefixes used in OpenFGA tuples. Always written as
// "<type>:<id>" — these constants are the prefix INCLUDING the colon
// so callers can write `fga.TypeUser + uid.String()` without manually
// adding the separator and risking a typo.
//
// The strings here MUST match the type names across the modules in
// internal/fga/model/ (core.fga: user, group; docs.fga: folder,
// document). If you add a type to a module, add a const here.
const (
	TypeUser     = "user:"
	TypeGroup    = "group:"
	TypeFolder   = "folder:"
	TypeDocument = "document:"
)

// Relation names referenced in Check, Write, and tuple construction.
// Same source-of-truth note as Type*: must match the module files in
// internal/fga/model/.
const (
	RelOwner  = "owner"
	RelEditor = "editor"
	RelViewer = "viewer"
	RelMember = "member"
	RelParent = "parent"
)
