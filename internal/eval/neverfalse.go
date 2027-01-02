package eval

import (
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types"
)

// neverFalse tells whether an expression can only be true or unknown, seen
// from its form alone. A check that reads one file cannot show that no other
// file is used, so its condition is written {true: true}[condition]: the map
// has no entry for false, the lookup is an error, and an error is unknown.
// Such a check never says "not exposed", and lint does not ask for a test
// that expects it. Whatever is not recognised here can be false.
func neverFalse(e celast.Expr) bool {
	switch e.Kind() {
	case celast.LiteralKind:
		return e.AsLiteral() == types.True
	case celast.CallKind:
		args := e.AsCall().Args()
		switch e.AsCall().FunctionName() {
		case operators.Index:
			return len(args) == 2 && onlyTrue(args[0])
		case operators.LogicalOr:
			return neverFalse(args[0]) || neverFalse(args[1])
		case operators.LogicalAnd:
			return neverFalse(args[0]) && neverFalse(args[1])
		case operators.Conditional:
			return neverFalse(args[1]) && neverFalse(args[2])
		}
	}
	return false
}

// onlyTrue tells whether the expression is the map {true: true}.
func onlyTrue(e celast.Expr) bool {
	if e.Kind() != celast.MapKind {
		return false
	}
	entries := e.AsMap().Entries()
	if len(entries) != 1 {
		return false
	}
	entry := entries[0].AsMapEntry()
	return !entry.IsOptional() &&
		entry.Key().Kind() == celast.LiteralKind && entry.Key().AsLiteral() == types.True &&
		entry.Value().Kind() == celast.LiteralKind && entry.Value().AsLiteral() == types.True
}
