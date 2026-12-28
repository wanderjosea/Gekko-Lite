package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNoImplicitNetworkResolution(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name := sel.Sel.Name
			if strings.HasPrefix(name, "Lookup") || strings.HasPrefix(name, "Resolve") || name == "Dial" || name == "DialTimeout" {
				t.Errorf("forbidden network call %s in %s", name, entry.Name())
			}
			if name == "DialContext" {
				if len(call.Args) < 2 {
					t.Errorf("DialContext without network in %s", entry.Name())
				} else {
					lit, ok := call.Args[1].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Errorf("DialContext network is not literal unix in %s", entry.Name())
					} else if value, _ := strconv.Unquote(lit.Value); value != "unix" {
						t.Errorf("DialContext network %q in %s", value, entry.Name())
					}
				}
			}
			return true
		})
	}
	_ = filepath.Separator
}
