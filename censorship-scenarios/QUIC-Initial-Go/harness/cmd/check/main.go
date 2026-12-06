// Command check refuses a strategy file that could do anything but compute:
// evolved code runs unsandboxed, so it may import only pure packages.
package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
)

var allowed = map[string]bool{
	"circumvolve/quicinitialgo/quicinitial": true,
	"bytes":                                 true,
	"cmp":                                   true,
	"encoding/binary":                       true,
	"math":                                  true,
	"math/bits":                             true,
	"math/rand/v2":                          true,
	"slices":                                true,
	"sort":                                  true,
	"sync":                                  true,
	"sync/atomic":                           true,
	"time":                                  true,
}

func main() {
	if len(os.Args) != 2 {
		fail("usage: check strategy.go")
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, os.Args[1], nil, parser.ParseComments)
	if err != nil {
		fail("does not parse: " + err.Error())
	}
	if file.Name.Name != "strategy" {
		fail("the file must be package strategy")
	}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if !allowed[path] {
			fail(fmt.Sprintf("import %q is not allowed; allowed imports: %s", path, strings.Join(keys(), ", ")))
		}
	}
	for _, group := range file.Comments {
		for _, c := range group.List {
			if strings.HasPrefix(c.Text, "//go:") || strings.HasPrefix(c.Text, "//line ") {
				fail("compiler directives are not allowed: " + c.Text)
			}
		}
	}
}

func keys() []string {
	var out []string
	for k := range allowed {
		out = append(out, k)
	}
	return out
}

func fail(msg string) {
	fmt.Println(msg)
	os.Exit(1)
}
