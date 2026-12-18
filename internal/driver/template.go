package driver

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"text/template/parse"
	"unicode/utf8"
)

const (
	maxTemplateBytes = 1 << 20
	maxFilters       = 8
)

var errTemplate = errors.New("invalid credential template")

// Compile a single Go template action to a field and a bounded list of
// transforms. Never execute a user-provided template or expose the document.
// The caller authorizes the field with the same parser as a plain reference.
func compileSelector(selector string) (string, fieldTransform, error) {
	if strings.Count(selector, "{{") != 1 || strings.Count(selector, "}}") != 1 {
		return "", nil, errTemplate
	}
	tree := parse.New("credential")
	// Resolve identifiers only against the explicit list in compileFilter.
	tree.Mode = parse.SkipFuncCheck
	_, err := tree.Parse(selector, "{{", "}}", make(map[string]*parse.Tree))
	if err != nil || len(tree.Root.Nodes) != 1 {
		return "", nil, errTemplate
	}
	action, ok := tree.Root.Nodes[0].(*parse.ActionNode)
	if !ok || len(action.Pipe.Decl) != 0 || len(action.Pipe.Cmds) == 0 || len(action.Pipe.Cmds) > maxFilters+1 {
		return "", nil, errTemplate
	}
	cmds := action.Pipe.Cmds
	key := selectorKey(cmds[0].Args)
	if key == "" {
		return "", nil, errTemplate
	}
	steps := make([]fieldTransform, 0, len(cmds)-1)
	for _, cmd := range cmds[1:] {
		step := compileFilter(cmd.Args)
		if step == nil {
			return "", nil, errTemplate
		}
		steps = append(steps, step)
	}
	return key, func(s string) ([]byte, error) {
		if !validTemplateText(s) {
			return nil, errTemplate
		}
		for _, step := range steps {
			b, err := step(s)
			if err != nil || len(b) > maxTemplateBytes {
				return nil, errTemplate
			}
			s = string(b)
			if !validTemplateText(s) {
				return nil, errTemplate
			}
		}
		return []byte(s), nil
	}, nil
}

func validTemplateText(s string) bool {
	return len(s) > 0 && len(s) <= maxTemplateBytes && !strings.ContainsRune(s, 0) && utf8.ValidString(s)
}

func selectorKey(args []parse.Node) string {
	if len(args) == 1 {
		if f, ok := args[0].(*parse.FieldNode); ok && len(f.Ident) == 3 && f.Ident[0] == "Data" && f.Ident[1] == "data" {
			return f.Ident[2]
		}
	}
	if len(args) == 3 {
		op, a := args[0].(*parse.IdentifierNode)
		f, b := args[1].(*parse.FieldNode)
		key, c := args[2].(*parse.StringNode)
		if a && b && c && op.Ident == "index" && len(f.Ident) == 2 && f.Ident[0] == "Data" && f.Ident[1] == "data" {
			return key.Text
		}
	}
	return ""
}

func textFilter(fn func(string) string) fieldTransform {
	return func(s string) ([]byte, error) { return []byte(fn(s)), nil }
}

func compileFilter(args []parse.Node) fieldTransform {
	op, ok := args[0].(*parse.IdentifierNode)
	if !ok {
		return nil
	}
	if op.Ident == "replace" && len(args) == 3 {
		old, a := args[1].(*parse.StringNode)
		repl, b := args[2].(*parse.StringNode)
		if !a || !b || old.Text == "" {
			return nil
		}
		return func(s string) ([]byte, error) {
			// Reject expansion before allocating the replacement string.
			if growth := len(repl.Text) - len(old.Text); growth > 0 && strings.Count(s, old.Text) > (maxTemplateBytes-len(s))/growth {
				return nil, errTemplate
			}
			return []byte(strings.ReplaceAll(s, old.Text, repl.Text)), nil
		}
	}
	if len(args) != 1 {
		return nil
	}
	switch op.Ident {
	case "base64Decode":
		return base64.StdEncoding.Strict().DecodeString
	case "base64URLDecode":
		return decodeURL
	case "base64Encode":
		return textFilter(func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) })
	case "hexDecode":
		return hex.DecodeString
	case "hexEncode":
		return textFilter(func(s string) string { return hex.EncodeToString([]byte(s)) })
	case "compactJSON":
		return compactJSON
	case "toJSON":
		return func(s string) ([]byte, error) { return json.Marshal(s) }
	case "upper":
		return textFilter(strings.ToUpper)
	case "lower":
		return textFilter(strings.ToLower)
	case "trimSpace":
		return textFilter(strings.TrimSpace)
	}
	return nil
}
