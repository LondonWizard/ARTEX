package replay

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var tmplVar = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.:-]+)\s*\}\}`)

// expand substitutes {{name}} with run variables. Built-ins:
//
//	{{rand}}      8 fresh hex chars (new on every use)
//	{{nonce}}     12 hex chars, fixed for the whole run (use it for fresh accounts)
//	{{run}}       run number
//	{{unix}}      current unix seconds
//	{{json:name}} the variable JSON-string-escaped (without quotes)
//
// An unknown variable is an error: a bundle that silently sends "{{token}}"
// would "fail to reproduce" for the wrong reason.
func expand(s string, vars map[string]string) (string, error) {
	if !strings.Contains(s, "{{") {
		return s, nil
	}
	var missing []string
	out := tmplVar.ReplaceAllStringFunc(s, func(m string) string {
		name := tmplVar.FindStringSubmatch(m)[1]
		switch name {
		case "rand":
			return randHex(4)
		case "unix":
			return strconv.FormatInt(time.Now().Unix(), 10)
		}
		if strings.HasPrefix(name, "json:") {
			v, ok := vars[strings.TrimPrefix(name, "json:")]
			if !ok {
				missing = append(missing, name)
				return m
			}
			b, _ := json.Marshal(v)
			return string(b[1 : len(b)-1])
		}
		v, ok := vars[name]
		if !ok {
			missing = append(missing, name)
			return m
		}
		return v
	})
	if len(missing) > 0 {
		return out, fmt.Errorf("undefined template variable(s): %s", strings.Join(missing, ", "))
	}
	return out, nil
}

// jsonPath walks a dotted path ("a.b.0.c") through a JSON document and returns
// the leaf as a string (strings unquoted, other scalars in JSON form).
func jsonPath(doc []byte, path string) (string, bool) {
	var cur any
	if err := json.Unmarshal(doc, &cur); err != nil {
		return "", false
	}
	if path != "" && path != "." {
		for _, part := range strings.Split(path, ".") {
			switch node := cur.(type) {
			case map[string]any:
				v, ok := node[part]
				if !ok {
					return "", false
				}
				cur = v
			case []any:
				i, err := strconv.Atoi(part)
				if err != nil || i < 0 || i >= len(node) {
					return "", false
				}
				cur = node[i]
			default:
				return "", false
			}
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case nil:
		return "null", true
	default:
		b, _ := json.Marshal(v)
		return string(b), true
	}
}
