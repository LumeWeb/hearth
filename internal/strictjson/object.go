// Package strictjson checks record and protocol JSON before lossy decoding.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"unicode/utf8"
)

var errInvalid = errors.New("invalid JSON object")

// ValidObject rejects duplicate keys, ambiguous numbers, prototype keys and
// excessive nesting. Callers must impose their own byte-size limit.
func ValidObject(raw []byte, maxDepth int) bool {
	if !utf8.Valid(raw) || maxDepth < 1 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(int) (json.Token, error)
	walk = func(depth int) (json.Token, error) {
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch v := token.(type) {
		case json.Number:
			n, err := v.Float64()
			if err != nil || math.IsInf(n, 0) || math.IsNaN(n) || math.Abs(n) > 9007199254740991 || math.Trunc(n) != n {
				return nil, errInvalid
			}
		case json.Delim:
			if depth > maxDepth {
				return nil, errInvalid
			}
			switch v {
			case '{':
				fields := map[string]struct{}{}
				for dec.More() {
					key, err := dec.Token()
					if err != nil {
						return nil, err
					}
					name, ok := key.(string)
					if !ok || name == "__proto__" {
						return nil, errInvalid
					}
					if _, duplicate := fields[name]; duplicate {
						return nil, errInvalid
					}
					fields[name] = struct{}{}
					if _, err = walk(depth + 1); err != nil {
						return nil, err
					}
				}
			case '[':
				for dec.More() {
					if _, err = walk(depth + 1); err != nil {
						return nil, err
					}
				}
			default:
				return nil, errInvalid
			}
			closing := json.Delim('}')
			if v == '[' {
				closing = ']'
			}
			end, err := dec.Token()
			if err != nil || end != closing {
				return nil, errInvalid
			}
		}
		return token, nil
	}
	root, err := walk(1)
	if err != nil || root != json.Delim('{') {
		return false
	}
	_, err = dec.Token()
	return err == io.EOF
}
