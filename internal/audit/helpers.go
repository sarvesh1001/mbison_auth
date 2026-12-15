package audit

import "encoding/json"

// JSONOf marshals v to compact JSON. Returns nil on nil input or marshal error —
// audit should never fail the caller because a struct couldn't be encoded.
func JSONOf(v any) []byte {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}
