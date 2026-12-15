// Package phone validates and normalizes phone numbers for the store.
//
// v1 is India-only by design (Hindi UI, DPDP data residency, factories in
// Haryana). When you expand to another country, add a new validator alongside
// IsValidIndiaMobile — don't loosen the current one.
package phone

import "strings"

// IsValidIndiaMobile reports whether s is a valid Indian mobile number in
// E.164 form:
//
//   - prefix "+91"
//   - exactly 10 digits after the prefix
//   - first digit is 6, 7, 8, or 9 (India's mobile ranges)
//
// Total length is exactly 13 characters. Landlines, shortcodes, and non-India
// numbers are rejected — a factory owner's phone is a mobile, and allowing
// other formats lets bugs like "+91955555563255" through.
func IsValidIndiaMobile(s string) bool {
	if len(s) != 13 {
		return false
	}
	if s[0] != '+' || s[1] != '9' || s[2] != '1' {
		return false
	}
	if s[3] < '6' || s[3] > '9' {
		return false
	}
	for i := 4; i < 13; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// NormalizeIndiaMobile strips common separators and returns the canonical
// E.164 form. Use it at the HTTP boundary so any of these become "+919876543210":
//
//	"+91 98765 43210"
//	"+91-98765-43210"
//	"919876543210"     (missing +)
//	"09876543210"      (leading 0)
//	"9876543210"       (bare 10 digits)
//
// Returns ("", false) if the input cannot be normalized to a valid number.
func NormalizeIndiaMobile(s string) (string, bool) {
	s = strings.TrimSpace(s)
	// Strip spaces, dashes, dots, parentheses.
	s = strings.NewReplacer(" ", "", "-", "", ".", "", "(", "", ")", "").Replace(s)

	// Already in E.164 form.
	if strings.HasPrefix(s, "+91") {
		if IsValidIndiaMobile(s) {
			return s, true
		}
		return "", false
	}
	// Missing +, but has 91 country code.
	if len(s) == 12 && strings.HasPrefix(s, "91") {
		candidate := "+" + s
		if IsValidIndiaMobile(candidate) {
			return candidate, true
		}
		return "", false
	}
	// Leading 0 (old trunk prefix) + 10 digits.
	if len(s) == 11 && s[0] == '0' {
		candidate := "+91" + s[1:]
		if IsValidIndiaMobile(candidate) {
			return candidate, true
		}
		return "", false
	}
	// Bare 10 digits.
	if len(s) == 10 {
		candidate := "+91" + s
		if IsValidIndiaMobile(candidate) {
			return candidate, true
		}
	}
	return "", false
}
