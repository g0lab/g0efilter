package approver

import (
	"strings"
	"unicode"
)

// maxText bounds a reason or note, in runes.
const maxText = 500

// SECURITY: cleanText makes a client's free text safe to show an approver: one
// line of at most maxText runes, with control, format (bidirectional,
// zero-width), private-use, variation-selector and invisible filler characters
// dropped, so the text a workload writes can neither hide words nor reorder what
// an approver reads.
func cleanText(s string) string {
	var b strings.Builder

	runes, space := 0, false

	for _, r := range s {
		if runes >= maxText {
			break
		}

		if unicode.IsSpace(r) {
			space = b.Len() > 0

			continue
		}

		if !unicode.IsPrint(r) || unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			continue
		}

		if space {
			// The space and the rune after it must both fit.
			if runes+1 >= maxText {
				break
			}

			b.WriteByte(' ')

			runes++
			space = false
		}

		b.WriteRune(r)

		runes++
	}

	return b.String()
}
