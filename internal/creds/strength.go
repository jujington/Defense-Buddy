package creds

import (
	"math"
	"strings"
	"unicode"
)

// Ratings.
const (
	Weak   = "weak"
	Fair   = "fair"
	Strong = "strong"
)

// Strength is how guessable a password looks, and why. It's a heuristic:
// it catches the patterns password crackers try first (common passwords,
// keyboard runs, a word plus a year), not every weakness. "strong" means none
// of those were found and it's long enough, not that it can't be guessed.
type Strength struct {
	Rating  string   `json:"rating"`
	Reasons []string `json:"reasons,omitempty"`
	// Bits is a rough estimate of the guesses needed, as a power of two,
	// after the patterns found are accounted for.
	Bits float64 `json:"bits"`
}

// common holds passwords at the very top of every cracking list (all lower
// case, leetspeak undone): matching one, or one with digits and symbols
// stuck on, is the first thing an attacker tries.
var common = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`password passw0rd 123456 12345678 123456789 1234567890 qwerty qwertyuiop abc123 111111 123123
		letmein iloveyou admin welcome monkey dragon football baseball sunshine master shadow princess superman
		trustno1 whatever starwars login hello freedom charlie michael jennifer hunter batman jordan liverpool
		chelsea arsenal summer winter spring autumn secret computer internet killer pepper ginger cheese
		orange banana mustang soccer hockey ranger daniel thomas andrew george harley robert matthew
		access flower zaq12wsx 1q2w3e4r 1qaz2wsx asdfgh asdfghjkl zxcvbnm qazwsx 000000 654321 987654321
		abcdef abcdefg pokemon minecraft fortnite roblox naruto google samsung iphone love lovely angel
		family friends jesus blessed changeme default guest test test123 pass user root toor`) {
		common[w] = true
	}
}

var runs = []string{"0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc", "qazwsxedc"}

// Assess rates a password. It only looks at it here, in memory.
func Assess(pw []byte) Strength {
	s := string(pw) // short-lived; see Wipe for why nothing else is kept
	r := []rune(s)
	var reasons []string
	add := func(t string) { reasons = append(reasons, t) }

	lower, upper, digit, symbol := 0, 0, 0, 0
	for _, c := range r {
		switch {
		case unicode.IsLower(c):
			lower++
		case unicode.IsUpper(c):
			upper++
		case unicode.IsDigit(c):
			digit++
		default:
			symbol++
		}
	}
	pool := 0
	for _, x := range []struct{ n, size int }{{lower, 26}, {upper, 26}, {digit, 10}, {symbol, 33}} {
		if x.n > 0 {
			pool += x.size
		}
	}
	if pool == 0 {
		return Strength{Rating: Weak, Reasons: []string{"empty"}}
	}
	bits := float64(len(r)) * math.Log2(float64(pool))
	fatal := false

	low0 := strings.ToLower(s)
	// The word without what's stuck on before and after ("!!password123"),
	// then look-alike characters undone ("p@ssw0rd").
	const extras = "0123456789!@#$%^&*.?_-+=~ "
	core := strings.Trim(low0, extras)
	switch {
	case common[low0] || common[deleet(low0)]:
		add("one of the most common passwords")
		bits, fatal = 10, true
	case core != "" && (common[core] || common[deleet(core)] || common[strings.Trim(deleet(core), extras)]):
		add("a very common password with a few characters added")
		bits, fatal = math.Min(bits, 20), true
	}
	if len(r) < 8 {
		add("shorter than 8 characters")
		fatal = true
	} else if len(r) < 12 {
		add("shorter than 12 characters")
	}
	if digit == len(r) {
		add("only digits")
		bits = math.Min(bits, float64(len(r))*math.Log2(10))
	}
	low := strings.ToLower(s)
runs:
	for _, run := range runs {
		for _, seq := range []string{run, reverse(run)} {
			if part := commonPart(low, seq); len(part) >= 4 {
				add("contains a keyboard or alphabet run (" + part + ")")
				bits -= float64(len(part)) * 3
				break runs
			}
		}
	}
	if rep := longestRepeat(r); rep >= 4 {
		add("the same character repeated")
		bits -= float64(rep) * 3
	}
	if yearAtEnd(s) {
		add("ends in a year, a pattern crackers try early")
		bits -= 10
	}
	if wordThenDigits(r) && !fatal {
		add("a word followed by numbers, the most common shape")
		bits -= 12
	}
	if bits < 0 {
		bits = 0
	}
	rating := Strong
	switch {
	case fatal || bits < 40:
		rating = Weak
	case bits < 60 || len(r) < 12:
		rating = Fair
	}
	return Strength{Rating: rating, Reasons: reasons, Bits: math.Round(bits)}
}

func notLetter(c rune) bool { return !unicode.IsLetter(c) }

func deleet(s string) string {
	return strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s", "!", "i").Replace(s)
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// commonPart is the longest run of seq found in s.
func commonPart(s, seq string) string {
	best := ""
	for i := 0; i < len(seq); i++ {
		for j := i + len(best) + 1; j <= len(seq); j++ {
			if strings.Contains(s, seq[i:j]) {
				best = seq[i:j]
			} else {
				break
			}
		}
	}
	return best
}

func longestRepeat(r []rune) int {
	best, n := 0, 0
	for i := range r {
		if i > 0 && r[i] == r[i-1] {
			n++
		} else {
			n = 1
		}
		best = max(best, n)
	}
	return best
}

func yearAtEnd(s string) bool {
	t := strings.TrimRight(s, "!@#$%^&*.?_-")
	if len(t) < 4 {
		return false
	}
	y := t[len(t)-4:]
	return (strings.HasPrefix(y, "19") || strings.HasPrefix(y, "20")) && strings.Trim(y, "0123456789") == ""
}

// wordThenDigits: letters, then digits (and maybe a symbol) to the end.
func wordThenDigits(r []rune) bool {
	i := 0
	for i < len(r) && unicode.IsLetter(r[i]) {
		i++
	}
	if i < 3 || i == len(r) {
		return false
	}
	j := i
	for j < len(r) && unicode.IsDigit(r[j]) {
		j++
	}
	if j == i {
		return false
	}
	for ; j < len(r); j++ {
		if unicode.IsLetter(r[j]) || unicode.IsDigit(r[j]) {
			return false
		}
	}
	return true
}
