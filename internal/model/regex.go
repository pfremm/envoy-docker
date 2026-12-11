package model

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// EnvoyRE2MaxProgramSize is the default of Envoy's runtime key
// re2.max_program_size.error_level. Envoy refuses (NACKs) any safe_regex
// whose compiled RE2 program is larger than this.
const EnvoyRE2MaxProgramSize = 100

// maxEstimateInsts bounds the Go program size estimateRE2ProgramSize will
// simulate in full; beyond it the estimate is a cheap lower bound that is
// already far over EnvoyRE2MaxProgramSize.
const maxEstimateInsts = 4096

// ValidateEnvoyRegex checks a user regex that is sent to Envoy as a
// safe_regex (GoogleRE2): it must be non-empty (Envoy's proto validation
// requires it), compile with Go's regexp (the error is returned unchanged),
// use only Unicode class names RE2 supports (see checkRE2UnicodeClasses),
// and its estimated RE2 program size must not exceed EnvoyRE2MaxProgramSize,
// otherwise Envoy would NACK the whole update.
func ValidateEnvoyRegex(pattern string) error {
	if pattern == "" {
		return errors.New("regex must not be empty")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return err
	}
	if err := checkRE2UnicodeClasses(pattern); err != nil {
		return err
	}
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return err
	}
	if n := estimateRE2ProgramSize(re); n > EnvoyRE2MaxProgramSize {
		return fmt.Errorf("RE2 program size estimate %d exceeds Envoy's max program size of %d", n, EnvoyRE2MaxProgramSize)
	}
	return nil
}

// re2UnicodeClassNames are the \p{...} / \P{...} names Envoy 1.37's RE2
// accepts (case-sensitive), each also accepted negated as \p{^Name}. The
// one-letter categories are also accepted unbraced (\pL).
//
// Measured against Envoy 1.37 (route regex_rewrite, which `envoy --mode
// validate` compiles) over 864 candidate regexes, comparing Go 1.26.5's
// regexp with RE2: the \p names are the only construct Go accepts and RE2
// rejects (besides the empty pattern). Nesting depth, repeat counts, named
// groups, flags, \Q...\E, octal and POSIX classes agree or Go is stricter.
// Since Go 1.25, Go also accepts \p{ASCII}, \p{Assigned}, \p{Cn}, \p{LC},
// long category aliases (\p{Letter}, \p{Control}, ...) and looks names up
// ignoring case, spaces, underscores and hyphens (\p{greek}, \pl); RE2
// rejects all of those with "invalid character class range", which for a
// forwardauth authresponseheaderregex (compiled on the first request, not
// by validate) terminates Envoy.
//
// The list is frozen rather than derived from Go's unicode tables so that a
// Go Unicode upgrade cannot silently diverge from Envoy's RE2 (Unicode 15.0
// in Envoy 1.37). internal/xds/envoy_regex_test.go checks it against a real
// Envoy.
var re2UnicodeClassNames = []string{
	// Any character.
	"Any",
	// The general categories (not Cn or LC).
	"C", "Cc", "Cf", "Co", "Cs", "L", "Ll", "Lm", "Lo", "Lt", "Lu", "M",
	"Mc", "Me", "Mn", "N", "Nd", "Nl", "No", "P", "Pc", "Pd", "Pe", "Pf",
	"Pi", "Po", "Ps", "S", "Sc", "Sk", "Sm", "So", "Z", "Zl", "Zp", "Zs",
	// The Unicode 15.0 scripts.
	"Adlam", "Ahom", "Anatolian_Hieroglyphs", "Arabic", "Armenian",
	"Avestan", "Balinese", "Bamum", "Bassa_Vah", "Batak", "Bengali",
	"Bhaiksuki", "Bopomofo", "Brahmi", "Braille", "Buginese", "Buhid",
	"Canadian_Aboriginal", "Carian", "Caucasian_Albanian", "Chakma",
	"Cham", "Cherokee", "Chorasmian", "Common", "Coptic", "Cuneiform",
	"Cypriot", "Cypro_Minoan", "Cyrillic", "Deseret", "Devanagari",
	"Dives_Akuru", "Dogra", "Duployan", "Egyptian_Hieroglyphs", "Elbasan",
	"Elymaic", "Ethiopic", "Georgian", "Glagolitic", "Gothic", "Grantha",
	"Greek", "Gujarati", "Gunjala_Gondi", "Gurmukhi", "Han", "Hangul",
	"Hanifi_Rohingya", "Hanunoo", "Hatran", "Hebrew", "Hiragana",
	"Imperial_Aramaic", "Inherited", "Inscriptional_Pahlavi",
	"Inscriptional_Parthian", "Javanese", "Kaithi", "Kannada", "Katakana",
	"Kawi", "Kayah_Li", "Kharoshthi", "Khitan_Small_Script", "Khmer",
	"Khojki", "Khudawadi", "Lao", "Latin", "Lepcha", "Limbu", "Linear_A",
	"Linear_B", "Lisu", "Lycian", "Lydian", "Mahajani", "Makasar",
	"Malayalam", "Mandaic", "Manichaean", "Marchen", "Masaram_Gondi",
	"Medefaidrin", "Meetei_Mayek", "Mende_Kikakui", "Meroitic_Cursive",
	"Meroitic_Hieroglyphs", "Miao", "Modi", "Mongolian", "Mro", "Multani",
	"Myanmar", "Nabataean", "Nag_Mundari", "Nandinagari", "New_Tai_Lue",
	"Newa", "Nko", "Nushu", "Nyiakeng_Puachue_Hmong", "Ogham", "Ol_Chiki",
	"Old_Hungarian", "Old_Italic", "Old_North_Arabian", "Old_Permic",
	"Old_Persian", "Old_Sogdian", "Old_South_Arabian", "Old_Turkic",
	"Old_Uyghur", "Oriya", "Osage", "Osmanya", "Pahawh_Hmong",
	"Palmyrene", "Pau_Cin_Hau", "Phags_Pa", "Phoenician",
	"Psalter_Pahlavi", "Rejang", "Runic", "Samaritan", "Saurashtra",
	"Sharada", "Shavian", "Siddham", "SignWriting", "Sinhala", "Sogdian",
	"Sora_Sompeng", "Soyombo", "Sundanese", "Syloti_Nagri", "Syriac",
	"Tagalog", "Tagbanwa", "Tai_Le", "Tai_Tham", "Tai_Viet", "Takri",
	"Tamil", "Tangsa", "Tangut", "Telugu", "Thaana", "Thai", "Tibetan",
	"Tifinagh", "Tirhuta", "Toto", "Ugaritic", "Vai", "Vithkuqi",
	"Wancho", "Warang_Citi", "Yezidi", "Yi", "Zanabazar_Square",
}

var re2UnicodeClasses = func() map[string]bool {
	m := make(map[string]bool, len(re2UnicodeClassNames))
	for _, n := range re2UnicodeClassNames {
		m[n] = true
	}
	return m
}()

// EnvoyRE2UnicodeClassNames returns the sorted Unicode class names Envoy's
// RE2 accepts in \p{...}.
func EnvoyRE2UnicodeClassNames() []string {
	names := append([]string(nil), re2UnicodeClassNames...)
	sort.Strings(names)
	return names
}

// checkRE2UnicodeClasses rejects \p and \P classes, inside or outside
// character classes, whose name RE2 does not support. pattern has already
// been accepted by Go's regexp, so its syntax is valid: escapes are two
// characters, except \Q...\E (or \Q to the end), which is literal, and
// \p{name}.
func checkRE2UnicodeClasses(pattern string) error {
	for i := 0; i+1 < len(pattern); i++ {
		if pattern[i] != '\\' {
			continue
		}
		switch pattern[i+1] {
		case 'Q':
			end := strings.Index(pattern[i+2:], `\E`)
			if end < 0 {
				return nil
			}
			i += 2 + end + 1
		case 'p', 'P':
			j := i + 2
			var name string
			if j < len(pattern) && pattern[j] == '{' {
				end := strings.IndexByte(pattern[j:], '}')
				if end < 0 {
					return nil
				}
				name, j = pattern[j+1:j+end], j+end+1
			} else {
				_, size := utf8.DecodeRuneInString(pattern[j:])
				name, j = pattern[j:j+size], j+size
			}
			if !re2UnicodeClasses[strings.TrimPrefix(name, "^")] {
				return fmt.Errorf(`Unicode class %s is not supported by Envoy's RE2 (names are case-sensitive: use a category such as \p{Lu} or a script such as \p{Greek})`, pattern[i:j])
			}
			i = j - 1
		default:
			i++
		}
	}
	return nil
}

// estimateRE2ProgramSize estimates RE2::ProgramSize() for a parsed regex,
// erring on the high side. RE2 and Go simplify and compile regexes the
// same way, except that RE2 matches UTF-8 bytes rather than runes and then
// "flattens" the program (Prog::Flatten), which drops Alt/Nop instructions
// and copies the instructions reachable from more than one list. The
// estimate compiles the Go program, replaces each rune instruction by the
// size of its UTF-8 byte-range trie and replays Flatten on it.
//
// Calibrated against Envoy 1.37.0 by setting re2.max_program_size.error_level
// to 1 so `envoy --mode validate` prints RE2's exact size for every regex.
// Over 1496 regexes (hand-written path/header/unicode/case-folding cases plus
// randomly generated character classes and nested-quantifier expressions):
//   - the estimate was never below RE2's size (min estimate/exact = 1.00);
//     it was equal for 224 of them and at most 2.67x, mostly from
//     ^-anchored literal prefixes (RE2 strips them) and alternations;
//   - so the bound is Envoy's own 100, with no extra margin: nothing the
//     estimate accepts exceeded 100 in Envoy. 78 of the 1385 regexes Envoy
//     accepts are rejected, nearly all synthetic mixes of case folding and
//     non-ASCII classes.
//
// Sample rows (estimate, RE2 exact, regex):
//
//	  5    5  a
//	 20   14  ^/api/(.*)$
//	 14   13  [^/]+
//	 26   24  ^/(foo|bar|baz)/(.*)$
//	 13   11  (?i)[a-z]+
//	 72   72  [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}
//	 84   84  ^/(abcdef|ghijkl|mnopqr){4}
//	100  100  ^/(abcdef|ghijkl|mnopqr){4}abcdefghijklmnop
//	101  101  ^/(abcdef|ghijkl|mnopqr){4}abcdefghijklmnopq
//	115  109  ^/user/([a-z0-9]{1,32})/profile$
//	804  804  ^/(abcdef|ghijkl|mnopqr){40}
//	 83   66  \p{Greek}
//
// The trie model is exact for ASCII. Two margins cover where RE2 was seen
// to exceed it: non-ASCII ranges (RE2's suffix caching clones trie nodes,
// up to ~20% more for punctuation classes such as \p{Ps}) add 25% of their
// non-ASCII nodes, and case folding over non-ASCII runes (RE2's fold orbits
// can be larger than Go's, e.g. for ΐ U+0390) adds 25% + 3.
func estimateRE2ProgramSize(re *syntax.Regexp) int {
	foldNonASCII := hasFoldNonASCII(re)
	re = re.Simplify()
	prog, err := syntax.Compile(re)
	if err != nil {
		return EnvoyRE2MaxProgramSize + 1
	}
	if len(prog.Inst) > maxEstimateInsts {
		// Every non-epsilon instruction is emitted at least once.
		n := 0
		for _, in := range prog.Inst {
			if !isEpsilon(in.Op) {
				n++
			}
		}
		return n
	}
	e := re2Estimator{prog: prog, foldNonASCII: foldNonASCII}
	n := e.flatten()
	if !anchoredStart(re) {
		n += 2 // RE2's unanchored .*? prefix loop
	}
	return n
}

func isEpsilon(op syntax.InstOp) bool {
	return op == syntax.InstAlt || op == syntax.InstAltMatch || op == syntax.InstNop
}

// anchoredStart reports whether the regex starts with ^ (\A), in which case
// RE2 omits the unanchored prefix loop.
func anchoredStart(re *syntax.Regexp) bool {
	for {
		switch re.Op {
		case syntax.OpBeginText:
			return true
		case syntax.OpConcat:
			if len(re.Sub) == 0 {
				return false
			}
			re = re.Sub[0]
		default:
			return false
		}
	}
}

// hasFoldNonASCII reports whether case folding applies to a non-ASCII rune
// the user wrote. ſ (U+017F) and the Kelvin sign (U+212A) are ignored: they
// are added by folding plain ASCII s and k.
func hasFoldNonASCII(re *syntax.Regexp) bool {
	if re.Flags&syntax.FoldCase != 0 {
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf && r != 0x17F && r != 0x212A {
				return true
			}
		}
	}
	for _, sub := range re.Sub {
		if hasFoldNonASCII(sub) {
			return true
		}
	}
	return false
}

type re2Estimator struct {
	prog         *syntax.Prog
	foldNonASCII bool
}

// flatten replays RE2's Prog::Flatten (MarkSuccessors, MarkDominator,
// EmitList) on the Go program and returns the flattened size.
func (e *re2Estimator) flatten() int {
	insts := e.prog.Inst
	isRoot := make([]bool, len(insts))
	isRoot[0] = true // Fail
	isRoot[e.prog.Start] = true
	preds := make([][]int, len(insts))
	seen := make([]bool, len(insts))
	stack := []int{e.prog.Start}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		in := &insts[id]
		switch in.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			preds[in.Out] = append(preds[in.Out], id)
			preds[in.Arg] = append(preds[in.Arg], id)
			stack = append(stack, int(in.Out), int(in.Arg))
		case syntax.InstNop:
			stack = append(stack, int(in.Out))
		case syntax.InstMatch, syntax.InstFail:
		default:
			isRoot[in.Out] = true
			stack = append(stack, int(in.Out))
		}
	}

	// reach walks the epsilon closure of root, stopping at other roots, and
	// calls leaf for every instruction emitted into root's list.
	reached := make([]int, len(insts)) // generation stamp per instruction
	gen := 0
	reach := func(root int, leaf func(id int, otherRoot bool)) []int {
		gen++
		var visited []int
		stack := []int{root}
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if reached[id] == gen {
				continue
			}
			reached[id] = gen
			visited = append(visited, id)
			if id != root && isRoot[id] {
				leaf(id, true)
				continue
			}
			in := &insts[id]
			switch in.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				stack = append(stack, int(in.Arg), int(in.Out))
			case syntax.InstNop:
				stack = append(stack, int(in.Out))
			default:
				leaf(id, false)
			}
		}
		return visited
	}

	// An instruction with a predecessor outside a root's closure becomes a
	// root itself. RE2 visits the roots found so far in descending order,
	// skipping Fail and the start instruction.
	var roots []int
	for id := len(insts) - 1; id > 0; id-- {
		if isRoot[id] && id != e.prog.Start {
			roots = append(roots, id)
		}
	}
	for _, root := range roots {
		visited := reach(root, func(int, bool) {})
		inClosure := func(id int) bool { return reached[id] == gen }
		for _, id := range visited {
			for _, p := range preds[id] {
				if !inClosure(p) {
					isRoot[id] = true
				}
			}
		}
	}

	total := 0
	counted := make([]bool, len(insts))
	for root := range insts {
		if !isRoot[root] {
			continue
		}
		reach(root, func(id int, otherRoot bool) {
			if otherRoot {
				total++ // Nop jumping to the other root's list
				return
			}
			first, all := e.leafCost(&insts[id])
			// Leading bytes are copied into every list reaching the
			// instruction; the rest of its byte-range trie exists once.
			total += first
			if !counted[id] {
				counted[id] = true
				total += all - first
			}
		})
	}
	return total
}

// leafCost returns the number of leading-byte instructions and the total
// instruction count RE2 emits for a non-epsilon Go instruction.
func (e *re2Estimator) leafCost(in *syntax.Inst) (first, all int) {
	var ranges []rune
	ranged := false // a class or folded rune rather than a single literal rune
	switch in.Op {
	case syntax.InstRune1:
		ranges = []rune{in.Rune[0], in.Rune[0]}
	case syntax.InstRune:
		switch {
		case len(in.Rune) == 1 && syntax.Flags(in.Arg)&syntax.FoldCase != 0:
			ranges, ranged = foldOrbit(in.Rune[0]), true
		case len(in.Rune) == 1:
			ranges = []rune{in.Rune[0], in.Rune[0]}
		default:
			ranges, ranged = in.Rune, len(in.Rune) > 2 || in.Rune[0] != in.Rune[1]
		}
	case syntax.InstRuneAny:
		ranges = []rune{0, unicode.MaxRune}
	case syntax.InstRuneAnyNotNL:
		ranges = []rune{0, '\n' - 1, '\n' + 1, unicode.MaxRune}
	default:
		return 1, 1 // Capture, EmptyWidth, Match, Fail
	}
	first, all = utf8TrieSize(ranges)
	var nonASCII []rune
	for i := 0; i+1 < len(ranges); i += 2 {
		lo, hi := ranges[i], ranges[i+1]
		if hi < utf8.RuneSelf {
			continue
		}
		nonASCII = append(nonASCII, max(lo, utf8.RuneSelf), hi)
	}
	if len(nonASCII) == 0 || (nonASCII[0] == utf8.RuneSelf && nonASCII[len(nonASCII)-1] == unicode.MaxRune && len(nonASCII) == 2) {
		return first, all // exact: ASCII, or the special-cased 80-10FFFF block
	}
	_, n := utf8TrieSize(nonASCII)
	switch {
	case e.foldNonASCII:
		all += (n+3)/4 + 3
	case ranged:
		all += (n + 3) / 4
	}
	return first, all
}

// foldOrbit returns the case-folding orbit of r as a rune range list.
func foldOrbit(r rune) []rune {
	out := []rune{r, r}
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		out = append(out, f, f)
	}
	return out
}

// utf8TrieSize returns the number of leading-byte nodes and total nodes of
// the prefix trie of UTF-8 byte-range sequences RE2 compiles a rune range
// list (pairs lo, hi) into. As RE2 does, ASCII letters present in both
// cases cost one case-folding instruction, and a range covering all of
// 0x80-0x10FFFF costs 6 instructions (3 leading bytes and 3 shared
// continuation ranges).
func utf8TrieSize(ranges []rune) (first, all int) {
	ranges = dropFoldedUpper(ranges)
	var seqs [][]byteRange
	full := false
	for i := 0; i+1 < len(ranges); i += 2 {
		lo, hi := ranges[i], ranges[i+1]
		if lo <= utf8.RuneSelf && hi >= unicode.MaxRune {
			full = true
			hi = utf8.RuneSelf - 1
		}
		seqs = appendUTF8Sequences(seqs, lo, hi)
	}
	type node struct {
		parent int
		br     byteRange
	}
	nodes := map[node]int{}
	for _, seq := range seqs {
		parent := -1
		for _, br := range seq {
			k := node{parent, br}
			id, ok := nodes[k]
			if !ok {
				id = len(nodes)
				nodes[k] = id
				if parent == -1 {
					first++
				}
			}
			parent = id
		}
	}
	all = len(nodes)
	if full {
		first += 3
		all += 6
	}
	return first, all
}

// dropFoldedUpper removes A-Z from ranges when every ASCII letter in them is
// present in both cases (RE2 then matches the lowercase range with a
// case-folding byte range).
func dropFoldedUpper(ranges []rune) []rune {
	contains := func(r rune) bool {
		for i := 0; i+1 < len(ranges); i += 2 {
			if ranges[i] <= r && r <= ranges[i+1] {
				return true
			}
		}
		return false
	}
	any := false
	for c := 'a'; c <= 'z'; c++ {
		lower, upper := contains(c), contains(c-'a'+'A')
		if lower != upper {
			return ranges
		}
		any = any || lower
	}
	if !any {
		return ranges
	}
	var out []rune
	for i := 0; i+1 < len(ranges); i += 2 {
		lo, hi := ranges[i], ranges[i+1]
		if hi < 'A' || lo > 'Z' {
			out = append(out, lo, hi)
			continue
		}
		if lo < 'A' {
			out = append(out, lo, 'A'-1)
		}
		if hi > 'Z' {
			out = append(out, 'Z'+1, hi)
		}
	}
	return out
}

type byteRange struct{ lo, hi byte }

// appendUTF8Sequences splits [lo, hi] into UTF-8 byte-range sequences, the
// same split RE2's Compiler::AddRuneRangeUTF8 makes.
func appendUTF8Sequences(seqs [][]byteRange, lo, hi rune) [][]byteRange {
	if lo > hi {
		return seqs
	}
	// Split at encoding length boundaries.
	for _, b := range []rune{0x7F, 0x7FF, 0xFFFF} {
		if lo <= b && hi > b {
			seqs = appendUTF8Sequences(seqs, lo, b)
			return appendUTF8Sequences(seqs, b+1, hi)
		}
	}
	if hi < utf8.RuneSelf {
		return append(seqs, []byteRange{{byte(lo), byte(hi)}})
	}
	n := utf8.RuneLen(lo)
	if n < 0 { // surrogate: RE2 encodes it as 3 bytes
		n = 3
	}
	// Split into sections that agree on the leading bytes.
	for i := 1; i < n; i++ {
		m := rune(1)<<(6*i) - 1 // last i bytes
		if lo&^m != hi&^m {
			if lo&m != 0 {
				seqs = appendUTF8Sequences(seqs, lo, lo|m)
				return appendUTF8Sequences(seqs, (lo|m)+1, hi)
			}
			if hi&m != m {
				seqs = appendUTF8Sequences(seqs, lo, (hi&^m)-1)
				return appendUTF8Sequences(seqs, hi&^m, hi)
			}
		}
	}
	a, b := encodeUTF8(lo, n), encodeUTF8(hi, n)
	seq := make([]byteRange, n)
	for i := range seq {
		seq[i] = byteRange{a[i], b[i]}
	}
	return append(seqs, seq)
}

// encodeUTF8 encodes r in n bytes without rejecting surrogates.
func encodeUTF8(r rune, n int) []byte {
	switch n {
	case 2:
		return []byte{byte(0xC0 | r>>6), byte(0x80 | r&0x3F)}
	case 3:
		return []byte{byte(0xE0 | r>>12), byte(0x80 | (r>>6)&0x3F), byte(0x80 | r&0x3F)}
	default:
		return []byte{byte(0xF0 | r>>18), byte(0x80 | (r>>12)&0x3F), byte(0x80 | (r>>6)&0x3F), byte(0x80 | r&0x3F)}
	}
}
