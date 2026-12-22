package nginxconf

import "strings"

// ConfNode is one statement of an nginx configuration, with its block.
type ConfNode struct {
	Words    []string
	Line     int
	Children []ConfNode
	Block    bool
}

// confToken: a word or one of `{` `}` `;`, with the line it starts on.
type confToken struct {
	text  string
	punct bool
	line  int
}

// ParseConf builds the statement tree of one configuration file, as nginx
// reads it: `#` starts a comment outside quotes, quotes keep a word whole,
// and `${name}` inside a word does not open a block.  An unbalanced file
// (nginx would refuse it) yields what was read up to the imbalance.  The Lua
// in one of OpenResty's *_by_lua_block is not nginx's to read, and left out:
// the statement has an empty block.
func ParseConf(src string) []ConfNode {
	toks := tokenizeConf(src)
	pos := 0
	var parse func() []ConfNode
	parse = func() []ConfNode {
		var nodes []ConfNode
		var cur ConfNode
		for pos < len(toks) {
			t := toks[pos]
			pos++
			if !t.punct {
				if len(cur.Words) == 0 {
					cur.Line = t.line
				}
				cur.Words = append(cur.Words, t.text)
				continue
			}
			switch t.text {
			case ";":
				if len(cur.Words) > 0 {
					nodes = append(nodes, cur)
				}
				cur = ConfNode{}
			case "{":
				if len(cur.Words) == 0 {
					cur.Line = t.line
				}
				cur.Block = true
				cur.Children = parse()
				nodes = append(nodes, cur)
				cur = ConfNode{}
			case "}":
				return nodes
			}
		}
		return nodes
	}
	return parse()
}

// tokenizeConf splits configuration text into its words and punctuation.
func tokenizeConf(src string) []confToken {
	var out []confToken
	line := 1
	i := 0
	first := -1 // the statement's first word, in out
	for i < len(src) {
		c := src[i]
		switch c {
		case '\n':
			line++
			i++
		case ' ', '\t', '\r':
			i++
		case '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case '{', '}', ';':
			out = append(out, confToken{text: string(c), punct: true, line: line})
			i++
			if c == '{' && first >= 0 && strings.HasSuffix(out[first].text, "_by_lua_block") {
				end := luaBlockEnd(src, i)
				line += strings.Count(src[i:end], "\n")
				i = end
			}
			first = -1
			continue
		case '"', '\'':
			start, q := line, c
			var b strings.Builder
			i++
			for i < len(src) && src[i] != q {
				if src[i] == '\\' && i+1 < len(src) {
					b.WriteByte(src[i])
					i++
				}
				if src[i] == '\n' {
					line++
				}
				b.WriteByte(src[i])
				i++
			}
			i++ // the closing quote
			out = append(out, confToken{text: b.String(), line: start})
		default:
			var b strings.Builder
			dollar := false
			for i < len(src) {
				c := src[i]
				// `${name}` is part of the word; any other `{` opens a block.
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || (c == '{' && !dollar) {
					break
				}
				dollar = c == '$'
				if c == '\\' && i+1 < len(src) {
					b.WriteByte(c)
					i++
				}
				b.WriteByte(src[i])
				i++
			}
			out = append(out, confToken{text: b.String(), line: line})
		}
		if first < 0 && len(out) > 0 && !out[len(out)-1].punct {
			first = len(out) - 1
		}
	}
	return out
}

// luaBlockEnd is where the `}` is that closes the Lua block whose text begins
// at i, or len(src).  Braces count outside strings and comments, in Lua's
// spelling of the two: `#` is an operator there, and an apostrophe in a
// comment opens nothing.
func luaBlockEnd(src string, i int) int {
	// long is the end of the long bracket at i, [[ ... ]] or [=[ ... ]=],
	// or i where there is none.
	long := func(i int) int {
		n := i + 1
		for n < len(src) && src[n] == '=' {
			n++
		}
		if i >= len(src) || src[i] != '[' || n >= len(src) || src[n] != '[' {
			return i
		}
		closing := "]" + src[i+1:n] + "]"
		if at := strings.Index(src[n:], closing); at >= 0 {
			return n + at + len(closing)
		}
		return len(src)
	}
	for depth := 1; i < len(src); i++ {
		switch c := src[i]; c {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		case '"', '\'':
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case '[':
			if end := long(i); end > i {
				i = end - 1
			}
		case '-':
			if !strings.HasPrefix(src[i:], "--") {
				continue
			}
			if end := long(i + 2); end > i+2 {
				i = end - 1
				continue
			}
			for i < len(src) && src[i] != '\n' {
				i++
			}
		}
	}
	return len(src)
}
