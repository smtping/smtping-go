package main

import (
	"encoding/binary"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxLocal  = 64
	maxDomain = 255
)

var domainRe = regexp.MustCompile(`^[\p{L}\p{N}\p{M}_-]+(?:\.[\p{L}\p{N}\p{M}_-]+)+`)

// extractEmails reads the addresses of a text (CSV, TXT, JSON, copied emails), once each. Every @ is read from its own
// place, so nothing around an address changes it: o'brien@example.com stays whole, 'jo@example.com' loses its quotes.
func extractEmails(text string) []string {
	seen := map[string]bool{}
	var out []string
	for i := 0; i < len(text); i++ {
		if text[i] != '@' {
			continue
		}
		local := localBefore(text[:i])
		domain := domainRe.FindString(head(text[i+1:], maxDomain+1))
		if local == "" || domain == "" || utf8.RuneCountInString(local) > maxLocal || utf8.RuneCountInString(domain) > maxDomain {
			continue
		}
		e := strings.ToLower(local + "@" + domain)
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

// localBefore is the part of an address that ends s, read backwards from its @ (one character over the limit at most).
func localBefore(s string) string {
	end, start, next := len(s), len(s), '@'
	for n := 0; n <= maxLocal && start > 0; n++ {
		r, size := utf8.DecodeLastRuneInString(s[:start])
		if r == '\'' {
			// Part of a name between two letters (o'brien), a quote around the address otherwise.
			before, _ := utf8.DecodeLastRuneInString(s[:start-size])
			if !isWord(next) || !isWord(before) {
				break
			}
		} else if unicode.IsSpace(r) || strings.ContainsRune(`,;"<>|:()[]\@`, r) {
			break
		}
		start, next = start-size, r
	}
	return strings.TrimLeft(s[start:end], "{")
}

func isWord(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsNumber(r)) }

// head is the first n characters of s.
func head(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// decodeText reads UTF-8, or UTF-16 when the file starts with its mark (Excel "Unicode text"), without invisible characters.
func decodeText(b []byte) string {
	text := string(b)
	if len(b) >= 2 && (b[0] == 0xFF && b[1] == 0xFE || b[0] == 0xFE && b[1] == 0xFF) {
		var order binary.ByteOrder = binary.LittleEndian
		if b[0] == 0xFE {
			order = binary.BigEndian
		}
		units := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			units = append(units, order.Uint16(b[i:]))
		}
		text = string(utf16.Decode(units))
	}
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
}
