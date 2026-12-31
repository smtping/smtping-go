package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestAddressesOfAFile(t *testing.T) {
	cases := []struct {
		text string
		want []string
	}{
		{"o'brien@example.com", []string{"o'brien@example.com"}},
		{"'jo@example.com', 'al@example.com'", []string{"jo@example.com", "al@example.com"}},
		{`"O'Neil, Jo" <jo.o'neil+x@example.com>`, []string{"jo.o'neil+x@example.com"}},
		{"a@example.com|b@example.com;c@example.com\td@example.com", []string{"a@example.com", "b@example.com", "c@example.com", "d@example.com"}},
		{"mailto:jo@example.com?subject=x (al@example.com).", []string{"jo@example.com", "al@example.com"}},
		{"\uFEFFemail\nJO_x-y@Example.com\u200B\njo_x-y@example.com", []string{"jo_x-y@example.com"}},
		{"r&d@example.com josé@müller.example иван@почта.рф", []string{"r&d@example.com", "josé@müller.example", "иван@почта.рф"}},
		{strings.Repeat("x", 300000) + "@ a@example.com", []string{"a@example.com"}},
		{strings.Repeat("@", 300000), nil},
	}
	for _, c := range cases {
		if got := extractEmails(decodeText([]byte(c.text))); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%.60q: got %q, want %q", c.text, got, c.want)
		}
	}
}

func TestUtf16File(t *testing.T) {
	for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
		var b []byte
		for _, u := range utf16.Encode([]rune("\uFEFFName\tEmail\r\nO'Brien\to'brien@example.com\r\n")) {
			b = order.AppendUint16(b, u)
		}
		file := filepath.Join(t.TempDir(), "list.txt")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := emailsFromFile(file); !reflect.DeepEqual(got, []string{"o'brien@example.com"}) {
			t.Errorf("%v: got %q", order, got)
		}
	}
}
