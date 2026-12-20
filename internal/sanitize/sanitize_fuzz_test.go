package sanitize_test

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/internal/sanitize"
)

func FuzzQuoteString(f *testing.F) {
	const prefix = "prefix"
	f.Add("new\nline")
	f.Add("sample text")
	f.Add("sample q'u'o't'e's")
	f.Add("select 'quoted $42', $1")

	f.Fuzz(func(t *testing.T, input string) {
		got := string(sanitize.QuoteString([]byte(prefix), input))
		want := oldQuoteString(input)

		quoted, ok := strings.CutPrefix(got, prefix)
		if !ok {
			t.Fatalf("result has no prefix")
		}

		if want != quoted {
			t.Errorf("got  %q", got)
			t.Fatalf("want %q", want)
		}
	})
}

func FuzzQuoteBytes(f *testing.F) {
	const prefix = "prefix"
	f.Add([]byte(nil))
	f.Add([]byte("\n"))
	f.Add([]byte("sample text"))
	f.Add([]byte("sample q'u'o't'e's"))
	f.Add([]byte("select 'quoted $42', $1"))

	f.Fuzz(func(t *testing.T, input []byte) {
		got := string(sanitize.QuoteBytes([]byte(prefix), input))
		want := oldQuoteBytes(input)

		quoted, ok := strings.CutPrefix(got, prefix)
		if !ok {
			t.Fatalf("result has no prefix")
		}

		if want != quoted {
			t.Errorf("got  %q", got)
			t.Fatalf("want %q", want)
		}
	})
}

func FuzzNewQuery(f *testing.F) {
	f.Add("E'esc' 'norm' \"ident\" $1 -- comment\n$2 /* block */ $3")
	f.Add("$1'$2'$3\"$4\"$5--$6\n$7/*$8*/$9")

	// Dollar-quoted strings (PostgreSQL $[tag]$...$[tag]$). Placeholders
	// inside must NOT be substituted.
	f.Add("select $$hello $1 world$$, $1")
	f.Add("select $tag$body $1 body$tag$, $2")
	f.Add("select $a$ $b$ $a$")              // mismatched inner tag
	f.Add("select $outer$ $$ $1 $$ $outer$") // nested inner anonymous quote
	f.Add("$$unterminated $1")               // unterminated $$ run
	f.Add("$t$unterminated")                 // unterminated tagged run
	f.Add("$ $1")                            // $ alone is not a dollar-quote open
	f.Add("$abc no closing quote $1")
	f.Add("$1abc$")       // $1 is placeholder, abc$ is raw
	f.Add("$日本$body$日本$") // non-ASCII tag

	// Large placeholder numbers that would overflow naive int accumulation.
	f.Add("$92233720368547758070")
	f.Add("$999999999999999999999999999999999999999")

	f.Fuzz(func(t *testing.T, input string) {
		query, err := sanitize.NewQuery(input)
		if err != nil {
			return
		}

		maxPlaceholder := 0
		for _, part := range query.Parts {
			if n, ok := part.(int); ok && n > maxPlaceholder {
				maxPlaceholder = n
			}
		}
		// Placeholder numbers are clamped, but still avoid allocating huge
		// argument lists for pathological input.
		if maxPlaceholder > 65536 {
			return
		}

		args := make([]any, maxPlaceholder)
		for i := range args {
			args[i] = int64(i)
		}

		// Only checking that sanitizing does not panic.
		_, _ = query.Sanitize(args...)
	})
}
