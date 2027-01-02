package cmdpolicy

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Crafted commands cannot make Decode spend unbounded time or memory: it gives up
// (ErrIncomplete, so the call fails closed) within its budget.
func TestDecodeIsBounded(t *testing.T) {
	braces := strings.Repeat("{a,b}", 12)
	cases := map[string]string{
		"brace product with 50 KB":   braces + strings.Repeat("x", 50<<10),
		"brace product with 200 KB":  braces + strings.Repeat("x", MaxInput-len(braces)-1),
		"40k nested braces":          strings.Repeat("{", 40000) + "a,b" + strings.Repeat("}", 40000),
		"120k nested braces":         strings.Repeat("{", 120000) + "a,b" + strings.Repeat("}", 120000),
		"many words with braces":     strings.Repeat("{a,b}{c,d} ", 20000),
		"wrapper chain with padding": strings.Repeat("xargs ", 4000) + "rm " + strings.Repeat("y", 200000),
	}
	for name, cmd := range cases {
		if len(cmd) > MaxInput {
			cmd = cmd[:MaxInput]
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		d := Decode(cmd)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %v, %d MiB allocated, err=%v", name, elapsed, alloc>>20, d.Err)
		// Generous for -race on a loaded host; the budget itself stops at MaxTime.
		if elapsed > 2*time.Second {
			t.Errorf("%s: took %v", name, elapsed)
		}
		if alloc > 256<<20 {
			t.Errorf("%s: allocated %d MiB in total", name, alloc>>20)
		}
		if d.Err != nil && !errors.Is(d.Err, ErrIncomplete) {
			t.Errorf("%s: error %v is not ErrIncomplete", name, d.Err)
		}
	}
}

// dosShape is a family of crafted commands of growing size. refuse lists the sizes
// that must fail closed (the others only have to stay within the budget).
type dosShape struct {
	name   string
	gen    func(n int) string
	refuse []int
	cheap  []int // sizes that legitimately decode, or fail, but must stay within the budget
}

func doubling(alts bool) func(int) string {
	return func(n int) string {
		s, p := "a=xxxxxxxx;", "a"
		if alts {
			s = "a=${q:-xxxxxxxx};"
		}
		for i := 0; i < n; i++ {
			v := fmt.Sprintf("v%d", i)
			if alts {
				s += fmt.Sprintf("%s=${z:-$%s}$%s;", v, p, p)
			} else {
				s += fmt.Sprintf("%s=$%s$%s;", v, p, p)
			}
			p = v
		}
		return s + "rm -r -f $" + p
	}
}

var dosShapes = []dosShape{
	{"doubling vars", doubling(false), []int{12, 18, 24, 40, 60}, []int{4, 8}},
	{"doubling vars with alternatives", doubling(true), []int{12, 18, 24, 40, 60}, []int{4, 8}},
	{"quoted doubling vars", func(n int) string {
		s, p := "a=xxxxxxxx;", "a"
		for i := 0; i < n; i++ {
			v := fmt.Sprintf("v%d", i)
			s += fmt.Sprintf("%s=\"$%s$%s\";", v, p, p)
			p = v
		}
		return s + "echo \"$" + p + "\""
	}, []int{12, 24, 60}, []int{4}},
	{"exponent concat", func(n int) string { return "x=aaaaaaaa; " + strings.Repeat("x=$x$x; ", n) + "rm -r -f $x" }, []int{12, 26, 40}, []int{4}},
	{"exponent concat from an alternative", func(n int) string {
		return "x=${u:-aaaaaaaa}; " + strings.Repeat("x=$x$x; ", n) + "rm -r -f $x"
	}, []int{12, 26, 40}, []int{4}},
	{"nested $(", func(n int) string { return strings.Repeat("$(", n) + "a" + strings.Repeat(")", n) }, []int{30, 100, 3000, 10000, 60000}, []int{3, 8}},
	{"nested ${", func(n int) string { return strings.Repeat("${x:-", n) + "a" + strings.Repeat("}", n) }, []int{30, 100, 3000, 6000, 40000}, []int{3, 8}},
	{"nested quoted $(", func(n int) string { return strings.Repeat("\"$(", n) + strings.Repeat(")\"", n) }, []int{30, 100, 2000, 6000, 30000}, []int{3, 8}},
	{"many variables", func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "v%d=1;", i)
		}
		return b.String() + "rm -r -f $v1"
	}, []int{300, 3000}, []int{10, 200}},
	{"many expansions", func(n int) string { return "rm -r -f " + strings.Repeat("$a ", n) }, []int{5000, 10000}, []int{10, 1000}},
	{"many expansions in quotes", func(n int) string { return "a=b; rm -r -f \"" + strings.Repeat("$a", n) + "\"" }, []int{5000, 10000}, []int{10}},
	{"brace expansion of a large variable", func(n int) string {
		return "x=" + strings.Repeat("a", 16000) + "; echo " + strings.Repeat("{$x,$x}", n)
	}, []int{64, 256, 1024}, []int{1, 2}},
	{"brace expansion of a large variable, three arms", func(n int) string {
		return "x=" + strings.Repeat("a", 16000) + "; echo " + strings.Repeat("{$x,$x,$x}", n)
	}, []int{64, 256, 1024}, []int{1}},
	{"brace expansion of a large variable in a sequence", func(n int) string {
		return "x=" + strings.Repeat("a", 16000) + "; echo {1.." + fmt.Sprint(n) + "}$x"
	}, []int{2000, 4000}, []int{1, 8}},
	{"brace expansion of a short variable", func(n int) string {
		return "x=a; echo " + strings.Repeat("{$x,$x}", n)
	}, []int{64, 256, 1024}, []int{1, 4}},
	// Arithmetic evaluates variables that name variables: the check follows the chain once
	// per variable (memoized), not once per mention.
	{"arithmetic over a chain of variables, two levels", func(n int) string {
		return "b=1; a='" + strings.Repeat("b ", n) + "'; c='" + strings.Repeat("a ", n) + "'; echo $((c))"
	}, nil, []int{100, 1500, 7000}},
	{"arithmetic over a chain of variables, three levels", func(n int) string {
		return "b=1; a='" + strings.Repeat("b ", n) + "'; c='" + strings.Repeat("a ", n) + "'; d='" + strings.Repeat("c ", n) + "'; echo $((d))"
	}, nil, []int{100, 1000, 5000}},
	{"arithmetic repeated over a chain", func(n int) string {
		return "b=1; a='" + strings.Repeat("b ", 1000) + "'; c='" + strings.Repeat("a ", 1000) + "'; echo " + strings.Repeat("$((c)) ", n)
	}, nil, []int{10, 1000, 3000}},
	{"taint of a chain read between assignments", func(n int) string {
		var b strings.Builder
		b.WriteString("v0=a")
		for i := 1; i < 200; i++ {
			fmt.Fprintf(&b, "; v%d=v%d", i, i-1)
		}
		return b.String() + strings.Repeat(`; t=1; : $((v199)); echo "$v199"`, n)
	}, nil, []int{1, 100, 900}},
	{"arithmetic over a cycle of variables", func(n int) string {
		return "a='" + strings.Repeat("b ", n) + "'; b='" + strings.Repeat("a ", n) + "'; echo $((a))"
	}, []int{1, 1000, 7000}, nil},
	{"nested $( after a comment quote", func(n int) string {
		return "# '\n" + strings.Repeat("$(", n) + "a" + strings.Repeat(")", n) + "\n'"
	}, []int{100, 3000}, nil},
	{"nested $( carrying a payload", func(n int) string {
		return strings.Repeat("$(echo "+strings.Repeat("y", 400)+" ", n) + strings.Repeat(")", n)
	}, []int{30, 60}, []int{3, 20, MaxNest}},
	{"nested ${ at the nesting limit with payloads", func(n int) string {
		return strings.Repeat("${x:-"+strings.Repeat("y", 300), n) + "a" + strings.Repeat("}", n)
	}, []int{MaxNest + 1}, []int{12, MaxNest}},
	{"nested quoted $( at the nesting limit", func(n int) string {
		return strings.Repeat("\"$(echo "+strings.Repeat("z", 300)+" ", n) + strings.Repeat(")\"", n)
	}, []int{2 * MaxNest}, []int{12, MaxNest / 2}},
}

func measure(cmd string) (d Decoded, elapsed time.Duration, alloc uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	d = Decode(cmd)
	elapsed = time.Since(start)
	runtime.ReadMemStats(&after)
	return d, elapsed, after.TotalAlloc - before.TotalAlloc
}

// The shapes of the second independent review (doubling variable values, exponent
// concatenation, deeply nested substitutions and expansions): each is refused, or
// costs at most about MaxBytes and MaxTime, whatever its size up to MaxInput.
func TestDecodeIsBoundedShapes(t *testing.T) {
	for _, sh := range dosShapes {
		run := func(n int, mustRefuse bool) {
			t.Run(fmt.Sprintf("%s/n=%d", strings.ReplaceAll(sh.name, " ", "_"), n), func(t *testing.T) {
				cmd := sh.gen(n)
				d, elapsed, alloc := measure(cmd)
				t.Logf("%d bytes: %v, %d MiB allocated, err=%v", len(cmd), elapsed, alloc>>20, d.Err)
				if mustRefuse && d.Err == nil {
					t.Errorf("decoded without error: a command this shape and size must fail closed")
				}
				if d.Err != nil && !errors.Is(d.Err, ErrIncomplete) {
					t.Errorf("error %v is not ErrIncomplete", d.Err)
				}
				if elapsed > 4*MaxTime {
					t.Errorf("took %v, budget %v", elapsed, MaxTime)
				}
				if alloc > 2*MaxBytes {
					t.Errorf("allocated %d MiB in total, budget %d MiB", alloc>>20, MaxBytes>>20)
				}
			})
		}
		for _, n := range sh.refuse {
			run(n, true)
		}
		for _, n := range sh.cheap {
			run(n, false)
		}
	}
}

// Decode fuzzed: whatever the input, it stays inside the time and memory budget
// (and never panics).
func FuzzDecodeBudget(f *testing.F) {
	for _, sh := range dosShapes {
		for _, n := range sh.cheap {
			f.Add(sh.gen(n))
		}
		if len(sh.refuse) > 0 {
			f.Add(sh.gen(sh.refuse[0]))
		}
	}
	f.Add("x=aaaa; x=$x$x; x=$x$x; rm -r -f $x")
	f.Add("a=(1 2); echo ${a[$(rm -r -f ./d)]}")
	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > MaxInput {
			cmd = cmd[:MaxInput]
		}
		d, elapsed, alloc := measure(cmd)
		if d.Err != nil && !errors.Is(d.Err, ErrIncomplete) {
			t.Fatalf("error %v is not ErrIncomplete", d.Err)
		}
		if elapsed > 4*MaxTime || alloc > 2*MaxBytes {
			t.Fatalf("%q: %v, %d MiB", trunc(cmd), elapsed, alloc>>20)
		}
	})
}

// A panic inside the decoder is reported as an incomplete decode, which callers refuse;
// it is never an allow and never reaches the tool loop that runs the hook.
func TestDecodePanicIsRefusal(t *testing.T) {
	defer func() { decodeProbe = nil }()
	decodeProbe = func(string) { panic("boom") }
	d := Decode("ls")
	if !errors.Is(d.Err, ErrIncomplete) || len(d.Forms) != 0 {
		t.Fatalf("Decode after a panic = %+v, want an ErrIncomplete and no forms", d)
	}
}

// A derived value may be as long as MaxVarLen and no longer: a 2 KB value (a long token) decodes,
// one past the limit fails closed. (The limit counts bytes of the value, not the bytes charged.)
func TestDecodeValueLengthLimit(t *testing.T) {
	ok := "x=" + strings.Repeat("a", 2000) + `; echo "$x" | wc -c`
	if d := Decode(ok); d.Err != nil {
		t.Errorf("a 2000-byte value: %v", d.Err)
	}
	edge := "x=" + strings.Repeat("a", MaxVarLen) + `; echo "$x"`
	if d := Decode(edge); d.Err != nil {
		t.Errorf("a value of MaxVarLen bytes: %v", d.Err)
	}
	over := "x=" + strings.Repeat("a", MaxVarLen+1) + `; echo "$x"`
	if d := Decode(over); d.Err == nil {
		t.Error("a value longer than MaxVarLen decoded without error")
	}
}
