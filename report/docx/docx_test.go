package docx

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

var zipTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

var props = Properties{Title: "T <1>", Lang: "en-US", Created: time.Date(2026, 11, 4, 9, 30, 0, 0, time.UTC), Footer: "F & co"}

func sample() *Builder {
	b := New(props)
	b.Title("Title")
	b.Heading(1, "One")
	b.Paragraph("a\r\nb\tc")
	b.Code("  x")
	b.Notice("n")
	b.PageBreak()
	b.Table([]int{1, 2}, []string{"h1", "h2"}, [][]string{{"a", "b"}, {"only one"}})
	return b
}

type member struct{ name, body string }

func unpack(t *testing.T, data []byte) []member {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var out []member
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		_ = rc.Close()
		out = append(out, member{f.Name, string(body)})
	}
	return out
}

func pack(t *testing.T, ms []member) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range ms {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: m.name, Method: zip.Store, Modified: zipTime})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPackageMembersAndRepeatability(t *testing.T) {
	a, err := sample().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b, err := sample().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("two builds of the same document differ")
	}
	zr, err := zip.NewReader(bytes.NewReader(a), int64(len(a)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		// Flag 0x8: the sizes follow the data, which streaming readers reject for uncompressed members.
		if f.Flags&0x8 != 0 || !f.Modified.Equal(zipTime) {
			t.Errorf("%s: flags %#x, timestamp %v", f.Name, f.Flags, f.Modified)
		}
	}
	var names []string
	for _, m := range unpack(t, a) {
		names = append(names, m.name)
	}
	want := "[Content_Types].xml _rels/.rels docProps/core.xml word/document.xml word/_rels/document.xml.rels word/styles.xml word/footer1.xml"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("members = %s", got)
	}
}

func TestEscapeRoundTrip(t *testing.T) {
	for in, want := range map[string]string{
		`</w:t><w:p a="b" c='d'/>&amp;]]>`:   `</w:t><w:p a="b" c='d'/>&amp;]]>`,
		"zażółć 漢字 😀":                        "zażółć 漢字 😀",
		"a\x00b\x1bc\x7f":                    `a\x00b\x1Bc\x7F`,
		"bad\xffutf8":                        "bad\uFFFDutf8",
		"x\u202egnp.exe\u2066\ufffe\uffff":   `x\u202Egnp.exe\u2066\uFFFE\uFFFF`,
		"<!DOCTYPE x [<!ENTITY e 'v'>]>&e;":  "<!DOCTYPE x [<!ENTITY e 'v'>]>&e;",
		"<?xml-stylesheet href='http://x'?>": "<?xml-stylesheet href='http://x'?>",
	} {
		var got struct {
			Text string `xml:",chardata"`
		}
		if err := xml.Unmarshal([]byte("<t>"+escape(in)+"</t>"), &got); err != nil {
			t.Errorf("%q: %v", in, err)
		} else if got.Text != want {
			t.Errorf("%q became %q, want %q", in, got.Text, want)
		}
	}
}

func TestLineBreaksAndTabs(t *testing.T) {
	want := `<w:r><w:t xml:space="preserve">a</w:t><w:br/><w:t xml:space="preserve">b</w:t><w:tab/><w:t xml:space="preserve">c</w:t></w:r>`
	if got := run("a\r\nb\tc", false); got != want {
		t.Errorf("run = %s", got)
	}
}

func TestLimitFailsWithoutOutput(t *testing.T) {
	p := props
	p.MaxBytes = 1000
	b := New(p)
	b.Paragraph(strings.Repeat("x", 2000))
	b.Paragraph("fits again")
	out, err := b.Bytes()
	if !errors.Is(err, ErrTooLarge) || out != nil {
		t.Errorf("got %d bytes, %v", len(out), err)
	}
}

func TestPropertiesAreChecked(t *testing.T) {
	for name, change := range map[string]func(*Properties){
		"language": func(p *Properties) { p.Lang = `en"/>` },
		"time":     func(p *Properties) { p.Created = time.Time{} },
	} {
		p := props
		change(&p)
		if _, err := New(p).Bytes(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestValidateRejectsBrokenPackages(t *testing.T) {
	good, err := sample().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	replace := func(name, old, new string) func([]member) []member {
		return func(ms []member) []member {
			for i := range ms {
				if ms[i].name == name {
					if !strings.Contains(ms[i].body, old) {
						t.Fatalf("%s does not contain %q", name, old)
					}
					ms[i].body = strings.Replace(ms[i].body, old, new, 1)
				}
			}
			return ms
		}
	}
	const ct, docRels, doc = "[Content_Types].xml", "word/_rels/document.xml.rels", "word/document.xml"
	for name, c := range map[string]struct {
		change func([]member) []member
		want   string
	}{
		"unchanged":          {func(ms []member) []member { return ms }, ""},
		"macro type":         {replace(ct, typeDocument, "application/vnd.ms-word.document.macroEnabled.main+xml"), "not allowed"},
		"undeclared part":    {func(ms []member) []member { return append(ms, member{"word/extra.xml", "<a/>"}) }, "no content type"},
		"duplicate part":     {func(ms []member) []member { return append(ms, member{doc, "<a/>"}) }, "twice"},
		"path traversal":     {func(ms []member) []member { return append(ms, member{"../a.rels", "<a/>"}) }, "unsafe"},
		"missing part":       {func(ms []member) []member { return ms[:len(ms)-1] }, "missing part"},
		"missing root rels":  {func(ms []member) []member { return append(ms[:1:1], ms[2:]...) }, "_rels/.rels is missing"},
		"external target":    {replace(docRels, `Target="styles.xml"`, `Target="http://example.com/a" TargetMode="External"`), "external"},
		"dangling target":    {replace(docRels, `Target="styles.xml"`, `Target="other.xml"`), "missing part"},
		"repeated id":        {replace(docRels, `Id="rId2"`, `Id="rId1"`), "repeated"},
		"not well formed":    {replace(doc, `</w:body>`, ``), "word/document.xml"},
		"doctype":            {replace(doc, `<w:document`, `<!DOCTYPE a><w:document`), "DOCTYPE"},
		"foreign field":      {replace("word/footer1.xml", " PAGE ", " INCLUDETEXT x "), "field"},
		"hyperlink":          {replace(doc, `<w:body>`, `<w:body><w:hyperlink/>`), "hyperlink"},
		"content types last": {func(ms []member) []member { return append(ms[1:len(ms):len(ms)], ms[0]) }, "first member"},
	} {
		err := Validate(pack(t, c.change(unpack(t, good))))
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", name, err, c.want)
		}
	}
	if err := Validate([]byte("no zip")); !errors.Is(err, ErrInvalid) {
		t.Errorf("no zip: %v", err)
	}
}
