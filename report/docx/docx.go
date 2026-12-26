// Package docx writes small WordprocessingML documents (.docx) in pure Go.
//
// The output is a function of the calls alone: the parts are written in a fixed order, with a fixed ZIP timestamp and
// without compression (the bytes of compress/flate may change with the Go release), and nothing reads the clock, the
// environment, the file system or the network. The package offers no way to add a macro, an external relationship, an
// image, a link or a field of the caller's choice; every string of the caller becomes character data.
package docx

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"time"
	"unicode/utf8"
)

// ContentType is the media type of a .docx file.
const ContentType = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

// ErrTooLarge is returned by Bytes when the document exceeds Properties.MaxBytes. Nothing is ever cut to fit.
var ErrTooLarge = errors.New("docx: the document exceeds the size limit")

// zipDate is the date of every ZIP member in MS-DOS form: 1980-01-01, the earliest one the format can hold.
const zipDate = 1<<5 | 1

// textWidth is the width between the page margins (A4, 2 cm) in twentieths of a point.
const textWidth = 9638

// Properties describe the document.
type Properties struct {
	Title string
	// Lang is the proofing language. Only "en-US" and "pl-PL" are accepted.
	Lang string
	// Created is written to the core properties as creation and modification time. It must be set.
	Created time.Time
	// Footer is the text in front of the page number.
	Footer string
	// MaxBytes limits the size of the main document part; 0 means no limit.
	MaxBytes int
}

// Builder collects the body. Create it with New. It is not safe for concurrent use.
type Builder struct {
	props Properties
	body  strings.Builder
	full  bool
}

// New starts a document.
func New(p Properties) *Builder { return &Builder{props: p} }

// room reports whether n more bytes fit, and remembers the first time they do not.
func (b *Builder) room(n int) bool {
	if !b.full && b.props.MaxBytes > 0 && b.body.Len()+n > b.props.MaxBytes {
		b.full = true
	}
	return !b.full
}

func (b *Builder) add(s string) {
	if b.room(len(s)) {
		b.body.WriteString(s)
	}
}

// para writes one paragraph. style is one of the names of stylesXML, never caller data.
func (b *Builder) para(style, runs string) {
	b.add(`<w:p><w:pPr><w:pStyle w:val="` + style + `"/></w:pPr>` + runs + `</w:p>`)
}

// text is run(s), unless the raw text alone is over the limit: the markup is then not built at all.
func (b *Builder) text(s string, bold bool) string {
	if !b.room(len(s)) {
		return ""
	}
	return run(s, bold)
}

// Title writes the document title line.
func (b *Builder) Title(s string) { b.para("Title", b.text(s, false)) }

// Heading writes a heading of level 1 to 3; other levels are clamped.
func (b *Builder) Heading(level int, s string) {
	b.para(fmt.Sprintf("Heading%d", min(max(level, 1), 3)), b.text(s, false))
}

// Paragraph writes body text. Line breaks are kept.
func (b *Builder) Paragraph(s string) { b.para("Normal", b.text(s, false)) }

// Notice writes a highlighted paragraph.
func (b *Builder) Notice(s string) { b.para("Notice", b.text(s, false)) }

// Code writes preformatted text.
func (b *Builder) Code(s string) { b.para("Code", b.text(s, false)) }

// PageBreak starts a new page.
func (b *Builder) PageBreak() { b.add(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`) }

// Table writes a grid. weights are the relative column widths and set the number of columns; missing cells are empty
// and surplus cells are an error of the caller, reported by a panic. A nil header leaves the header row out; the
// first column is then bold.
func (b *Builder) Table(weights []int, header []string, rows [][]string) {
	total := 0
	for _, w := range weights {
		total += w
	}
	if total <= 0 {
		panic("docx: a table needs positive column weights")
	}
	widths := make([]int, len(weights))
	b.add(`<w:tbl><w:tblPr><w:tblStyle w:val="Grid"/>` + fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, textWidth) +
		`<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>`)
	for i, w := range weights {
		widths[i] = textWidth * w / total
		b.add(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, widths[i]))
	}
	b.add(`</w:tblGrid>`)
	row := func(cells []string, head bool) {
		if len(cells) > len(widths) {
			panic("docx: a table row has more cells than the table has columns")
		}
		b.add(`<w:tr><w:trPr><w:cantSplit w:val="0"/>`)
		if head {
			b.add(`<w:tblHeader/>`)
		}
		b.add(`</w:trPr>`)
		for i, w := range widths {
			text := ""
			if i < len(cells) {
				text = cells[i]
			}
			shade := ""
			if head {
				shade = `<w:shd w:val="clear" w:color="auto" w:fill="E7E6E6"/>`
			}
			b.add(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>%s</w:tcPr>`, w, shade))
			b.para("Cell", b.text(text, head || (header == nil && i == 0)))
			b.add(`</w:tc>`)
		}
		b.add(`</w:tr>`)
	}
	if header != nil {
		row(header, true)
	}
	for _, r := range rows {
		row(r, false)
	}
	b.add(`</w:tbl>`)
	// Two tables in a row would be merged, and a body must not end with one.
	b.para("Normal", "")
}

// Bytes returns the package. The result has passed Validate.
func (b *Builder) Bytes() ([]byte, error) {
	if b.full {
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, b.props.MaxBytes)
	}
	if b.props.Lang != "en-US" && b.props.Lang != "pl-PL" {
		return nil, fmt.Errorf("docx: unsupported language %q", b.props.Lang)
	}
	if y := b.props.Created.UTC().Year(); b.props.Created.IsZero() || y < 1 || y > 9999 {
		return nil, errors.New("docx: the creation time is missing or out of range")
	}
	parts := []struct{ name, body string }{
		{"[Content_Types].xml", contentTypesXML},
		{"_rels/.rels", packageRelsXML},
		{"docProps/core.xml", coreXML(b.props)},
		{"word/document.xml", xmlHeader + `<w:document ` + nsW + ` ` + nsR + `><w:body>` + b.body.String() + sectionXML + `</w:body></w:document>`},
		{"word/_rels/document.xml.rels", documentRelsXML},
		{"word/styles.xml", strings.ReplaceAll(stylesXML, "{{lang}}", b.props.Lang)},
		{"word/footer1.xml", footerXML(b.props.Footer)},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		// CreateRaw, because CreateHeader puts the sizes behind the data, and streaming ZIP readers reject that for
		// uncompressed members.
		size := uint64(len(p.body))
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name: p.name, Method: zip.Store, CreatorVersion: 20, ReaderVersion: 20, ModifiedDate: zipDate,
			CRC32: crc32.ChecksumIEEE([]byte(p.body)), CompressedSize64: size, UncompressedSize64: size,
		})
		if err != nil {
			return nil, fmt.Errorf("docx: %s: %w", p.name, err)
		}
		if _, err := w.Write([]byte(p.body)); err != nil {
			return nil, fmt.Errorf("docx: %s: %w", p.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("docx: close package: %w", err)
	}
	if err := Validate(buf.Bytes()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// run renders text as one run: line breaks and tabs become elements, everything else character data.
func run(s string, bold bool) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	var b strings.Builder
	b.WriteString(`<w:r>`)
	if bold {
		b.WriteString(`<w:rPr><w:b/></w:rPr>`)
	}
	for i, line := range strings.Split(s, "\n") {
		if i > 0 {
			b.WriteString(`<w:br/>`)
		}
		for j, part := range strings.Split(line, "\t") {
			if j > 0 {
				b.WriteString(`<w:tab/>`)
			}
			if part != "" {
				b.WriteString(`<w:t xml:space="preserve">` + escape(part) + `</w:t>`)
			}
		}
	}
	b.WriteString(`</w:r>`)
	return b.String()
}

// escape turns any string into XML character data. Characters XML 1.0 cannot hold, and the invisible ones that
// reorder the text around them, are shown as \xNN or \uNNNN; bytes that are not UTF-8 become U+FFFD.
func escape(s string) string {
	var b strings.Builder
	b.Grow(len(s) + len(s)/8)
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '"':
			b.WriteString("&#34;")
		case r == '\'':
			b.WriteString("&#39;")
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02X`, r)
		case r == 0xFFFE || r == 0xFFFF || isBidiControl(r):
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isBidiControl(r rune) bool {
	return r == 0x061C || r == 0x200E || r == 0x200F || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}
