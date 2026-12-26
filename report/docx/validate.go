package docx

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// ErrInvalid is wrapped by every error of Validate.
var ErrInvalid = errors.New("docx: invalid package")

// allowedTypes are the only content types a package of this writer may declare. Macro, OLE, image and embedded
// package types are absent on purpose.
var allowedTypes = map[string]bool{typeRels: true, typeCore: true, typeDocument: true, typeStyles: true, typeFooter: true}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Validate checks the package rules of the documents this package writes: unique member names, well-formed XML in
// every part, an allowed content type for every part and no declaration without one, relationships that are internal
// and resolve to a part, one main document, and no field except the page numbers. It is a package check, not a
// validation against the WordprocessingML schema.
func Validate(data []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return invalid("%v", err)
	}
	parts := map[string][]byte{}
	for i, f := range zr.File {
		if _, dup := parts[f.Name]; dup {
			return invalid("member %q appears twice", f.Name)
		}
		if i == 0 && f.Name != "[Content_Types].xml" {
			return invalid("the first member is %q", f.Name)
		}
		if f.Name != path.Clean(f.Name) || strings.HasPrefix(f.Name, "/") || strings.HasPrefix(f.Name, "..") || strings.Contains(f.Name, `\`) {
			return invalid("unsafe member name %q", f.Name)
		}
		if f.Method != zip.Store {
			return invalid("member %q is compressed", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return invalid("%s: %v", f.Name, err)
		}
		body, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return invalid("%s: %v", f.Name, err)
		}
		parts[f.Name] = body
		if err := checkXML(f.Name, body); err != nil {
			return err
		}
	}
	if err := checkContentTypes(parts); err != nil {
		return err
	}
	if parts["_rels/.rels"] == nil {
		return invalid("_rels/.rels is missing")
	}
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, ".rels") {
			if err := checkRels(f.Name, parts); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkXML reads every token of a part. encoding/xml checks nesting and characters; the root count, directives and
// fields are checked here.
func checkXML(name string, body []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(body))
	depth, roots, instr := 0, 0, false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return invalid("%s: %v", name, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
			switch t.Name.Local {
			case "fldSimple", "hyperlink", "object", "altChunk", "attachedTemplate":
				return invalid("%s: element %s is not allowed", name, t.Name.Local)
			case "instrText":
				instr = true
			}
		case xml.EndElement:
			depth--
			instr = false
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if depth == 0 && text != "" {
				return invalid("%s: text outside the root element", name)
			}
			if instr && text != "PAGE" && text != "NUMPAGES" {
				return invalid("%s: a field that is not a page number", name)
			}
		case xml.Directive:
			return invalid("%s: a DOCTYPE or other directive", name)
		case xml.ProcInst:
			if t.Target != "xml" {
				return invalid("%s: processing instruction %s", name, t.Target)
			}
		}
	}
	if roots != 1 {
		return invalid("%s: %d root elements", name, roots)
	}
	return nil
}

func checkContentTypes(parts map[string][]byte) error {
	const name = "[Content_Types].xml"
	var types struct {
		XMLName  xml.Name `xml:"Types"`
		Defaults []struct {
			Extension   string `xml:"Extension,attr"`
			ContentType string `xml:"ContentType,attr"`
		} `xml:"Default"`
		Overrides []struct {
			PartName    string `xml:"PartName,attr"`
			ContentType string `xml:"ContentType,attr"`
		} `xml:"Override"`
	}
	body, ok := parts[name]
	if !ok {
		return invalid("%s is missing", name)
	}
	if err := xml.Unmarshal(body, &types); err != nil {
		return invalid("%s: %v", name, err)
	}
	if types.XMLName.Space != nsTypesURI {
		return invalid("%s: wrong namespace", name)
	}
	byExt, byPart := map[string]string{}, map[string]string{}
	for _, d := range types.Defaults {
		if !allowedTypes[d.ContentType] {
			return invalid("content type %q is not allowed", d.ContentType)
		}
		byExt[strings.ToLower(d.Extension)] = d.ContentType
	}
	for _, o := range types.Overrides {
		if !allowedTypes[o.ContentType] {
			return invalid("content type %q is not allowed", o.ContentType)
		}
		part, rooted := strings.CutPrefix(o.PartName, "/")
		if _, ok := parts[part]; !ok || !rooted {
			return invalid("a content type is declared for the missing part %q", o.PartName)
		}
		if _, dup := byPart[part]; dup {
			return invalid("two content types for the part %q", o.PartName)
		}
		byPart[part] = o.ContentType
	}
	for part := range parts {
		if part == name || byPart[part] != "" || byExt[strings.TrimPrefix(path.Ext(part), ".")] != "" {
			continue
		}
		return invalid("part %q has no content type", part)
	}
	if byPart["word/document.xml"] != typeDocument {
		return invalid("the main document has the wrong content type")
	}
	return nil
}

func checkRels(name string, parts map[string][]byte) error {
	var rels struct {
		XMLName xml.Name `xml:"Relationships"`
		Items   []struct {
			ID         string `xml:"Id,attr"`
			Type       string `xml:"Type,attr"`
			Target     string `xml:"Target,attr"`
			TargetMode string `xml:"TargetMode,attr"`
		} `xml:"Relationship"`
	}
	if err := xml.Unmarshal(parts[name], &rels); err != nil {
		return invalid("%s: %v", name, err)
	}
	if rels.XMLName.Space != nsRelsURI {
		return invalid("%s: wrong namespace", name)
	}
	// "word/_rels/document.xml.rels" describes "word/document.xml", and its targets are relative to "word".
	base := path.Dir(path.Dir(name))
	if owner := path.Join(base, strings.TrimSuffix(path.Base(name), ".rels")); name != "_rels/.rels" && parts[owner] == nil {
		return invalid("%s belongs to no part", name)
	}
	ids, main := map[string]bool{}, 0
	for _, r := range rels.Items {
		if r.TargetMode != "" && r.TargetMode != "Internal" {
			return invalid("%s: relationship %s is external", name, r.ID)
		}
		if r.ID == "" || ids[r.ID] {
			return invalid("%s: relationship id %q is empty or repeated", name, r.ID)
		}
		ids[r.ID] = true
		target := path.Join(base, r.Target)
		if abs, ok := strings.CutPrefix(r.Target, "/"); ok {
			target = path.Clean(abs)
		}
		if parts[target] == nil {
			return invalid("%s: relationship %s points to the missing part %q", name, r.ID, r.Target)
		}
		if r.Type == relDocument {
			main++
		}
	}
	if name == "_rels/.rels" && main != 1 {
		return invalid("%d main documents", main)
	}
	return nil
}
