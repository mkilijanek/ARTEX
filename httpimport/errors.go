package httpimport

import (
	"errors"
	"fmt"
)

// Kinds of rejection, for errors.Is.
var (
	ErrRead              = errors.New("reading the import failed")
	ErrTooLarge          = errors.New("import exceeds the size limit")
	ErrTooManyEntries    = errors.New("import exceeds the entry limit")
	ErrHeaderLimit       = errors.New("message exceeds the header limit")
	ErrMalformed         = errors.New("malformed import")
	ErrUnsupportedFormat = errors.New("unsupported import format or version")
	ErrXMLEntity         = errors.New("XML entity or external DTD is not allowed")
	ErrBadBase64         = errors.New("invalid base64 body")
	ErrBadHeader         = errors.New("invalid HTTP header")
	ErrBadURL            = errors.New("invalid request URL")
)

// Error is every error this package returns. Its text is fixed wording: it
// never quotes the input, which may hold credentials.
type Error struct {
	Kind   error  // one of the Err values above
	Entry  int    // 0-based entry index, -1 for the document
	Detail string // fixed wording, may be empty
	cause  error  // the caller's reader error, only with ErrRead
}

func (e *Error) Error() string {
	s := "httpimport: " + e.Kind.Error()
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	if e.Entry >= 0 {
		s += fmt.Sprintf(" (entry %d)", e.Entry)
	}
	return s
}

// Unwrap exposes the kind and, for ErrRead, the reader's own error.
func (e *Error) Unwrap() []error {
	if e.cause != nil {
		return []error{e.Kind, e.cause}
	}
	return []error{e.Kind}
}

func docErr(kind error, detail string) error { return &Error{Kind: kind, Entry: -1, Detail: detail} }
