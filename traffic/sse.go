package traffic

import (
	"io"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Server-Sent Events through the recorder (GHSA-q9px-hg3x-8mwp,
// CVE-2026-162827).
//
// go-mitmproxy v1.9.2 parses every text/event-stream response it relays: it
// appends each event to Flow.SSE.Events for the life of the stream and keeps
// undelimited input in a parse buffer until it sees "\n\n" (never, for a
// CRLF-delimited stream), so the memory a stream costs grows with its length.
// The recorder does not record SSE streams (a streamed flow never reaches
// sink.Response), so it has no use for those events.
//
// The library decides a response is SSE from its Content-Type right after the
// Responseheaders hook, and sends the headers to the client only after every
// StreamResponseModifier ran. So Responseheaders marks the flow streamed (the
// body is relayed as it arrives, as before) and holds the Content-Type back,
// which keeps the parser from engaging; StreamResponseModifier puts it back
// before the headers go out. The client sees the response unchanged.

// isEventStream mirrors go-mitmproxy's own SSE test (attacker.go).
func isEventStream(h map[string][]string) bool {
	return strings.Contains(firstValue(h, "Content-Type"), "text/event-stream")
}

func firstValue(h map[string][]string, k string) string {
	if v := h[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (s *sink) Responseheaders(f *mproxy.Flow) {
	if f.Response == nil || f.Response.Header == nil || !isEventStream(f.Response.Header) {
		return
	}
	f.Stream = true
	s.sseCT.Store(f.Id, f.Response.Header.Values("Content-Type"))
	f.Response.Header.Del("Content-Type")
	go func() {
		<-f.Done()
		s.sseCT.Delete(f.Id)
	}()
}

func (s *sink) StreamResponseModifier(f *mproxy.Flow, in io.Reader) io.Reader {
	if v, ok := s.sseCT.LoadAndDelete(f.Id); ok && f.Response != nil && f.Response.Header != nil {
		f.Response.Header["Content-Type"] = v.([]string)
	}
	return in
}

// SSEMessage runs only if the library's SSE parser engaged anyway (a library
// change): the recorder keeps no event, so the flow does not accumulate them.
func (s *sink) SSEMessage(f *mproxy.Flow) {
	if f.SSE != nil {
		clear(f.SSE.Events)
		f.SSE.Events = f.SSE.Events[:0]
	}
}
