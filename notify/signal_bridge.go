package notify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// Accessors the inbound chat bridge (package chatbridge, ADR 0017) uses to
// reach the Signal service. They expose no new configuration: the socket is
// the operator's ARTEX_SIGNAL_API and the account is the confirmed one the
// server installed with SetSignalSenderKind. Neither can come from a chat
// bridge's own configuration.

// NewSignalSocketClient returns an HTTP client that dials the Signal service
// socket and nothing else, whatever host a URL names. It differs from the
// notification client only in its timeout, which the caller sets above the
// long-poll window. The socket is checked on every dial (no symlink, must be
// a socket) and redirects are never followed. It fails with the configurator's
// text when ARTEX_SIGNAL_API is unset or invalid.
func NewSignalSocketClient(timeout time.Duration) (*http.Client, error) {
	st := signalState.Load()
	if st.socket == "" {
		if st.apiErr != "" {
			return nil, errors.New(st.apiErr)
		}
		return nil, errors.New("Signal service is not configured")
	}
	socket := st.socket
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return signalDialSocket(ctx, socket)
			},
			MaxIdleConns:    2,
			IdleConnTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// SignalConfirmedAccount returns the confirmed Signal account number the
// server may send from. It fails with the operator's problem text when no
// account is linked and confirmed, or when the service is not connected, so a
// caller fails closed.
func SignalConfirmedAccount(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, signalSenderTimeout)
	defer cancel()
	return signalSenderNumber(ctx)
}

// SignalMaskNumber renders an account number for display: "…" and its last
// four characters.
func SignalMaskNumber(number string) string { return signalMaskTail(number) }
