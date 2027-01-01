package db

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

// SigningSecretSetting is the settings key of the database half of the session-signing key
// (Q-WVW6 variant E, GHSA-wvw6-2jj4-h35g). The session key is derived from this secret AND from
// jwt.key, so the file alone (or a database dump alone) cannot sign a token. The value is never
// logged and never returned by an API; it is written by Open on first start and read only through
// SigningSecret.
const SigningSecretSetting = "auth.signing_secret_v1"

// SigningSecretBytes is the size of the random secret (256 bits); hex-encoded in the settings table.
const SigningSecretBytes = 32

// ErrSigningSecretMissing is returned by SigningSecret when the settings row is absent.
var ErrSigningSecretMissing = errors.New("the database signing secret is missing")

// EnsureSigningSecret creates the secret when it does not exist yet. The insert is
// INSERT ... ON CONFLICT DO NOTHING followed by a re-read, so concurrent first starts (or the
// startup of two instances) end with one winner and every caller reads the winner's value. An
// existing value is never replaced, not even by an invalid one: SigningSecret then refuses.
func (d *DB) EnsureSigningSecret() error {
	buf := make([]byte, SigningSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("generate the signing secret: %w", err)
	}
	if _, err := d.InsertSettingIfAbsent(SigningSecretSetting, hex.EncodeToString(buf)); err != nil {
		return fmt.Errorf("store the signing secret: %w", err)
	}
	if _, err := d.SigningSecret(); err != nil {
		return err
	}
	return nil
}

// SigningSecret reads the secret. It fails closed: a missing row, a read error, a value that is not
// hex or that is shorter than SigningSecretBytes all return an error, and there is no default.
func (d *DB) SigningSecret() ([]byte, error) {
	v, ok, err := d.GetSetting(SigningSecretSetting)
	if err != nil {
		return nil, fmt.Errorf("read the signing secret: %w", err)
	}
	if !ok {
		return nil, ErrSigningSecretMissing
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) < SigningSecretBytes {
		return nil, errors.New("the database signing secret is malformed")
	}
	return b, nil
}
