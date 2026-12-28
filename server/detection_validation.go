package server

import "github.com/mkilijanek/artex/detectvalidate"

// WithDetectionValidator hands the server the detection validation backend main built from the startup
// configuration (ARTEX_DETECT_*, read once before the credentials were removed from the environment). It is nil
// unless the operator switched validation on and configured the workspace. The detection engine reaches it only
// through the detectvalidate.Validator interface; nothing here is reachable from agent tools.
func WithDetectionValidator(v detectvalidate.Validator) Option {
	return func(s *Server) { s.detectValidator = v }
}

// DetectionValidator returns the validator, or nil when validation is off.
func (s *Server) DetectionValidator() detectvalidate.Validator { return s.detectValidator }

// detectionValidationStatus is the "validation" block of GET /api/detection/status: whether a validation workspace
// is configured and which optional parts exist. It never carries a credential, an id, a path or a query. A validator
// that cannot report its parts (a test double) is shown as configured when it says it is enabled.
func (s *Server) detectionValidationStatus() map[string]any {
	v := s.detectValidator
	if v == nil || !v.Enabled() {
		return map[string]any{"configured": false}
	}
	if r, ok := v.(interface{ Status() detectvalidate.Status }); ok {
		st := r.Status()
		out := map[string]any{"configured": st.Configured, "sigma_compiler": st.SigmaCompiler,
			"ingest_delay_seconds": st.IngestDelaySeconds, "samples": st.Samples}
		if st.SigmaCompilerRefused != "" {
			out["sigma_compiler_refused"] = st.SigmaCompilerRefused
		}
		return out
	}
	return map[string]any{"configured": true}
}
