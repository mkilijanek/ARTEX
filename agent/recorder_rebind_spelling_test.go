package agent

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const recorderEnvChild = "ARTEX_TEST_RECORDER_ENV_CHILD"

// The recorder is recognised under every spelling of this machine with its port, as the client's
// proxy and as the environment proxy.
func TestRecorderNameRecognisedUnderLocalSpellings(t *testing.T) {
	rec := newRecorderStub(t)
	setRecorderPolicy(t, rec, false, false)
	u, _ := url.Parse(rec.url)
	port := u.Port()
	for _, proxy := range []string{
		"http://localhost:" + port, "http://127.0.0.1:" + port, "http://127.5.5.5:" + port, "http://[::1]:" + port,
		"HTTP://LOCALHOST:" + port, "http://LocalHost.:" + port, "http://panel.localhost:" + port, "http://127.1:" + port,
		"http://[::ffff:127.0.0.1]:" + port, "http://0.0.0.0:" + port, "http://10.77.0.5:" + port,
		"http://localhost:0" + port, "http://unresolvable.invalid:" + port,
	} {
		err := checkRecorderDest(NewTargetGuard(proxy, false), "http://"+recorderLabHost+"/")
		if err == nil || !strings.Contains(err.Error(), TargetRecorderName) {
			t.Errorf("%s: %v", proxy, err)
		}
	}
	other := "1"
	if port == other {
		other = "2"
	}
	for _, proxy := range []string{"http://localhost:" + other, "http://203.0.113.9:" + port, "http://10.77.0.9:" + port} {
		if err := checkRecorderDest(NewTargetGuard(proxy, false), "http://"+recorderLabHost+"/"); err != nil {
			t.Errorf("%s is not the recorder: %v", proxy, err)
		}
	}
}

// net/http reads the environment proxy once per process, so each spelling gets its own.
func TestRecorderNameRecognisedAsEnvironmentProxy(t *testing.T) {
	if os.Getenv(recorderEnvChild) != "" {
		cp := testControlPlane("1", newFakeResolver(map[string][]string{recorderLabHost: {"203.0.113.10"}}))
		cp.RecorderURL = "http://127.0.0.1:8788"
		setTestTargetPolicy(t, staticRules(nil, nil), cp, false)
		err := checkRecorderDest(NewTargetGuard("", true), "http://"+recorderLabHost+"/")
		var te *TargetError
		if !errors.As(err, &te) || te.Code != TargetRecorderName {
			t.Fatalf("HTTP_PROXY=%s: %v", os.Getenv("HTTP_PROXY"), err)
		}
		return
	}
	for _, proxy := range []string{"http://localhost:8788", "http://127.0.0.1:8788", "http://[::1]:8788", "HTTP://LOCALHOST:8788"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRecorderNameRecognisedAsEnvironmentProxy$", "-test.v")
		cmd.Env = append(os.Environ(), recorderEnvChild+"=1", "HTTP_PROXY="+proxy, "http_proxy=", "NO_PROXY=", "no_proxy=")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestRecorderNameRecognisedAsEnvironmentProxy") {
			t.Errorf("%s: %v\n%s", proxy, err, out)
		}
	}
}
