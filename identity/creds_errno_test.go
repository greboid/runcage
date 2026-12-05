package identity

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/varlink/go/varlink"
)

func TestCallErrorSystemErrno(t *testing.T) {
	for params, want := range map[string]string{
		`{"errno":2,"errnoName":"ENOENT"}`: "(ENOENT)",
		`{"errno":13}`:                     "(errno 13)",
	} {
		raw := json.RawMessage(params)
		err := callError("Decrypt", &varlink.Error{Name: "io.systemd.System", Parameters: &raw})
		if !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s: got %q, want suffix %q", params, err, want)
		}
	}
}
