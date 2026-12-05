package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/varlink/go/varlink"
)

const CredsInterface = "io.systemd.Credentials"

var defaultSockets = []string{
	"/run/systemd/io.systemd.Credentials",
	"/run/varlink/registry/io.systemd.Credentials",
}

// Accept=yes socket: one connection per call.
type CredsClient struct {
	address string
}

func NewCredsClient() (*CredsClient, error) {
	var lastErr error
	for _, path := range defaultSockets {
		conn, err := net.DialTimeout("unix", path, 2*time.Second)
		if err == nil {
			conn.Close()
			return &CredsClient{address: "unix:" + path}, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("systemd credential varlink socket not reachable (tried %s): requires systemd >= 258 with systemd-creds.socket active: %w", strings.Join(defaultSockets, ", "), lastErr)
}

func NewCredsClientAt(address string) *CredsClient {
	return &CredsClient{address: address}
}

// blob is the credential file's base64 content.
func (c *CredsClient) Decrypt(ctx context.Context, name, blob string) ([]byte, error) {
	if _, err := base64.StdEncoding.DecodeString(blob); err != nil {
		return nil, errors.New("credential file is not base64")
	}
	type params struct {
		Name string `json:"name,omitempty"`
		Blob string `json:"blob"`
	}
	var reply struct {
		Data string `json:"data"`
	}
	conn, err := varlink.NewConnection(ctx, c.address)
	if err != nil {
		return nil, fmt.Errorf("cannot connect to %s: %w", c.address, err)
	}
	defer conn.Close()
	if err := conn.Call(ctx, CredsInterface+".Decrypt", params{Name: name, Blob: blob}, &reply); err != nil {
		return nil, callError("Decrypt", err)
	}
	data, err := base64.StdEncoding.DecodeString(reply.Data)
	if err != nil {
		return nil, fmt.Errorf("%s.Decrypt returned invalid plaintext", CredsInterface)
	}
	return data, nil
}

// Encrypt seals data as a system credential. withKey is a systemd-creds
// --with-key value such as host+tpm2. The blob is the credential file's content.
func (c *CredsClient) Encrypt(ctx context.Context, name string, data []byte, withKey string) (string, error) {
	key, err := varlinkWithKey(withKey)
	if err != nil {
		return "", err
	}
	type params struct {
		Name    string `json:"name,omitempty"`
		Data    string `json:"data"`
		WithKey string `json:"withKey"`
	}
	var reply struct {
		Blob string `json:"blob"`
	}
	conn, err := varlink.NewConnection(ctx, c.address)
	if err != nil {
		return "", fmt.Errorf("cannot connect to %s: %w", c.address, err)
	}
	defer conn.Close()
	if err := conn.Call(ctx, CredsInterface+".Encrypt", params{Name: name, Data: base64.StdEncoding.EncodeToString(data), WithKey: key}, &reply); err != nil {
		return "", callError("Encrypt", err)
	}
	if _, err := base64.StdEncoding.DecodeString(reply.Blob); err != nil {
		return "", fmt.Errorf("%s.Encrypt returned an invalid credential", CredsInterface)
	}
	return reply.Blob, nil
}

// varlinkWithKey maps a systemd-creds --with-key value to the varlink enum.
// null is refused: it gives neither confidentiality nor authenticity.
func varlinkWithKey(s string) (string, error) {
	k := strings.NewReplacer("+", "_", "-", "_").Replace(s)
	switch k {
	case "auto", "host", "tpm2", "tpm2_with_public_key", "host_tpm2", "host_tpm2_with_public_key":
		return k, nil
	}
	return "", fmt.Errorf("unsupported credential key %q (use host, tpm2, host+tpm2 or auto)", s)
}

func callError(method string, err error) error {
	if _, ok := errors.AsType[*varlink.InterfaceNotFound](err); ok {
		return fmt.Errorf("%s interface is not provided by this systemd (requires systemd >= 258)", CredsInterface)
	}
	if _, ok := errors.AsType[*varlink.MethodNotImplemented](err); ok {
		return fmt.Errorf("%s.%s is not implemented by this systemd (requires systemd >= 258)", CredsInterface, method)
	}
	if invalidParam, ok := errors.AsType[*varlink.InvalidParameter](err); ok {
		return fmt.Errorf("%s.%s rejected parameter %s", CredsInterface, method, invalidParam.Parameter)
	}
	vlerr, ok := errors.AsType[*varlink.Error](err)
	if !ok {
		return fmt.Errorf("%s.%s failed: %w", CredsInterface, method, err)
	}
	reason := map[string]string{
		"io.systemd.System":                        "not available on this system (for example no TPM for a tpm2 binding, or no host key)",
		CredsInterface + ".NameMismatch":           "the credential name does not match the name it was encrypted with",
		CredsInterface + ".TimeMismatch":           "the credential is not valid at this time",
		CredsInterface + ".BadFormat":              "the credential is corrupt or in an unsupported format",
		CredsInterface + ".NullKeyNotAllowed":      "the credential uses null encryption, which is not permitted",
		CredsInterface + ".KeyBelongsToOtherTPM":   "the credential is bound to a different TPM",
		CredsInterface + ".UnexpectedPCRState":     "TPM PCR state does not match the state the credential was sealed against",
		CredsInterface + ".TPMInDictionaryLockout": "the TPM is in dictionary lockout",
		CredsInterface + ".NoSuchUser":             "the credential is scoped to a user that does not exist",
		CredsInterface + ".BadScope":               "the credential does not match the requested scope",
		"org.varlink.service.MethodNotImplemented": "not implemented by this systemd (requires systemd >= 258)",
		"org.varlink.service.InterfaceNotFound":    "interface not provided by this systemd (requires systemd >= 258)",
	}[vlerr.Name]
	if reason == "" {
		reason = vlerr.Name
	}
	if vlerr.Name == "io.systemd.System" {
		reason += systemErrno(vlerr.Parameters)
	}
	return fmt.Errorf("%s.%s failed: %s", CredsInterface, method, reason)
}

func systemErrno(params any) string {
	raw, ok := params.(*json.RawMessage)
	if !ok || raw == nil {
		return ""
	}
	var p struct {
		Errno     int    `json:"errno"`
		ErrnoName string `json:"errnoName"`
	}
	if json.Unmarshal(*raw, &p) != nil || p.Errno == 0 {
		return ""
	}
	if p.ErrnoName != "" {
		return fmt.Sprintf(" (%s)", p.ErrnoName)
	}
	return fmt.Sprintf(" (errno %d)", p.Errno)
}
