package auth

import (
	"strings"
	"testing"
)

func TestFormatJSONMasksIdentityProviderTokens(t *testing.T) {
	out, err := formatJSON([]byte(`{"access_token": "at-secret", "id_token": "id-secret", "refresh_token": "rt-secret", "token_type": "Bearer", "expires_in": 300}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, secret := range []string{"at-secret", "id-secret", "rt-secret"} {
		if strings.Contains(out, secret) {
			t.Errorf("%s is in the log output: %s", secret, out)
		}
	}

	if !strings.Contains(out, "Bearer") || !strings.Contains(out, "300") {
		t.Errorf("the other fields should be logged: %s", out)
	}
}

func TestFormatJSONKeepsOpenStackMasking(t *testing.T) {
	out, err := formatJSON([]byte(`{"auth": {"identity": {"methods": ["password"], "password": {"user": {"name": "alice", "password": "pw-secret"}}}}}`))
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(out, "pw-secret") {
		t.Errorf("the password is in the log output: %s", out)
	}

	if !strings.Contains(out, "alice") {
		t.Errorf("the user name should be logged: %s", out)
	}

	// Bodies that are not JSON objects go to Gophercloud's formatter as they
	// are.
	out, err = formatJSON([]byte(`[{"id": "1"}]`))
	if err != nil || !strings.Contains(out, `"id": "1"`) {
		t.Errorf("unexpected output %q, error %v", out, err)
	}
}
