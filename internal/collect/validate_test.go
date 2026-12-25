package collect

import (
	"context"
	"errors"
	"strings"
	"testing"

	"provaset/internal/model"
)

// ValidateRequest is the engine-side gate. These cases must keep holding
// whatever the collectors look like.
func TestValidateRequest(t *testing.T) {
	ok := []model.FactRequest{
		{Fact: model.FactListeners},
		{Fact: model.FactUnit, Name: "cups-browsed.service"},
		{Fact: model.FactKV, Path: "/etc/cups/cups-browsed.conf", Format: model.KVSpace},
		{Fact: model.FactFile, Path: "/etc/ssh/sshd_config"},
		{Fact: model.FactSysctl, Key: "kernel.unprivileged_userns_clone"},
		{Fact: model.FactProduct, Name: model.ProductNginx},
	}
	for _, r := range ok {
		if err := ValidateRequest(r); err != nil {
			t.Errorf("%+v rejected: %v", r, err)
		}
	}
	bad := []model.FactRequest{
		{},
		{Fact: "os"},
		{Fact: "exec", Name: "id"},
		{Fact: model.FactUnit, Name: "a; id"},
		{Fact: model.FactUnit, Name: "-h"},
		{Fact: model.FactFile, Path: "/etc/shadow"},
		{Fact: model.FactFile, Path: "/etc/../etc/shadow"},
		{Fact: model.FactFile, Path: "/root/.ssh/id_ed25519"},
		{Fact: model.FactFile, Path: "/etc/ssh/ssh_host_ed25519_key"},
		{Fact: model.FactKV, Path: "/etc/ssl/private/server.key", Format: model.KVSpace},
		{Fact: model.FactSysctl, Key: "../../etc/passwd"},
		{Fact: model.FactProduct, Name: "bash"},
	}
	for _, r := range bad {
		err := ValidateRequest(r)
		if err == nil {
			t.Errorf("%+v accepted", r)
			continue
		}
		if !strings.HasPrefix(err.Error(), "invalid fact request: ") {
			t.Errorf("%+v: error lacks the prefix: %v", r, err)
		}
	}
}

// An invalid request must stop Collect before it touches the transport. A
// nil transport would panic if anything used it.
func TestCollectRejectsInvalidRequestBeforeTouchingTheTarget(t *testing.T) {
	_, err := Collect(context.Background(), nil, []model.FactRequest{
		{Fact: model.FactListeners},
		{Fact: model.FactFile, Path: "/etc/shadow"},
	})
	if err == nil {
		t.Fatal("Collect accepted a request for /etc/shadow")
	}
	if errors.Is(err, model.ErrNotImplemented) {
		t.Fatalf("the invalid request was not caught before collection: %v", err)
	}
	if !strings.Contains(err.Error(), "deny list") {
		t.Errorf("error does not say why: %v", err)
	}
}
