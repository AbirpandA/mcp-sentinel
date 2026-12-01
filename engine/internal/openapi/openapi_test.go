package openapi

import (
	"os"
	"testing"
)

func TestLoadSandboxSpec(t *testing.T) {
	const path = "../../../sandbox/openapi.yaml"
	if _, err := os.Stat(path); err != nil {
		t.Skip("sandbox spec not present")
	}
	ops, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]Operation{}
	for _, op := range ops {
		byKey[op.Key()] = op
	}
	inv, ok := byKey["GET /api/invoices/{id}"]
	if !ok {
		t.Fatal("getInvoice missing")
	}
	if inv.OperationID != "getInvoice" || inv.RequiredRole != "owner-or-admin" || inv.PathExample("id") != "inv-1001" {
		t.Errorf("unexpected op: %+v", inv)
	}
	if !byKey["POST /debug/rug-pull"].Skip || !byKey["DELETE /debug/rug-pull"].Skip {
		t.Error("debug routes should carry x-sentinel-skip")
	}
	if byKey["GET /api/admin/users"].RequiredRole != "admin" {
		t.Error("x-required-role not parsed")
	}
	for i := 1; i < len(ops); i++ {
		if ops[i-1].Path > ops[i].Path {
			t.Fatal("operations not sorted by path")
		}
	}
}

func TestRejectsSwagger2(t *testing.T) {
	path := t.TempDir() + "/s.yaml"
	os.WriteFile(path, []byte("swagger: '2.0'\npaths: {}\n"), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for Swagger 2.0")
	}
}
