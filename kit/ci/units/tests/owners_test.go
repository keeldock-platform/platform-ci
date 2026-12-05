package catalog_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keeldock-platform/ci-kit/internal/catalog"
	"github.com/keeldock-platform/ci-kit/internal/planner"
	"github.com/keeldock-platform/ci-kit/internal/protocol"
	"github.com/keeldock-platform/ci-kit/schemas"
)

func l0Fixture(t *testing.T, name string) []byte {
	t.Helper()
	root := os.Getenv("CI_UNIT_FIXTURES")
	if root == "" {
		t.Fatal("fixture directory required")
	}
	data, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatal("fixture unavailable")
	}
	return data
}

func l0Decode(t *testing.T, data []byte) catalog.Unit {
	t.Helper()
	unit, err := catalog.Decode(data)
	if err != nil || catalog.Validate([]catalog.Unit{unit}) != nil {
		t.Fatal("valid descriptor refused")
	}
	return unit
}

func TestL0DescriptorIdentityAndPlatforms(t *testing.T) {
	unit := l0Decode(t, l0Fixture(t, "descriptor.json"))
	if catalog.Validate([]catalog.Unit{unit, unit}) == nil {
		t.Fatal("duplicate IDs accepted")
	}
	entries, err := catalog.Entries([]catalog.Unit{unit})
	if err != nil || len(entries) != 1 || entries[0].Platform != "linux-debian" {
		t.Fatal("portable unit expanded to unrelated platforms")
	}
}

func TestL0PlanUsesExistingOwnerEntries(t *testing.T) {
	unit := l0Decode(t, l0Fixture(t, "descriptor.json"))
	entries, err := catalog.Entries([]catalog.Unit{unit})
	var plan planner.Result
	if err != nil || json.Unmarshal(l0Fixture(t, "plan.json"), &plan) != nil {
		t.Fatal("plan fixture invalid")
	}
	if len(entries) != 1 || len(plan.Selected) != 1 || len(plan.Packs) != 1 {
		t.Fatal("unexpected plan cardinality")
	}
	if plan.Selected[0].ID != entries[0].ID || plan.Packs[0].Platform != entries[0].Platform {
		t.Fatal("plan does not match descriptor expansion")
	}
	if len(plan.Packs[0].Units) != 1 || plan.Packs[0].Units[0].ID != entries[0].ID {
		t.Fatal("plan pack lost unit identity")
	}
}

func TestL0DescriptorRefusals(t *testing.T) {
	data := string(l0Fixture(t, "descriptor.json"))
	cases := []struct{ name, from, to string }{
		{"old-version", `"schema": 1`, `"schema": 0`},
		{"future-version", `"schema": 1`, `"schema": 2`},
		{"parent-root", `"sample/**"`, `"../sample/**"`},
		{"absolute-root", `"sample/**"`, `"/sample/**"`},
		{"drive-root", `"sample/**"`, `"C:/sample/**"`},
		{"cwd-escape", `"cwd": "sample"`, `"cwd": "../sample"`},
		{"unknown-platform", `"linux-debian"`, `"unknown-os"`},
		{"placeholder", `"node", "test.mjs"`, `"node", "<test-script>"`},
		{"missing-command", `"commands":`, `"missing_commands":`},
		{"runner", `"schema": 1`, `"runner": "large", "schema": 1`},
		{"action", `"schema": 1`, `"uses": "example/action", "schema": 1`},
		{"secret", `"schema": 1`, `"secrets": ["example"], "schema": 1`},
		{"permission", `"schema": 1`, `"permissions": "write", "schema": 1`},
		{"shell", `"node", "test.mjs"`, `"sh", "-c", "echo sample"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(data, tc.from) {
				t.Fatal("refusal fixture did not mutate input")
			}
			changed := strings.Replace(data, tc.from, tc.to, 1)
			if _, err := catalog.Decode([]byte(changed)); err == nil {
				t.Fatal("unsafe descriptor accepted")
			}
		})
	}
}

func TestL0FlatLegacyShapeRefused(t *testing.T) {
	var value map[string]any
	if json.Unmarshal(l0Fixture(t, "descriptor.json"), &value) != nil {
		t.Fatal("fixture invalid")
	}
	checks := value["checks"].(map[string]any)
	value["commands"] = checks["unit"].(map[string]any)["commands"]
	delete(value, "checks")
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal("fixture encoding failed")
	}
	if _, err := catalog.Decode(data); err == nil {
		t.Fatal("legacy flat shape silently accepted")
	}
}

func TestL0MissingPlatformCommandRefused(t *testing.T) {
	unit := l0Decode(t, l0Fixture(t, "descriptor.json"))
	check := unit.Checks["unit"]
	check.Commands = map[string][]catalog.Command{
		"windows-x64": {{Cwd: "sample", Argv: []string{"node", "test.mjs"}}},
	}
	unit.Checks["unit"] = check
	if catalog.Validate([]catalog.Unit{unit}) == nil {
		t.Fatal("missing applicable platform command accepted")
	}
}

func TestL0ResultProtocolCompatibility(t *testing.T) {
	data := l0Fixture(t, "result.json")
	var value map[string]any
	var result protocol.Result
	if json.Unmarshal(data, &value) != nil || json.Unmarshal(data, &result) != nil {
		t.Fatal("result fixture invalid")
	}
	if schemas.Validate("urn:keeldock:kd-ci:result:1", value) != nil {
		t.Fatal("current result schema refused")
	}
	if result.ValidateSemantics() != nil || result.AdmissionEligible {
		t.Fatal("feedback result must not admit")
	}
	for _, version := range []int{0, 2} {
		value["schema_version"] = version
		if schemas.Validate("urn:keeldock:kd-ci:result:1", value) == nil {
			t.Fatal("unsupported result schema accepted")
		}
	}
	result.AdmissionEligible = true
	if result.ValidateSemantics() == nil {
		t.Fatal("incomplete feedback admitted")
	}
}

func TestL0PrivateFailureNotReflected(t *testing.T) {
	result := protocol.New("list", "synthetic", true)
	result.Fail(2, "configuration")
	data, err := result.Bytes()
	if err != nil || strings.Contains(string(data), "sample/**") {
		t.Fatal("private descriptor reflected")
	}
	if result.Error == nil || result.Error.Message != protocol.Message("configuration") {
		t.Fatal("nonconstant diagnostic")
	}
}
