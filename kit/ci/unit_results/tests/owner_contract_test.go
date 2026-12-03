package protocol_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/keeldock-platform/ci-kit/internal/protocol"
	"github.com/keeldock-platform/ci-kit/schemas"
)

func TestUnitResultsCanonicalProtocol(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("CI_UNIT_RESULTS"))
	if err != nil {
		t.Fatal("result fixtures unavailable")
	}
	var records []json.RawMessage
	if json.Unmarshal(data, &records) != nil || len(records) != 18 {
		t.Fatal("result fixtures incomplete")
	}
	for _, raw := range records {
		var value any
		var result protocol.Result
		if json.Unmarshal(raw, &value) != nil || json.Unmarshal(raw, &result) != nil {
			t.Fatal("result fixture invalid")
		}
		if schemas.Validate("urn:keeldock:kd-ci:result:1", value) != nil {
			t.Fatal("result fixture disagrees with canonical schema")
		}
		if result.ValidateSemantics() != nil {
			t.Fatal("result fixture disagrees with canonical semantics")
		}
	}
}
