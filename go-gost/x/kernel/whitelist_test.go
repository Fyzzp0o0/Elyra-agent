package kernel

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestWhitelistSurvivesStateEncoding(t *testing.T) {
	for _, allow := range [][]string{nil, {}, {"127.0.0.1/32"}} {
		before := Port{InboundID: 1, Port: 443, Network: "tcp", Allow: allow}
		data, err := json.Marshal(before)
		if err != nil {
			t.Fatal(err)
		}
		var after Port
		if err := json.Unmarshal(data, &after); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before.Allow, after.Allow) {
			t.Fatalf("state encoding changed whitelist: before=%#v after=%#v", before.Allow, after.Allow)
		}
	}
}
