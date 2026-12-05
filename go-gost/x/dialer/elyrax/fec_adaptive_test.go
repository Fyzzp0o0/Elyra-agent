package elyrax

import (
	"testing"

	xmetadata "github.com/go-gost/x/metadata"
)

func TestFECAdaptiveDecision(t *testing.T) {
	d := NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"elyrax.route":  "r",
		"kcp":           true,
		"elyrax.fec":    "adaptive",
	})); err != nil {
		t.Fatal(err)
	}
	dd := d.(*elyraxDialer)
	if dd.fecEnabledForDial() {
		t.Fatal("initial dial must be FEC-off")
	}
	dd.lastLoss.Store(true)
	if !dd.fecEnabledForDial() {
		t.Fatal("after loss memory, dial must enable FEC")
	}
	dd.lastLoss.Store(false)
	if dd.fecEnabledForDial() {
		t.Fatal("after recovery memory, dial must disable FEC")
	}
}

func TestFECStaticOn(t *testing.T) {
	d := NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"elyrax.route":  "r",
		"kcp":           true,
		"elyrax.fec":    "on",
	})); err != nil {
		t.Fatal(err)
	}
	if !d.(*elyraxDialer).fecEnabledForDial() {
		t.Fatal("fec=on must always enable FEC")
	}
}
