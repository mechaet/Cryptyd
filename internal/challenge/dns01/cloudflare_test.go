package dns01

import (
	"context"
	"testing"
)

func TestFindZoneWalksLabelsAndListsZones(t *testing.T) {
	mock := NewMockCloudflare("tok", []Zone{{ID: "z1", Name: "example.com"}})
	defer mock.Close()
	c := NewClient("tok", mock.URL())
	zones, err := c.TestConnection(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 1 || zones[0].Name != "example.com" {
		t.Fatalf("zones=%v", zones)
	}
	id, err := c.FindZoneID(context.Background(), "www.api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if id != "z1" {
		t.Fatalf("zone id %s", id)
	}
	if err := c.Present(context.Background(), "*.example.com", "value-a"); err != nil {
		t.Fatal(err)
	}
	if err := c.Present(context.Background(), "example.com", "value-b"); err != nil {
		t.Fatal(err)
	}
	txts, _ := mock.LookupTXT("_acme-challenge.example.com")
	if len(txts) != 2 {
		t.Fatalf("expected two TXT records, got %v", txts)
	}
	if err := c.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mock.RecordCount() != 0 {
		t.Fatal("cleanup left records behind")
	}
}
