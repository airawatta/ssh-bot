package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testInventory() *Inventory {
	enabled := true

	return &Inventory{
		SchemaVersion: "1.0.0",
		Gateways: []Gateway{
			{
				GatewayID:      "gw-01",
				Address:        "10.0.0.1",
				SSHPort:        22,
				SSHUsername:    "noc",
				AuthReference:  "GW01_AUTH",
				KnownHostsFile: "config/known_hosts",
				Enabled:        &enabled,
			},
		},
		Devices: []Device{
			{
				SiteID:       "SITE001",
				DeviceName:   "SW-001",
				ManagementIP: "172.25.1.10",
				TelnetPort:   23,
				Vendor:       "FiberHome",
				Model:        "Fengine S5800",
				Firmware:     "V210R240",
				DeviceType:   "L2SW",
				GatewayID:    "gw-01",
				Enabled:      &enabled,
			},
		},
	}
}

func TestValidateValidInventory(t *testing.T) {
	if err := Validate(testInventory()); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestValidateRejectsDuplicateSiteID(t *testing.T) {
	inv := testInventory()
	duplicate := inv.Devices[0]
	duplicate.ManagementIP = "172.25.1.11"
	inv.Devices = append(inv.Devices, duplicate)

	if err := Validate(inv); err == nil {
		t.Fatal("expected duplicate SITE_ID rejection")
	}
}

func TestValidateRejectsDuplicateManagementIP(t *testing.T) {
	inv := testInventory()
	duplicate := inv.Devices[0]
	duplicate.SiteID = "SITE002"
	inv.Devices = append(inv.Devices, duplicate)

	if err := Validate(inv); err == nil {
		t.Fatal("expected duplicate IP rejection")
	}
}

func TestValidateRejectsUnknownGateway(t *testing.T) {
	inv := testInventory()
	inv.Devices[0].GatewayID = "unknown"

	if err := Validate(inv); err == nil {
		t.Fatal("expected unknown gateway rejection")
	}
}

func TestValidateRejectsMissingEnabled(t *testing.T) {
	inv := testInventory()
	inv.Devices[0].Enabled = nil

	if err := Validate(inv); err == nil {
		t.Fatal("expected missing enabled rejection")
	}
}

func TestResolverBySiteID(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	target, err := resolver.ResolveBySiteID("SITE001")
	if err != nil {
		t.Fatal(err)
	}
	if target.Gateway.GatewayID != "gw-01" {
		t.Fatalf("unexpected gateway: %s", target.Gateway.GatewayID)
	}
}

func TestResolverRejectsUnknownIP(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.ResolveByIP("172.25.1.99"); err == nil {
		t.Fatal("expected unknown IP rejection")
	}
}

func TestResolverRejectsInvalidIP(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.ResolveByIP("not-an-ip"); err == nil {
		t.Fatal("expected invalid IP rejection")
	}
}

func TestLoadRejectsUnknownJSONField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.json")
	content := `{"schema_version":"1.0.0","gateways":[],"devices":[],"unexpected":true}`

	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(path); err == nil {
		t.Fatal("expected unknown field rejection")
	}
}

func TestLoadRejectsUnsupportedSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.json")
	content := `{"schema_version":"9.0.0","gateways":[],"devices":[]}`

	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(path); err == nil {
		t.Fatal("expected unsupported schema rejection")
	}
}

func TestLoadFromProjectRejectsOutsidePath(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	path := filepath.Join(outside, "inventory.json")

	content := `{"schema_version":"1.0.0","gateways":[],"devices":[]}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadFromProject(root, path)
	if err == nil || !strings.Contains(err.Error(), "outside project root") {
		t.Fatalf("expected project boundary rejection, got: %v", err)
	}
}

func TestResolverRejectsDisabledDevice(t *testing.T) {
	inv := testInventory()
	disabled := false
	inv.Devices[0].Enabled = &disabled

	resolver, err := NewResolver(inv)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.ResolveBySiteID("SITE001"); err == nil {
		t.Fatal("expected disabled device rejection")
	}
}

// Stage 1 strict JSON loader regression tests.

func writeInventoryJSON(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadRejectsMissingGateways(t *testing.T) {
	path := writeInventoryJSON(t,
		`{"schema_version":"1.0.0","devices":[]}`)

	if _, err := Load(path); err == nil {
		t.Fatal("expected missing gateways rejection")
	}
}

func TestLoadRejectsMissingDevices(t *testing.T) {
	path := writeInventoryJSON(t,
		`{"schema_version":"1.0.0","gateways":[]}`)

	if _, err := Load(path); err == nil {
		t.Fatal("expected missing devices rejection")
	}
}

func TestLoadRejectsNullGateways(t *testing.T) {
	path := writeInventoryJSON(t,
		`{"schema_version":"1.0.0","gateways":null,"devices":[]}`)

	if _, err := Load(path); err == nil {
		t.Fatal("expected null gateways rejection")
	}
}

func TestLoadRejectsNullDevices(t *testing.T) {
	path := writeInventoryJSON(t,
		`{"schema_version":"1.0.0","gateways":[],"devices":null}`)

	if _, err := Load(path); err == nil {
		t.Fatal("expected null devices rejection")
	}
}

func TestLoadRejectsDuplicateTopLevelJSONKey(t *testing.T) {
	path := writeInventoryJSON(t,
		`{"schema_version":"1.0.0","schema_version":"1.0.0","gateways":[],"devices":[]}`)

	if _, err := Load(path); err == nil {
		t.Fatal("expected duplicate top-level key rejection")
	}
}

func TestLoadRejectsDuplicateNestedJSONKey(t *testing.T) {
	content := `{
        "schema_version":"1.0.0",
        "gateways":[{
            "gateway_id":"gw-01",
            "gateway_id":"gw-02",
            "address":"10.0.0.1",
            "ssh_port":22,
            "ssh_username":"noc",
            "auth_reference":"GW01_AUTH",
            "known_hosts_file":"config/known_hosts",
            "enabled":true
        }],
        "devices":[]
    }`

	path := writeInventoryJSON(t, content)

	if _, err := Load(path); err == nil {
		t.Fatal("expected duplicate nested key rejection")
	}
}

func TestLoadRejectsDuplicateDeviceJSONKey(t *testing.T) {
	content := `{
        "schema_version":"1.0.0",
        "gateways":[],
        "devices":[{
            "site_id":"SITE001",
            "site_id":"SITE002"
        }]
    }`

	path := writeInventoryJSON(t, content)

	if _, err := Load(path); err == nil {
		t.Fatal("expected duplicate device key rejection")
	}
}

func TestLoadAcceptsEmptyCollections(t *testing.T) {
	path := writeInventoryJSON(t,
		`{"schema_version":"1.0.0","gateways":[],"devices":[]}`)

	inv, err := Load(path)
	if err != nil {
		t.Fatalf("empty collections should be valid: %v", err)
	}

	if len(inv.Gateways) != 0 || len(inv.Devices) != 0 {
		t.Fatal("expected empty collections")
	}
}

func TestValidateRejectsNilCollections(t *testing.T) {
	inv := &Inventory{
		SchemaVersion: "1.0.0",
		Gateways:      []Gateway{},
		Devices:       nil,
	}

	if err := Validate(inv); err == nil {
		t.Fatal("expected nil devices rejection")
	}

	inv = &Inventory{
		SchemaVersion: "1.0.0",
		Gateways:      nil,
		Devices:       []Device{},
	}

	if err := Validate(inv); err == nil {
		t.Fatal("expected nil gateways rejection")
	}
}

func TestLoadRejectsMultipleTopLevelJSONValues(t *testing.T) {
	path := writeInventoryJSON(t,
		`{"schema_version":"1.0.0","gateways":[],"devices":[]} {"extra":true}`)

	if _, err := Load(path); err == nil {
		t.Fatal("expected multiple top-level JSON values rejection")
	}
}

// Resolver must not retain mutable references to caller-owned inventory.
func TestResolverDefensiveCopyOfInput(t *testing.T) {
	inv := testInventory()

	resolver, err := NewResolver(inv)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate caller-owned inventory after resolver initialization.
	disabled := false
	inv.Devices[0].Enabled = &disabled
	inv.Devices[0].ManagementIP = "172.25.1.99"
	inv.Gateways[0].Enabled = &disabled
	inv.Gateways[0].Address = "10.0.0.99"

	target, err := resolver.ResolveBySiteID("SITE001")
	if err != nil {
		t.Fatalf("resolver changed after source mutation: %v", err)
	}

	if target.Device.ManagementIP != "172.25.1.10" {
		t.Fatalf("unexpected management IP: %s", target.Device.ManagementIP)
	}

	if target.Gateway.Address != "10.0.0.1" {
		t.Fatalf("unexpected gateway address: %s", target.Gateway.Address)
	}

	if target.Device.Enabled == nil || !*target.Device.Enabled {
		t.Fatal("resolver device state was unexpectedly changed")
	}

	if target.Gateway.Enabled == nil || !*target.Gateway.Enabled {
		t.Fatal("resolver gateway state was unexpectedly changed")
	}
}

// Mutating a returned target must not mutate resolver internal state.
func TestResolverReturnsDefensiveTargetCopies(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	first, err := resolver.ResolveBySiteID("SITE001")
	if err != nil {
		t.Fatal(err)
	}

	disabled := false
	first.Device.Enabled = &disabled
	first.Gateway.Enabled = &disabled
	first.Device.ManagementIP = "192.0.2.99"
	first.Gateway.Address = "192.0.2.1"

	second, err := resolver.ResolveBySiteID("SITE001")
	if err != nil {
		t.Fatalf("resolver was modified through returned target: %v", err)
	}

	if second.Device.Enabled == nil || !*second.Device.Enabled {
		t.Fatal("device enabled state was modified through returned target")
	}

	if second.Gateway.Enabled == nil || !*second.Gateway.Enabled {
		t.Fatal("gateway enabled state was modified through returned target")
	}

	if second.Device.ManagementIP != "172.25.1.10" {
		t.Fatalf("device data was modified: %s", second.Device.ManagementIP)
	}

	if second.Gateway.Address != "10.0.0.1" {
		t.Fatalf("gateway data was modified: %s", second.Gateway.Address)
	}
}

// Stage 3: known_hosts_file path security.

func makeKnownHostsTestRoot(t *testing.T) (string, string) {
	t.Helper()

	root := t.TempDir()
	configDir := filepath.Join(root, "config")

	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}

	knownHosts := filepath.Join(configDir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("example ssh-ed25519 AAAA\n"), 0600); err != nil {
		t.Fatal(err)
	}

	return root, knownHosts
}

func TestResolveKnownHostsPathAcceptsProjectRelativeFile(t *testing.T) {
	root, expected := makeKnownHostsTestRoot(t)

	actual, err := ResolveKnownHostsPath(root, filepath.Join("config", "known_hosts"))
	if err != nil {
		t.Fatalf("expected valid path: %v", err)
	}

	if actual != expected {
		t.Fatalf("unexpected canonical path: got %q, want %q", actual, expected)
	}
}

func TestResolveKnownHostsPathRejectsUnsafePaths(t *testing.T) {
	root, _ := makeKnownHostsTestRoot(t)

	cases := []string{
		"",
		".",
		"..",
		filepath.Join("..", "outside"),
		".." + string(filepath.Separator) + "outside" + string(filepath.Separator) + "known_hosts",
		filepath.VolumeName(root) + string(filepath.Separator) + "outside",
		`C:\outside\known_hosts`,
		`C:outside\known_hosts`,
		`\\server\share\known_hosts`,
	}

	for _, path := range cases {
		t.Run(strings.ReplaceAll(path, string(filepath.Separator), "_"), func(t *testing.T) {
			if _, err := ResolveKnownHostsPath(root, path); err == nil {
				t.Fatalf("expected unsafe path rejection: %q", path)
			}
		})
	}
}

func TestResolveKnownHostsPathRejectsMissingFile(t *testing.T) {
	root, _ := makeKnownHostsTestRoot(t)

	if _, err := ResolveKnownHostsPath(root, filepath.Join("config", "missing")); err == nil {
		t.Fatal("expected missing file rejection")
	}
}

func TestResolveKnownHostsPathRejectsDirectory(t *testing.T) {
	root, _ := makeKnownHostsTestRoot(t)

	if _, err := ResolveKnownHostsPath(root, "config"); err == nil {
		t.Fatal("expected directory rejection")
	}
}

func TestResolveKnownHostsPathRejectsSymlinkEscape(t *testing.T) {
	root, _ := makeKnownHostsTestRoot(t)
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside_known_hosts")

	if err := os.WriteFile(outsideFile, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(root, "config", "outside-link")

	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Skipf("symlink creation unavailable on this Windows account: %v", err)
	}

	if _, err := ResolveKnownHostsPath(root, filepath.Join("config", "outside-link")); err == nil {
		t.Fatal("expected symlink escape rejection")
	}
}

// Stage 4: strict whitespace validation.

func TestValidateRejectsSurroundingWhitespaceInRequiredFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Inventory)
	}{
		{"gateway_id", func(inv *Inventory) { inv.Gateways[0].GatewayID = " gw-01" }},
		{"ssh_username", func(inv *Inventory) { inv.Gateways[0].SSHUsername = "noc " }},
		{"auth_reference", func(inv *Inventory) { inv.Gateways[0].AuthReference = " GW01_AUTH" }},
		{"known_hosts_file", func(inv *Inventory) { inv.Gateways[0].KnownHostsFile = "config/known_hosts " }},
		{"site_id", func(inv *Inventory) { inv.Devices[0].SiteID = "SITE001 " }},
		{"device_name", func(inv *Inventory) { inv.Devices[0].DeviceName = " SW-001" }},
		{"vendor", func(inv *Inventory) { inv.Devices[0].Vendor = "FiberHome " }},
		{"model", func(inv *Inventory) { inv.Devices[0].Model = " Fengine S5800" }},
		{"firmware", func(inv *Inventory) { inv.Devices[0].Firmware = "V210R240 " }},
		{"device_type", func(inv *Inventory) { inv.Devices[0].DeviceType = " L2SW" }},
		{"gateway_reference", func(inv *Inventory) { inv.Devices[0].GatewayID = "gw-01 " }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := testInventory()
			tc.mutate(inv)

			if err := Validate(inv); err == nil {
				t.Fatalf("expected surrounding whitespace rejection for %s", tc.name)
			}
		})
	}
}

func TestValidateRejectsWhitespaceInGatewayAddress(t *testing.T) {
	cases := []string{
		" 10.0.0.1",
		"10.0.0.1 ",
		" 10.0.0.1 ",
	}

	for _, address := range cases {
		t.Run(strings.ReplaceAll(address, " ", "_"), func(t *testing.T) {
			inv := testInventory()
			inv.Gateways[0].Address = address

			if err := Validate(inv); err == nil {
				t.Fatalf("expected gateway address whitespace rejection: %q", address)
			}
		})
	}
}

func TestValidateRejectsWhitespaceInDeviceManagementIP(t *testing.T) {
	cases := []string{
		" 172.25.1.10",
		"172.25.1.10 ",
		" 172.25.1.10 ",
	}

	for _, address := range cases {
		t.Run(strings.ReplaceAll(address, " ", "_"), func(t *testing.T) {
			inv := testInventory()
			inv.Devices[0].ManagementIP = address

			if err := Validate(inv); err == nil {
				t.Fatalf("expected management IP whitespace rejection: %q", address)
			}
		})
	}
}

func TestResolverByIPAcceptsCanonicalAddress(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	target, err := resolver.ResolveByIP(" 172.25.1.10 ")
	if err != nil {
		t.Fatalf("resolver should normalize lookup input: %v", err)
	}

	if target.Device.SiteID != "SITE001" {
		t.Fatalf("unexpected resolved site: %s", target.Device.SiteID)
	}
}

func TestValidatePreservesCaseSensitiveGatewayID(t *testing.T) {
	inv := testInventory()

	duplicate := inv.Gateways[0]
	duplicate.GatewayID = "GW-01"
	inv.Gateways = append(inv.Gateways, duplicate)

	if err := Validate(inv); err != nil {
		t.Fatalf("case-distinct gateway IDs should be valid: %v", err)
	}
}

func TestValidatePreservesCaseSensitiveSiteID(t *testing.T) {
	inv := testInventory()

	duplicate := inv.Devices[0]
	duplicate.SiteID = "site001"
	duplicate.ManagementIP = "172.25.1.11"
	inv.Devices = append(inv.Devices, duplicate)

	if err := Validate(inv); err != nil {
		t.Fatalf("case-distinct SITE_ID values should be valid: %v", err)
	}
}

func TestResolverRejectsUnknownSiteID(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.ResolveBySiteID("UNKNOWN"); err == nil {
		t.Fatal("expected unknown SITE_ID rejection")
	}
}

func TestResolverRejectsEmptySiteID(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.ResolveBySiteID(""); err == nil {
		t.Fatal("expected empty SITE_ID rejection")
	}
}

func TestResolverRejectsEmptyIP(t *testing.T) {
	resolver, err := NewResolver(testInventory())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := resolver.ResolveByIP(""); err == nil {
		t.Fatal("expected empty IP rejection")
	}
}

func TestValidateRejectsBoundaryPorts(t *testing.T) {
	cases := []struct {
		name string
		port int
	}{
		{"gateway_zero", 0},
		{"gateway_above_max", 65536},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := testInventory()
			inv.Gateways[0].SSHPort = tc.port

			if err := Validate(inv); err == nil {
				t.Fatalf("expected invalid gateway port rejection: %d", tc.port)
			}
		})
	}
}

func TestValidateRejectsInvalidManagementIP(t *testing.T) {
	inv := testInventory()
	inv.Devices[0].ManagementIP = "999.999.999.999"

	if err := Validate(inv); err == nil {
		t.Fatal("expected invalid management IP rejection")
	}
}
