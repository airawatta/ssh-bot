package inventory

import (
	"fmt"
	"net"
	"strings"
)

const SupportedSchemaVersion = "1.0.0"

func required(value, field string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", field)
	}

	if value != strings.TrimSpace(value) {
		return fmt.Errorf("%s must not have leading or trailing whitespace", field)
	}

	return nil
}

func validIP(value, field string) (string, error) {
	if value != strings.TrimSpace(value) {
		return "", fmt.Errorf("%s must not have leading or trailing whitespace", field)
	}

	ip := net.ParseIP(value)
	if ip == nil {
		return "", fmt.Errorf("%s is not a valid IP address", field)
	}

	return ip.String(), nil
}

func validPort(port int, field string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s must be between 1 and 65535", field)
	}
	return nil
}

func Validate(inv *Inventory) error {
	if inv == nil {
		return fmt.Errorf("inventory is nil")
	}

	if inv.SchemaVersion != SupportedSchemaVersion {
		return fmt.Errorf("unsupported schema version %q", inv.SchemaVersion)
	}

	// JSON collections must be present as arrays.
	// Empty arrays are valid; nil slices are not.
	if inv.Gateways == nil {
		return fmt.Errorf("gateways must be present as a JSON array")
	}

	if inv.Devices == nil {
		return fmt.Errorf("devices must be present as a JSON array")
	}

	gateways := make(map[string]Gateway, len(inv.Gateways))

	for i, gateway := range inv.Gateways {
		prefix := fmt.Sprintf("gateways[%d]", i)

		for _, item := range []struct {
			value string
			name  string
		}{
			{gateway.GatewayID, "gateway_id"},
			{gateway.SSHUsername, "ssh_username"},
			{gateway.AuthReference, "auth_reference"},
			{gateway.KnownHostsFile, "known_hosts_file"},
		} {
			if err := required(item.value, prefix+"."+item.name); err != nil {
				return err
			}
		}

		if _, exists := gateways[gateway.GatewayID]; exists {
			return fmt.Errorf("duplicate gateway_id %q", gateway.GatewayID)
		}

		if _, err := validIP(gateway.Address, prefix+".address"); err != nil {
			return err
		}

		if err := validPort(gateway.SSHPort, prefix+".ssh_port"); err != nil {
			return err
		}

		if gateway.Enabled == nil {
			return fmt.Errorf("%s.enabled is required", prefix)
		}

		gateways[gateway.GatewayID] = gateway
	}

	siteIDs := make(map[string]bool, len(inv.Devices))
	managementIPs := make(map[string]bool, len(inv.Devices))

	for i, device := range inv.Devices {
		prefix := fmt.Sprintf("devices[%d]", i)

		for _, item := range []struct {
			value string
			name  string
		}{
			{device.SiteID, "site_id"},
			{device.DeviceName, "device_name"},
			{device.Vendor, "vendor"},
			{device.Model, "model"},
			{device.Firmware, "firmware"},
			{device.DeviceType, "device_type"},
			{device.GatewayID, "gateway_id"},
		} {
			if err := required(item.value, prefix+"."+item.name); err != nil {
				return err
			}
		}

		if device.Enabled == nil {
			return fmt.Errorf("%s.enabled is required", prefix)
		}

		if siteIDs[device.SiteID] {
			return fmt.Errorf("duplicate site_id %q", device.SiteID)
		}
		siteIDs[device.SiteID] = true

		ip, err := validIP(device.ManagementIP, prefix+".management_ip")
		if err != nil {
			return err
		}

		if managementIPs[ip] {
			return fmt.Errorf("duplicate management_ip %q", ip)
		}
		managementIPs[ip] = true

		if err := validPort(device.TelnetPort, prefix+".telnet_port"); err != nil {
			return err
		}

		gateway, exists := gateways[device.GatewayID]
		if !exists {
			return fmt.Errorf(
				"device %q references unknown gateway %q",
				device.SiteID,
				device.GatewayID,
			)
		}

		if !*gateway.Enabled {
			return fmt.Errorf(
				"device %q references disabled gateway %q",
				device.SiteID,
				device.GatewayID,
			)
		}
	}

	return nil
}
