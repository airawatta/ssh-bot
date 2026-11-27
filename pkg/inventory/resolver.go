package inventory

import (
	"fmt"
	"net"
	"strings"
)

type Resolver struct {
	inventory *Inventory
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}

	copied := *value
	return &copied
}

func cloneInventory(source *Inventory) *Inventory {
	if source == nil {
		return nil
	}

	copied := &Inventory{
		SchemaVersion: source.SchemaVersion,
		Gateways:      make([]Gateway, len(source.Gateways)),
		Devices:       make([]Device, len(source.Devices)),
	}

	for i, gateway := range source.Gateways {
		gateway.Enabled = cloneBool(gateway.Enabled)
		copied.Gateways[i] = gateway
	}

	for i, device := range source.Devices {
		device.Enabled = cloneBool(device.Enabled)
		copied.Devices[i] = device
	}

	return copied
}

func cloneTarget(target DeviceTarget) DeviceTarget {
	target.Device.Enabled = cloneBool(target.Device.Enabled)
	target.Gateway.Enabled = cloneBool(target.Gateway.Enabled)
	return target
}

func NewResolver(inv *Inventory) (*Resolver, error) {
	if err := Validate(inv); err != nil {
		return nil, err
	}

	return &Resolver{
		inventory: cloneInventory(inv),
	}, nil
}

func LoadResolver(projectRoot, inventoryPath string) (*Resolver, error) {
	inv, err := LoadFromProject(projectRoot, inventoryPath)
	if err != nil {
		return nil, err
	}

	return NewResolver(inv)
}

func (r *Resolver) ResolveBySiteID(siteID string) (DeviceTarget, error) {
	if r == nil || r.inventory == nil {
		return DeviceTarget{}, fmt.Errorf("resolver is not initialized")
	}

	siteID = strings.TrimSpace(siteID)
	if siteID == "" {
		return DeviceTarget{}, fmt.Errorf("site_id is required")
	}

	for _, device := range r.inventory.Devices {
		if device.SiteID != siteID {
			continue
		}

		if device.Enabled == nil || !*device.Enabled {
			return DeviceTarget{}, fmt.Errorf("device %q is disabled", siteID)
		}

		for _, gateway := range r.inventory.Gateways {
			if gateway.GatewayID == device.GatewayID {
				if gateway.Enabled == nil || !*gateway.Enabled {
					return DeviceTarget{}, fmt.Errorf(
						"gateway %q is disabled",
						gateway.GatewayID,
					)
				}

				return cloneTarget(DeviceTarget{
					Device:  device,
					Gateway: gateway,
				}), nil
			}
		}

		return DeviceTarget{}, fmt.Errorf(
			"gateway for device %q not found",
			siteID,
		)
	}

	return DeviceTarget{}, fmt.Errorf("site_id %q not found", siteID)
}

func (r *Resolver) ResolveByIP(address string) (DeviceTarget, error) {
	if r == nil || r.inventory == nil {
		return DeviceTarget{}, fmt.Errorf("resolver is not initialized")
	}

	ip := net.ParseIP(strings.TrimSpace(address))
	if ip == nil {
		return DeviceTarget{}, fmt.Errorf("invalid management IP")
	}

	normalized := ip.String()

	for _, device := range r.inventory.Devices {
		registered := net.ParseIP(strings.TrimSpace(device.ManagementIP))
		if registered == nil || registered.String() != normalized {
			continue
		}

		return r.ResolveBySiteID(device.SiteID)
	}

	return DeviceTarget{}, fmt.Errorf(
		"management IP %q is not registered",
		normalized,
	)
}
