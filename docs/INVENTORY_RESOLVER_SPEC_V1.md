# Inventory Resolver Specification V1

## 1. Purpose

Provide a single, validated source of truth for registered NOC
gateways and network devices.

Inventory Resolver does not establish SSH or Telnet connections.

## 2. Inventory source

Default file:
data/inventory/inventory-v1.json

Schema version: 1.0.0

The file contains two collections:
- gateways
- devices

## 3. Gateway fields

- gateway_id: required, unique identifier
- address: required literal IP address
- ssh_port: required integer, 1-65535
- ssh_username: required
- auth_reference: required reference to an external credential source
- known_hosts_file: required path to approved SSH known-hosts data
- enabled: required boolean

Passwords and private keys MUST NOT be stored in inventory.

## 4. Device fields

- site_id: required, unique, case-sensitive identifier
- device_name: required
- management_ip: required literal IP address
- telnet_port: required integer, 1-65535
- vendor: required
- model: required
- firmware: required
- device_type: required
- gateway_id: required reference to an existing gateway
- enabled: required boolean

## 5. Validation rules

- Reject unsupported schema versions.
- Reject malformed JSON.
- Reject unknown JSON fields.
- Reject duplicate SITE_ID values.
- Reject duplicate management IP addresses.
- Reject duplicate gateway IDs.
- Reject invalid IP addresses.
- Reject invalid port values.
- Reject empty required fields.
- Reject leading or trailing whitespace in required string fields.
- Reject leading or trailing whitespace in literal IP address fields.
- Preserve case-sensitive SITE_ID and gateway_id comparisons.
- Reject devices referencing missing or disabled gateways.
- Reject disabled devices during resolution.
- Never resolve an unregistered IP address.
- Inventory loading must fail atomically; partial inventory is forbidden.

## 6. Resolver operations

ResolveBySiteID(siteID)
ResolveByIP(ip)

Both operations return a validated DeviceTarget containing
the device and its associated gateway configuration.

## 7. Security boundaries

- Inventory is not a credential store.
- No arbitrary gateway address is accepted from Telegram input.
- No arbitrary device IP is accepted unless registered.
- Gateway host-key verification is mandatory in the SSH integration.
- Inventory file access must be restricted to trusted administrators.
- Inventory path must remain inside the approved project boundary.
- known_hosts_file must be a project-relative path.
- The resolved known_hosts_file target must remain inside the project boundary and be a regular file.
- The SSH integration must account for filesystem changes between path validation and file opening (TOCTOU).

## 8. Scope of V1

Included:
- JSON loading
- schema validation
- inventory integrity checks
- SITE_ID resolution
- management IP resolution
- unit tests

Excluded:
- SSH connection
- Telnet connection
- Telegram command integration
- credential retrieval implementation
- inventory editing through Telegram