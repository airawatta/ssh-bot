package inventory

type Inventory struct {
	SchemaVersion string    `json:"schema_version"`
	Gateways      []Gateway `json:"gateways"`
	Devices       []Device  `json:"devices"`
}

type Gateway struct {
	GatewayID      string `json:"gateway_id"`
	Address        string `json:"address"`
	SSHPort        int    `json:"ssh_port"`
	SSHUsername    string `json:"ssh_username"`
	AuthReference  string `json:"auth_reference"`
	KnownHostsFile string `json:"known_hosts_file"`
	Enabled        *bool  `json:"enabled"`
}

type Device struct {
	SiteID       string `json:"site_id"`
	DeviceName   string `json:"device_name"`
	ManagementIP string `json:"management_ip"`
	TelnetPort   int    `json:"telnet_port"`
	Vendor       string `json:"vendor"`
	Model        string `json:"model"`
	Firmware     string `json:"firmware"`
	DeviceType   string `json:"device_type"`
	GatewayID    string `json:"gateway_id"`
	Enabled      *bool  `json:"enabled"`
}

type DeviceTarget struct {
	Device  Device
	Gateway Gateway
}
