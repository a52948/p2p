//go:build windows

package main

import (
	"fmt"
	"net"
	"os/exec"
)

func configureInterface(ifname, virtualIP string, prefixLen, mtu int) error {
	maskBytes := net.CIDRMask(prefixLen, 32)
	mask := fmt.Sprintf("%d.%d.%d.%d", maskBytes[0], maskBytes[1], maskBytes[2], maskBytes[3])
	if out, err := exec.Command("netsh", "interface", "ip", "set", "address",
		"name="+ifname, "static", virtualIP, mask).CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set address %s %s/%d: %v (%s)", ifname, virtualIP, prefixLen, err, string(out))
	}
	_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface",
		ifname, fmt.Sprintf("mtu=%d", mtu), "store=active").Run()
	return nil
}
