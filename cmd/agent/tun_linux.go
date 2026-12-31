//go:build linux

package main

import (
	"fmt"
	"os/exec"
)

func configureInterface(ifname, virtualIP string, prefixLen, mtu int) error {
	cidr := fmt.Sprintf("%s/%d", virtualIP, prefixLen)
	if out, err := exec.Command("ip", "addr", "replace", cidr, "dev", ifname).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr replace %s dev %s: %v (%s)", cidr, ifname, err, string(out))
	}
	if out, err := exec.Command("ip", "link", "set", "dev", ifname, "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up %s: %v (%s)", ifname, err, string(out))
	}
	return nil
}
