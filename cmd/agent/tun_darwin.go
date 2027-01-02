//go:build darwin

package main

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

func configureInterface(ifname, virtualIP string, prefixLen, mtu int) error {
	ip := net.ParseIP(virtualIP).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 address: %s", virtualIP)
	}
	mask := net.CIDRMask(prefixLen, 32)
	netmask := net.IP(mask).String()
	network := fmt.Sprintf("%s/%d", ip.Mask(mask).String(), prefixLen)

	if out, err := exec.Command("ifconfig", ifname, "inet", virtualIP, virtualIP, "netmask", netmask, "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ifconfig %s %s: %v (%s)", ifname, virtualIP, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("route", "-n", "add", "-net", network, "-interface", ifname).CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(strings.ToLower(msg), "file exists") {
			return fmt.Errorf("route add %s dev %s: %v (%s)", network, ifname, err, msg)
		}
		_, _ = exec.Command("route", "-n", "change", "-net", network, "-interface", ifname).CombinedOutput()
	}
	return nil
}
