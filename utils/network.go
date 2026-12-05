package utils

import (
	"net"
	"strings"

	"github.com/projectdiscovery/gologger"
)

func Contains(s []string, e string) bool {
	for _, a := range s {
		if a == e {
			return true
		}
	}
	return false
}

func IsIpAddr(ipAddr string) bool {
	addr := net.ParseIP(ipAddr)
	return addr != nil
}

func IsIpNet(ipAddr string) bool {
	addr, _, _ := net.ParseCIDR(ipAddr)
	return addr != nil
}

func IsASN(target string) bool {
	// Check if the target starts with "AS" followed by digits
	if len(target) > 2 && (target[:2] == "AS" || target[:2] == "as") {
		for i := 2; i < len(target); i++ {
			if target[i] < '0' || target[i] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func IdentifyTarget(target string) {
	target = strings.TrimSpace(target)
	switch {
	case target == "":
	case IsASN(target):
		gologger.Warning().Msgf("ASN targets are not supported yet, ignoring %s", target)
	case IsIpNet(target):
		if !Contains(Networks, target) {
			Networks = append(Networks, target)
		}
	case IsIpAddr(target):
		if !Contains(Hosts, target) {
			Hosts = append(Hosts, target)
		}
	default:
		if !Contains(Domains, target) {
			Domains = append(Domains, target)
		}
	}
}
