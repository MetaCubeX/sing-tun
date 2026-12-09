//go:build linux

package tun

import (
	"net/netip"
	"os/exec"
	"runtime"
	"strings"

	E "github.com/metacubex/sing/common/exceptions"
	F "github.com/metacubex/sing/common/format"
)

func (r *autoRedirect) setupIPTables() error {
	if r.logger != nil && r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
		for _, rule := range r.tunOptions.DNSHijack {
			if rule.Network == "tcp" {
				r.logger.Warn("iptables auto-redirect cannot intercept TCP DNS; queries entering TUN are still handled")
				break
			}
		}
	}
	if r.enableIPv4 {
		err := r.setupIPTablesForFamily(r.iptablesPath)
		if err != nil {
			return err
		}
	}
	if r.enableIPv6 {
		err := r.setupIPTablesForFamily(r.ip6tablesPath)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *autoRedirect) setupIPTablesForFamily(iptablesPath string) error {
	tableNameInput := r.tableName + "-input"
	tableNameForward := r.tableName + "-forward"
	tableNameOutput := r.tableName + "-output"
	tableNamePreRouteing := r.tableName + "-prerouting"
	redirectPort := r.redirectPort()
	serviceChain := r.tableName + "-service-dns"
	serviceDNS := runtime.GOOS == "linux" && (r.tunOptions.AutoRoute || r.serviceDNSAddresses != nil || r.serviceDNSDestinations != nil)
	// OUTPUT
	err := r.runShell(iptablesPath, "-t nat -N", tableNameOutput)
	if err != nil {
		return err
	}
	outputEntry := tableNameOutput
	if serviceDNS {
		for _, chain := range []string{serviceChain, r.tableName + "-dns-output"} {
			if err = r.runShell(iptablesPath, "-t nat -N", chain); err != nil {
				return err
			}
		}
		if err = r.syncIPTablesServiceDNS(iptablesPath); err != nil {
			return err
		}
		outputEntry = r.tableName + "-dns-output"
	}
	if r.tunOptions.AutoRoute {
		if err = r.runShell(iptablesPath, "-t nat -A", tableNameOutput, "-m conntrack --ctstate DNAT -j RETURN"); err != nil {
			return err
		}
	}
	err = r.runShell(iptablesPath, "-t nat -A", tableNameOutput,
		"-p tcp -o", r.tunOptions.Name,
		"-j REDIRECT --to-ports", redirectPort)
	if err != nil {
		return err
	}
	outputOperation := "-I"
	if r.tunOptions.AutoRoute {
		outputOperation = "-A"
	}
	err = r.runShell(iptablesPath, "-t nat", outputOperation, "OUTPUT -j", outputEntry)
	if err != nil {
		return err
	}
	if runtime.GOOS == "android" {
		return nil
	}
	// INPUT
	err = r.runShell(iptablesPath, "-N", tableNameInput)
	if err != nil {
		return err
	}
	err = r.runShell(iptablesPath, "-A", tableNameInput,
		"-i", r.tunOptions.Name, "-j", "ACCEPT")
	if err != nil {
		return err
	}
	err = r.runShell(iptablesPath, "-A", tableNameInput,
		"-o", r.tunOptions.Name, "-j", "ACCEPT")
	if err != nil {
		return err
	}
	err = r.runShell(iptablesPath, "-I INPUT -j", tableNameInput)
	if err != nil {
		return err
	}
	// FORWARD
	err = r.runShell(iptablesPath, "-N", tableNameForward)
	if err != nil {
		return err
	}
	err = r.runShell(iptablesPath, "-A", tableNameForward,
		"-i", r.tunOptions.Name, "-j", "ACCEPT")
	if err != nil {
		return err
	}
	err = r.runShell(iptablesPath, "-A", tableNameForward,
		"-o", r.tunOptions.Name, "-j", "ACCEPT")
	if err != nil {
		return err
	}
	err = r.runShell(iptablesPath, "-I FORWARD -j", tableNameForward)
	if err != nil {
		return err
	}
	// PREROUTING
	err = r.runShell(iptablesPath, "-t nat -N", tableNamePreRouteing)
	if err != nil {
		return err
	}
	if serviceDNS {
		if err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing, "-j", serviceChain); err != nil {
			return err
		}
	}
	if r.tunOptions.AutoRoute {
		err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing,
			"-m conntrack --ctstate DNAT -j RETURN")
		if err != nil {
			return err
		}
	}
	var (
		routeAddress        []netip.Prefix
		routeExcludeAddress []netip.Prefix
	)
	if iptablesPath == r.iptablesPath {
		routeAddress = r.tunOptions.Inet4RouteAddress
		routeExcludeAddress = r.tunOptions.Inet4RouteExcludeAddress
	} else {
		routeAddress = r.tunOptions.Inet6RouteAddress
		routeExcludeAddress = r.tunOptions.Inet6RouteExcludeAddress
	}
	if len(routeAddress) > 0 && (len(r.tunOptions.IncludeInterface) > 0 || len(r.tunOptions.IncludeUID) > 0) {
		return E.New("`*_route_address` is conflict with `include_interface` or `include_uid`")
	}
	err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing,
		"-i", r.tunOptions.Name, "-j RETURN")
	if err != nil {
		return err
	}
	for _, address := range routeExcludeAddress {
		err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing,
			"-d", address.String(), "-j RETURN")
		if err != nil {
			return err
		}
	}
	for _, name := range r.tunOptions.ExcludeInterface {
		err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing,
			"-i", name, "-j RETURN")
		if err != nil {
			return err
		}
	}
	// Forwarded packets have no socket owner. UID policy is applied by the
	// routing rules before locally generated traffic reaches the OUTPUT redirect.

	if r.tunOptions.AutoRoute {
		if r.tunOptions.DNSModeOrDefault() == DNSModeHijack && r.interfaceFinder != nil {
			chain := r.tableName + "-local-dns"
			if err = r.runShell(iptablesPath, "-t nat -N", chain); err != nil {
				return err
			}
			if err = r.syncIPTablesLocalDNS(iptablesPath, routeAddress); err != nil {
				return err
			}
			if err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing, "-j", chain); err != nil {
				return err
			}
		}
		err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing, "-m addrtype --dst-type LOCAL -j RETURN")
		if err != nil {
			return err
		}
	}
	if r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
		rules, err := r.iptablesDNSHijackRules(iptablesPath, routeAddress, nil)
		if err != nil {
			return err
		}
		for _, rule := range rules {
			if err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing, rule); err != nil {
				return err
			}
		}
	}

	if !r.tunOptions.AutoRoute {
		err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing, "-m addrtype --dst-type LOCAL -j RETURN")
		if err != nil {
			return err
		}
	}

	if len(routeAddress) > 0 {
		for _, address := range routeAddress {
			err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing,
				"-d", address.String(), "-p tcp -j REDIRECT --to-ports", redirectPort)
			if err != nil {
				return err
			}
		}
	} else if len(r.tunOptions.IncludeInterface) > 0 || len(r.tunOptions.IncludeUID) > 0 {
		for _, name := range r.tunOptions.IncludeInterface {
			err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing,
				"-i", name, "-p tcp -j REDIRECT --to-ports", redirectPort)
			if err != nil {
				return err
			}
		}

	} else {
		err = r.runShell(iptablesPath, "-t nat -A", tableNamePreRouteing,
			"-p tcp -j REDIRECT --to-ports", redirectPort)
		if err != nil {
			return err
		}
	}
	preRoutingOperation := "-I"
	if r.tunOptions.AutoRoute {
		preRoutingOperation = "-A"
	}
	err = r.runShell(iptablesPath, "-t nat", preRoutingOperation, "PREROUTING -j", tableNamePreRouteing)
	if err != nil {
		return err
	}
	return nil
}

func (r *autoRedirect) cleanupIPTables() {
	r.legacyDNSRules = [2][]string{}
	if r.enableIPv4 {
		r.cleanupIPTablesForFamily(r.iptablesPath)
	}
	if r.enableIPv6 {
		r.cleanupIPTablesForFamily(r.ip6tablesPath)
	}
}

func (r *autoRedirect) cleanupIPTablesForFamily(iptablesPath string) {
	tableNameInput := r.tableName + "-input"
	tableNameOutput := r.tableName + "-output"
	tableNameForward := r.tableName + "-forward"
	tableNamePreRouteing := r.tableName + "-prerouting"

	outputEntry := r.tableName + "-dns-output"
	_ = r.runShell(iptablesPath, "-t nat -D OUTPUT -j", outputEntry)
	_ = r.runShell(iptablesPath, "-t nat -F", outputEntry)
	_ = r.runShell(iptablesPath, "-t nat -X", outputEntry)
	_ = r.runShell(iptablesPath, "-t nat -D OUTPUT -j", tableNameOutput)
	_ = r.runShell(iptablesPath, "-t nat -F", tableNameOutput)
	_ = r.runShell(iptablesPath, "-t nat -X", tableNameOutput)
	if runtime.GOOS == "android" {
		return
	}

	_ = r.runShell(iptablesPath, "-D INPUT -j", tableNameInput)
	_ = r.runShell(iptablesPath, "-F", tableNameInput)
	_ = r.runShell(iptablesPath, "-X", tableNameInput)

	_ = r.runShell(iptablesPath, "-D FORWARD -j", tableNameForward)
	_ = r.runShell(iptablesPath, "-F", tableNameForward)
	_ = r.runShell(iptablesPath, "-X", tableNameForward)

	_ = r.runShell(iptablesPath, "-t nat -D PREROUTING -j", tableNamePreRouteing)
	_ = r.runShell(iptablesPath, "-t nat -F", tableNamePreRouteing)
	_ = r.runShell(iptablesPath, "-t nat -X", tableNamePreRouteing)
	_ = r.runShell(iptablesPath, "-t nat -F", r.tableName+"-local-dns")
	_ = r.runShell(iptablesPath, "-t nat -X", r.tableName+"-local-dns")
	_ = r.runShell(iptablesPath, "-t nat -F", r.tableName+"-service-dns")
	_ = r.runShell(iptablesPath, "-t nat -X", r.tableName+"-service-dns")
}

func (r *autoRedirect) runShell(commands ...any) error {
	commandStr := strings.Join(F.MapToString(commands), " ")
	var command *exec.Cmd
	if r.androidSu {
		command = exec.Command(r.suPath, "-c", commandStr)
	} else {
		commandArray := strings.Split(commandStr, " ")
		command = exec.Command(commandArray[0], commandArray[1:]...)
	}
	combinedOutput, err := command.CombinedOutput()
	if err != nil {
		return E.Extend(err, F.ToString(commandStr, ": ", string(combinedOutput)))
	}
	return nil
}
