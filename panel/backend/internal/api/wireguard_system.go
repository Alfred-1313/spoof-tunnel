package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const managedWGMarker = "# Managed by Spoof Panel WireGuard"

var (
	wireGuardDir    = "/etc/wireguard"
	systemdUnitDir  = "/etc/systemd/system"
	wgInterfaceName = regexp.MustCompile(`^wg[0-9]{1,3}$`)
)

func command(ctx context.Context, input string, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	if input != "" {
		c.Stdin = strings.NewReader(input)
	}
	var stderr strings.Builder
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("%s failed: %s: %w", name, strings.TrimSpace(stderr.String()), err)
	}
	return strings.TrimSpace(string(out)), nil
}

func wireGuardAvailable() bool {
	_, wgErr := exec.LookPath("wg")
	_, quickErr := exec.LookPath("wg-quick")
	return wgErr == nil && quickErr == nil
}

func validateInterface(name string) error {
	if !wgInterfaceName.MatchString(name) {
		return errors.New("interface must be wg followed by up to three digits")
	}
	return nil
}

func validateCIDR(value string) (string, net.IP, error) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil || ip.To4() == nil {
		return "", nil, errors.New("address must be an IPv4 CIDR")
	}
	ones, _ := network.Mask.Size()
	if ones < 8 || ones > 32 {
		return "", nil, errors.New("address prefix must be between /8 and /32")
	}
	return fmt.Sprintf("%s/%d", ip.String(), ones), ip.To4(), nil
}

func validatePublicKey(value string) error {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return errors.New("invalid WireGuard public key")
	}
	return nil
}

func newWireGuardKeys(ctx context.Context) (private, public string, err error) {
	private, err = command(ctx, "", "wg", "genkey")
	if err != nil {
		return "", "", err
	}
	public, err = command(ctx, private+"\n", "wg", "pubkey")
	if err != nil {
		return "", "", err
	}
	if err = validatePublicKey(public); err != nil {
		return "", "", err
	}
	return private, public, nil
}

func randomHex(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	const digits = "0123456789abcdef"
	var result strings.Builder
	for _, b := range value {
		result.WriteByte(digits[b>>4])
		result.WriteByte(digits[b&15])
	}
	return result.String(), nil
}

func serverWGConfig(address string, listenPort int, private, clientPublic, clientIP string) string {
	return fmt.Sprintf("%s\n[Interface]\nAddress = %s\nListenPort = %d\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n",
		managedWGMarker, address, listenPort, private, clientPublic, clientIP)
}

func clientWGConfig(address, private, serverPublic, serverIP, localEndpoint string) string {
	return fmt.Sprintf("%s\n[Interface]\nAddress = %s\nMTU = 1280\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s\nPersistentKeepalive = 25\n",
		managedWGMarker, address, private, serverPublic, serverIP, localEndpoint)
}

func writeManagedWGConfig(iface, content string) error {
	if err := validateInterface(iface); err != nil {
		return err
	}
	if err := os.MkdirAll(wireGuardDir, 0700); err != nil {
		return err
	}
	target := filepath.Join(wireGuardDir, iface+".conf")
	if existing, err := os.ReadFile(target); err == nil {
		if !strings.HasPrefix(string(existing), managedWGMarker) {
			return fmt.Errorf("%s already exists and is not panel-managed", target)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	temp, err := os.CreateTemp(wireGuardDir, ".wg-panel-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.WriteString(content); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), target)
}

func enableWireGuard(ctx context.Context, iface string) error {
	unit := "wg-quick@" + iface + ".service"
	_, err := command(ctx, "", "systemctl", "enable", unit)
	if err != nil {
		return err
	}
	check := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit)
	if check.Run() == nil {
		_, err = command(ctx, "", "systemctl", "restart", unit)
	} else {
		_, err = command(ctx, "", "systemctl", "start", unit)
	}
	return err
}

func wireGuardRuntime(ctx context.Context, iface string) (bool, *int64, uint64, uint64) {
	if !wireGuardAvailable() {
		return false, nil, 0, 0
	}
	keys, err := command(ctx, "", "wg", "show", iface, "latest-handshakes")
	if err != nil {
		return false, nil, 0, 0
	}
	var age *int64
	for _, line := range strings.Split(keys, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			stamp, parseErr := strconv.ParseInt(fields[1], 10, 64)
			if parseErr == nil && stamp > 0 {
				seconds := time.Now().Unix() - stamp
				age = &seconds
			}
		}
	}
	transfers, _ := command(ctx, "", "wg", "show", iface, "transfer")
	var rx, tx uint64
	for _, line := range strings.Split(transfers, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 {
			rx, _ = strconv.ParseUint(fields[1], 10, 64)
			tx, _ = strconv.ParseUint(fields[2], 10, 64)
		}
	}
	return true, age, rx, tx
}

func localSpoofEndpoint(value string) (string, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host != "127.0.0.1" {
		return "", errors.New("local Spoof listener must use 127.0.0.1:port")
	}
	parsed, err := strconv.Atoi(port)
	if err != nil || parsed < 1 || parsed > 65535 {
		return "", errors.New("invalid local Spoof listener port")
	}
	return value, nil
}

func sourceIPv4For(ctx context.Context, destination string) (string, error) {
	if net.ParseIP(destination) == nil {
		return "", errors.New("remote tunnel address must be an IP address")
	}
	out, err := command(ctx, "", "ip", "-4", "route", "get", destination)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(out)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "src" && net.ParseIP(fields[i+1]).To4() != nil {
			return fields[i+1], nil
		}
	}
	return "", errors.New("could not find the public source address")
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

func portUnitName(iface string, publicPort int) string {
	return fmt.Sprintf("spoof-wg-%s-%d", iface, publicPort)
}

func createPortUnits(ctx context.Context, iface, publicIP, targetIP string, publicPort, targetPort int) error {
	if err := validateInterface(iface); err != nil {
		return err
	}
	if net.ParseIP(publicIP) == nil || net.ParseIP(targetIP) == nil || net.ParseIP(publicIP).To4() == nil || net.ParseIP(targetIP).To4() == nil || !validPort(publicPort) || !validPort(targetPort) {
		return errors.New("invalid port mapping")
	}
	unit := portUnitName(iface, publicPort)
	for _, suffix := range []string{".socket", ".service"} {
		path := filepath.Join(systemdUnitDir, unit+suffix)
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("systemd unit %s already exists", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	socket := fmt.Sprintf("[Unit]\nDescription=WireGuard TCP %d\n\n[Socket]\nListenStream=%s:%d\nFreeBind=yes\n\n[Install]\nWantedBy=sockets.target\n", publicPort, publicIP, publicPort)
	service := fmt.Sprintf("[Unit]\nDescription=WireGuard TCP forward %d\nAfter=wg-quick@%s.service\nRequisite=wg-quick@%s.service\nPartOf=wg-quick@%s.service\n\n[Service]\nExecStart=/usr/lib/systemd/systemd-socket-proxyd %s:%d\nDynamicUser=yes\nNoNewPrivileges=yes\n", publicPort, iface, iface, iface, targetIP, targetPort)
	socketPath := filepath.Join(systemdUnitDir, unit+".socket")
	servicePath := filepath.Join(systemdUnitDir, unit+".service")
	if err := os.WriteFile(socketPath, []byte(socket), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(servicePath, []byte(service), 0644); err != nil {
		os.Remove(socketPath)
		return err
	}
	if _, err := command(ctx, "", "systemctl", "daemon-reload"); err != nil {
		os.Remove(socketPath)
		os.Remove(servicePath)
		return err
	}
	_, err := command(ctx, "", "systemctl", "enable", "--now", unit+".socket")
	if err != nil {
		os.Remove(socketPath)
		os.Remove(servicePath)
		_, _ = command(ctx, "", "systemctl", "daemon-reload")
	}
	return err
}

func removePortUnits(ctx context.Context, iface string, publicPort int) error {
	if err := validateInterface(iface); err != nil {
		return err
	}
	unit := portUnitName(iface, publicPort)
	if _, err := command(ctx, "", "systemctl", "disable", "--now", unit+".socket"); err != nil {
		return err
	}
	_, _ = command(ctx, "", "systemctl", "stop", unit+".service")
	for _, suffix := range []string{".socket", ".service"} {
		if err := os.Remove(filepath.Join(systemdUnitDir, unit+suffix)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_, err := command(ctx, "", "systemctl", "daemon-reload")
	return err
}
