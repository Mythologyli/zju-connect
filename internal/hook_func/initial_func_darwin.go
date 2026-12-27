package hook_func

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/configs"
)

// get all services and skip element contains "*"
func ListNetworkServices() ([]string, error) {
	cmd := exec.Command("networksetup", "-listallnetworkservices")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(output), "\n")
	var services []string
	for _, line := range lines[1:] { // Skip the first header line
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "*") {
			services = append(services, line)
		}
	}
	return services, nil
}

// A VIP migration must not overwrite the restored DNS after shutdown begins.
var dnsSettingsMu sync.Mutex

func setNetworkDNS(parent context.Context, service string, servers ...string) error {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	args := append([]string{"-setdnsservers", service}, servers...)
	return exec.CommandContext(ctx, "networksetup", args...).Run()
}

func SetDNSServer(service, dns string) error {
	dnsSettingsMu.Lock()
	defer dnsSettingsMu.Unlock()
	if IsTerminal() {
		return net.ErrClosed
	}
	return setNetworkDNS(context.Background(), service, dns)
}

func SetDNSServerWithHook(service, dns string) error {
	dnsSettingsMu.Lock()
	defer dnsSettingsMu.Unlock()
	if IsTerminal() {
		return net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "networksetup", "-getdnsservers", service).Output()
	if err != nil {
		return err
	}
	previous, err := parseNetworkSetupDNS(string(out))
	if err != nil {
		return err
	}
	if err := setNetworkDNS(context.Background(), service, dns); err != nil {
		return err
	}
	restore := func(ctx context.Context) error {
		dnsSettingsMu.Lock()
		defer dnsSettingsMu.Unlock()
		return setNetworkDNS(ctx, service, previous...)
	}
	if !registerRestoreFunc("RestoreDNS_"+service, restore) {
		return errors.Join(net.ErrClosed, setNetworkDNS(context.Background(), service, previous...))
	}
	return nil
}

func init() {
	RegisterInitialFunc("clean resolver file", func(ctx context.Context, config configs.Config) error {
		// discard error
		_ = os.Remove("/etc/resolver/zju.edu.cn")
		_ = os.Remove("/etc/resolver/cc98.org")
		return nil
	})
	RegisterInitialFunc("check tun mode cap", func(ctx context.Context, config configs.Config) error {
		// discard error
		if config.TUNMode {
			current, _ := user.Current()
			if current.Uid != "0" {
				return errors.New("run TUN mode using sudo to grant necessary permissions")
			}
		}
		return nil
	})
	//RegisterInitialFunc("check bind port", checkBindPortLegal) // TODO: figure out whether to check port or not

}
