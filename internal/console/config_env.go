package console

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The variables that ConfigFromEnv reads. compose.yaml passes them on, and
// .env.example explains them.
const (
	EnvNetworks       = "PROVASET_NETWORKS"
	EnvNetworksExcept = "PROVASET_NETWORKS_EXCEPT"
	EnvMailNetworks   = "PROVASET_MAIL_NETWORKS"
	EnvFindIn         = "PROVASET_FIND_IN"
	EnvAddress        = "PROVASET_ADDRESS"
	EnvPort           = "PROVASET_PORT"
	EnvReverseProxy   = "PROVASET_REVERSE_PROXY"
	EnvRequireCodes   = "PROVASET_REQUIRE_CODES"
	// EnvMasterKey is a master key of one's own, and EnvMasterKeyFile the path
	// of a file with one, for example a secret of Docker.
	EnvMasterKey     = "PROVASET_MASTER_KEY"
	EnvMasterKeyFile = "PROVASET_MASTER_KEY_FILE"
)

// Where everything lies in the container. compose.yaml mounts a volume at each
// of /console, /key and /published, and both images have the same empty
// directories there, because a new volume takes owner and mode from them.
const (
	deployedData    = "/console/data"
	deployedState   = "/console/state"
	deployedKey     = "/key/master.key"
	deployedContent = "/published/content"
	deployedTrust   = "/published/trust"
	deployedStatus  = "/published/status/status.json"
	deployedListen  = "0.0.0.0:8443"
)

// deployed is what is special about a console without a configuration file.
type deployed struct {
	// key is the master key that somebody has given in a variable, "" for none.
	key string
	// keyMounted: the master key is a file that somebody has mounted. The
	// console makes none then.
	keyMounted bool
}

// Deployed reports whether the configuration comes from variables.
func (c *Config) Deployed() bool { return c.deployed != nil }

// ConfigFromEnv makes the configuration from variables of the environment, for
// a console that Docker Compose, Dockhand or Portainer has started. Nobody can
// edit a file there. Everything without a variable has the value of the example
// configuration.
//
// It is made again at every start, so a changed variable counts after the next
// deploy. What is set in the pages is in the database, and no variable touches
// it: each setting has one place, so neither has to win.
func ConfigFromEnv(getenv func(string) string) (*Config, error) {
	return configFromEnv(getenv, attachedNetworks)
}

func configFromEnv(getenv func(string) string, attached func() []string) (*Config, error) {
	f, err := decodeConfig(Example)
	if err != nil {
		return nil, err
	}
	value := func(name string) string { return strings.TrimSpace(getenv(name)) }
	var problems Problems
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	f.Network.Allowed, f.Network.Denied, f.Network.Notification = words(value(EnvNetworks)), words(value(EnvNetworksExcept)), words(value(EnvMailNetworks))
	if len(f.Network.Allowed) == 0 {
		problem("%s is missing. It names the networks that this console may scan, for example 192.168.1.0/24. It connects to no other address", EnvNetworks)
	}
	f.Network.Discovery = nil
	for _, n := range words(value(EnvFindIn)) {
		f.Network.Discovery = append(f.Network.Discovery, searchNetwork{Network: n})
	}

	proxies := words(value(EnvReverseProxy))
	if i := slices.Index(proxies, proxyInDocker); i >= 0 {
		proxies = slices.Concat(slices.Delete(proxies, i, i+1), attached())
		if len(proxies) == 0 {
			problem("%s is %s, and this container is in no network", EnvReverseProxy, proxyInDocker)
		}
	}
	f.Server.BehindProxy, f.Server.TrustedProxies = len(proxies) > 0, proxies

	f.Server.Listen = deployedListen
	port := cmp.Or(value(EnvPort), "8443")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		problem("%s must be a number from 1 to 65535, and not %q", EnvPort, port)
		port = "8443"
	}
	if f.Server.BehindProxy {
		port = "443" // what people type is the address of the proxy
	}
	addresses := words(value(EnvAddress))
	if len(addresses) == 0 {
		problem("%s is missing. It is the address of this console as you type it into the browser, for example https://192.168.1.20:8443", EnvAddress)
	} else {
		f.Server.PublicURL = publicURL(addresses[0], port)
		if strings.HasPrefix(f.Server.PublicURL, "http://") {
			problem("%s begins with http://, and this console speaks https:// only", EnvAddress)
			f.Server.PublicURL = ""
		}
	}
	f.Server.Aliases = nil
	for _, a := range addresses[min(1, len(addresses)):] {
		if u, err := url.Parse(publicURL(a, port)); err == nil {
			f.Server.Aliases = append(f.Server.Aliases, u.Host)
		} else {
			problem("%s: %q is not an address", EnvAddress, a)
		}
	}
	if !f.Server.BehindProxy {
		f.Server.Aliases = append(f.Server.Aliases, net.JoinHostPort("localhost", port))
	}

	switch codes := strings.ToLower(value(EnvRequireCodes)); codes {
	case "", "no", "off", "false", "0":
		f.Auth.RequireTOTP = false
	case "yes", "on", "true", "1":
		f.Auth.RequireTOTP = true
	default:
		problem("%s must be yes or no, and not %q", EnvRequireCodes, codes)
	}

	f.DataDir, f.MasterKeyFile = deployedData, deployedKey
	f.Content.Source, f.Content.TrustDir, f.Content.StateDir = deployedContent, deployedTrust, deployedState
	from := &deployed{key: value(EnvMasterKey)}
	if file := value(EnvMasterKeyFile); file != "" {
		if from.key != "" {
			problem("%s and %s are both set. Take one of them out", EnvMasterKey, EnvMasterKeyFile)
		}
		f.MasterKeyFile, from.keyMounted = file, true
	}

	cfg, err := f.check()
	if found, ok := err.(Problems); ok {
		for _, p := range found {
			if p = inVariables(p); p != "" && !(f.Server.PublicURL == "" && strings.HasPrefix(p, EnvAddress)) && !(len(f.Network.Allowed) == 0 && strings.HasPrefix(p, EnvNetworks+" ")) {
				problems = append(problems, p)
			}
		}
	} else if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, problems
	}
	cfg.deployed, cfg.Content.StatusFile = from, deployedStatus
	return cfg, nil
}

// proxyInDocker stands for the networks of Docker that the container is in: a
// reverse proxy in one of them, or one on this machine, which comes through the
// gateway. Nobody has to look up an address that changes.
const proxyInDocker = "docker"

// words splits a list at spaces, commas and semicolons.
func words(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == ';' || r == '\n' || r == '\t' || r == '\r' })
}

// publicURL completes an address: "192.168.1.20" is https://192.168.1.20:8443.
// One that is complete stays as it is.
func publicURL(address, port string) string {
	if strings.Contains(address, "://") {
		return strings.TrimRight(address, "/")
	}
	host := strings.TrimRight(address, "/")
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		host = "[" + host + "]"
	}
	if _, _, err := net.SplitHostPort(host); err != nil && port != "443" {
		host += ":" + port
	}
	return "https://" + host
}

// settingNames are the settings of the file that have a variable.
var settingNames = strings.NewReplacer(
	"network.allowed_networks", EnvNetworks, "network.denied_networks", EnvNetworksExcept, "network.notification_networks", EnvMailNetworks,
	"network.discovery_networks", EnvFindIn, "server.public_url", EnvAddress, "server.aliases", EnvAddress, "server.trusted_proxies", EnvReverseProxy, "master_key_file", EnvMasterKeyFile,
)

var listPlace = regexp.MustCompile(`^(PROVASET_[A-Z_]+)(: PROVASET_[A-Z_]+)?\[\d+\]`)

// inVariables names the variable in a message instead of the setting of a file
// that nobody here has.
func inVariables(problem string) string {
	return listPlace.ReplaceAllString(settingNames.Replace(problem), "$1")
}

// attachedNetworks are the networks that this container is in.
func attachedNetworks() []string {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
			if p, err := netip.ParsePrefix(n.String()); err == nil {
				out = append(out, p.Masked().String())
			}
		}
	}
	return out
}
