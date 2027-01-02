package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"provaset/internal/brand"
	"provaset/internal/console"
	"provaset/internal/content"
	"provaset/internal/model"
)

const consoleUsage = `usage: provaset console --config <file>
       provaset console check-config --config <file>
       provaset console init --dir <dir>
       provaset console reset-password --config <file> --user <name> [--reset-one-time-codes]
       provaset console rotate-master-key --config <file> --new-key-file <file>
       provaset console backup --config <file> --output <file>
       provaset console health --config <file>

Every command that takes --config <file> also takes --from-env: the configuration
then comes from the variables of compose.yaml, which .env.example explains, and a
console that has no master key makes one at its start. backup and reset-password
also take --data-dir <dir> in its place. They need no configuration and no master
key then.

Without a subcommand it runs the ` + brand.Name + ` web console until it is stopped.
SIGINT and SIGTERM end it cleanly with exit code 0: requests in progress are
finished and running scans are marked as interrupted. examples/console.yaml
explains every setting.

  check-config       checks the configuration and the files it names, changes nothing
  init               writes a new master key (mode 0600), a commented configuration
                     and a directory for trusted keys. It never replaces a file
  reset-password     sets a one-time password for a user, prints it and ends all
                     sessions of the user. It works for 48 hours. The console may be
                     running. --reset-one-time-codes also switches the one-time codes
                     of the user off, for a lost phone
  rotate-master-key  encrypts the stored secrets with another master key. Stop the
                     console first and name the new file in the configuration afterwards
  backup             writes a consistent copy of the database to a new file, also while
                     the console runs. The copy does not contain the master key
  health             asks the running console on this machine for /healthz. Exit code 0
                     means it works, 1 that it does not. It is the health check of the
                     container image

The bearer token for an https content source is read from ` + content.TokenEnv + `.
`

func (a *app) console(ctx context.Context, args []string) (int, error) {
	if len(args) > 0 {
		switch args[0] {
		case "check-config":
			return a.consoleCheck(args[1:])
		case "init":
			return a.consoleInit(args[1:])
		case "reset-password":
			return a.consoleResetPassword(ctx, args[1:])
		case "rotate-master-key":
			return a.consoleRotate(ctx, args[1:])
		case "backup":
			return a.consoleBackup(ctx, args[1:])
		case "health":
			return a.consoleHealth(ctx, args[1:])
		}
	}
	v, err := consoleFlags("console", args, "config")
	if err != nil {
		return 0, err
	}
	cfg, err := consoleConfig(v)
	if err != nil {
		return 0, err
	}
	// The program that reads package databases is started later and has no use for it.
	os.Unsetenv(console.EnvMasterKey)
	c, err := console.New(ctx, cfg, a.consoleOptions())
	if err != nil {
		return 0, err
	}
	err = c.Run(ctx)
	if err := errors.Join(err, c.Close()); err != nil {
		return 0, err
	}
	return model.ExitOK, nil
}

// consoleOptions sends the log and the notices for the person who starts the
// console to standard error.
func (a *app) consoleOptions() console.Options {
	return console.Options{Log: slog.New(slog.NewTextHandler(a.stderr, nil)), Notice: a.stderr, Now: a.now}
}

// The two flags that can stand in the place of --config.
const (
	flagFromEnv = "from-env"
	flagDataDir = "data-dir"
)

// consoleFlags reads flags that all take a value and are all required. Where
// --config is one of them, --from-env does as well, and so does --data-dir
// when it is named as optional.
func consoleFlags(name string, args []string, names ...string) (map[string]string, error) {
	fs := newFlags(name)
	values := map[string]*string{}
	for _, n := range names {
		values[n] = fs.String(n, "", "")
	}
	fromEnv := new(bool)
	if slices.Contains(names, "config") {
		fromEnv = fs.Bool(flagFromEnv, false, "")
	}
	rest, err := fs.parse(args)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, usagef("unexpected argument %q", rest[0])
	}
	out := map[string]string{}
	dir := ""
	if d := values[flagDataDir]; d != nil {
		dir = *d
	}
	given := 0
	for _, yes := range []bool{values["config"] != nil && *values["config"] != "", *fromEnv, dir != ""} {
		if yes {
			given++
		}
	}
	if given > 1 {
		return nil, usagef("--config, --%s and --%s do not go together", flagFromEnv, flagDataDir)
	}
	for _, n := range names {
		if *values[n] == "" && n != flagDataDir && (n != "config" || given == 0) {
			return nil, usagef("--%s is required", n)
		}
		out[n] = *values[n]
	}
	if *fromEnv {
		out[flagFromEnv] = "yes"
	}
	return out, nil
}

// consoleConfig reads the configuration that the flags name.
func consoleConfig(v map[string]string) (*console.Config, error) {
	if v[flagFromEnv] != "" {
		return console.ConfigFromEnv(os.Getenv)
	}
	if dir := v[flagDataDir]; dir != "" {
		return console.ConfigForData(dir)
	}
	file := v["config"]
	cfg, err := console.ReadConfig(file)
	if err != nil {
		return nil, fmt.Errorf("configuration %s: %w", file, err)
	}
	return cfg, nil
}

func (a *app) consoleCheck(args []string) (int, error) {
	v, err := consoleFlags("console check-config", args, "config")
	if err != nil {
		return 0, err
	}
	file := v["config"]
	var cfg *console.Config
	if v[flagFromEnv] != "" {
		file = "the configuration from the variables"
		cfg, err = console.ConfigFromEnv(os.Getenv)
	} else {
		cfg, err = console.ReadConfig(file)
	}
	if err == nil {
		var warnings []string
		warnings, err = cfg.CheckEnvironment()
		for _, w := range warnings {
			a.warnf("%s", w)
		}
	}
	var problems console.Problems
	if errors.As(err, &problems) {
		fmt.Fprintf(a.stderr, "%s has %d problem(s):\n", file, len(problems))
		for _, p := range problems {
			fmt.Fprintf(a.stderr, "  %s\n", oneLine(p))
		}
		return model.ExitError, nil
	}
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(a.stdout, "%s is valid\n", file)
	return model.ExitOK, nil
}

func (a *app) consoleInit(args []string) (int, error) {
	v, err := consoleFlags("console init", args, "dir")
	if err != nil {
		return 0, err
	}
	dir := v["dir"]
	if err := console.Init(dir); err != nil {
		return 0, err
	}
	config := filepath.Join(dir, console.InitConfig)
	fmt.Fprintf(a.stdout, `%[1]s is ready.

  %[2]s  the master key. Keep a copy of it in another place than the backups
  %[3]s  the configuration
  %[4]s  public keys that may sign detection content

Next:
  1. Put the public key of your content publisher into %[4]s, as <key id>.json.
  2. Set content.source in %[3]s, and network.allowed_networks to your networks.
  3. Run: %[5]s console check-config --config %[3]s
  4. Run: %[5]s console --config %[3]s
`, dir, filepath.Join(dir, console.InitMasterKey), config, filepath.Join(dir, console.InitTrust), brand.Command)
	return model.ExitOK, nil
}

func (a *app) consoleResetPassword(ctx context.Context, args []string) (int, error) {
	// The one flag of the console commands without a value.
	const flag = "reset-one-time-codes"
	args = slices.Clone(args)
	n := len(args)
	args = slices.DeleteFunc(args, func(s string) bool { return s == "--"+flag || s == "-"+flag })
	codes := len(args) < n
	v, err := consoleFlags("console reset-password", args, "config", "user", flagDataDir)
	if err != nil {
		return 0, err
	}
	cfg, err := consoleConfig(v)
	if err != nil {
		return 0, err
	}
	password, err := console.ResetPassword(ctx, cfg, a.consoleOptions(), v["user"], codes)
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(a.stdout, "%s\n", password)
	fmt.Fprintf(a.stderr, "This is a one-time password for %s. It works for 48 hours. All sessions of the user have ended, and the user must set a new password after the login.\n", oneLine(v["user"]))
	if codes {
		fmt.Fprintln(a.stderr, "One-time codes are off for this user. They can be set up again under Account.")
	}
	return model.ExitOK, nil
}

func (a *app) consoleRotate(ctx context.Context, args []string) (int, error) {
	v, err := consoleFlags("console rotate-master-key", args, "config", "new-key-file")
	if err != nil {
		return 0, err
	}
	cfg, err := consoleConfig(v)
	if err != nil {
		return 0, err
	}
	n, err := console.RotateMasterKey(ctx, cfg, a.consoleOptions(), v["new-key-file"])
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(a.stdout, `The master key in %[1]s is now the one of this console. Stored secrets that it protects: %[2]d
Set master_key_file in %[3]s to it before you start the console.
Older backups still need the old key. Whoever has the old key and an old copy of the
database can read the SSH keys in it: when that may have happened, replace those keys too.
`, v["new-key-file"], n, v["config"])
	return model.ExitOK, nil
}

func (a *app) consoleBackup(ctx context.Context, args []string) (int, error) {
	v, err := consoleFlags("console backup", args, "config", "output", flagDataDir)
	if err != nil {
		return 0, err
	}
	cfg, err := consoleConfig(v)
	if err != nil {
		return 0, err
	}
	if err := console.Backup(ctx, cfg, v["output"]); err != nil {
		return 0, err
	}
	key := cfg.MasterKeyFile
	if key == "" {
		key = "it"
	}
	fmt.Fprintf(a.stdout, "%s is a copy of the database. It does not contain the master key: keep a copy of %s in another place.\n", v["output"], key)
	return model.ExitOK, nil
}

// consoleHealth is the health check of a container. Docker knows two answers:
// 0 is healthy, 1 is not.
func (a *app) consoleHealth(ctx context.Context, args []string) (int, error) {
	v, err := consoleFlags("console health", args, "config")
	if err != nil {
		return 0, err
	}
	cfg, err := consoleConfig(v)
	if err == nil {
		err = console.Health(ctx, cfg)
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "unhealthy: %s\n", oneLine(err.Error()))
		return 1, nil
	}
	fmt.Fprintln(a.stdout, "ok")
	return model.ExitOK, nil
}
