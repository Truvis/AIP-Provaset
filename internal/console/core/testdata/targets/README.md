# Fresh systems for the commands of "Add a machine"

Three images with nothing but an ssh server, and `sudo` where the commands use it. `TestSetupCommands` runs the commands that the console shows in a container of each, logs in with a key that the console made, and tries what the account must not be able to do. `TestAddAMachine` in `internal/console` goes through the steps of "Add a machine" with every real part of the console, and then changes the host key.

```sh
for s in debian rocky alpine; do
  docker build -t provaset-target-$s -f internal/console/core/testdata/targets/$s.Dockerfile internal/console/core/testdata/targets
done
PROVASET_TARGETS=debian=provaset-target-debian,rocky=provaset-target-rocky,alpine=provaset-target-alpine \
  go test ./internal/console/core ./internal/console -run 'TestSetupCommands|TestAddAMachine' -v
```

Behind a proxy that inspects TLS add `--network host --build-arg HTTPS_PROXY=... --secret id=lab_ca,src=<CA bundle>` to the build. The images are not pinned: the test is about the commands on a system of today and not about versions of packages.

Not covered: SELinux. A container has none, so `restorecon` is only tried where it exists.
