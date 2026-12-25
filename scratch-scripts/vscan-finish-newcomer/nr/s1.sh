id; pwd; docker version --format '{{.Server.Version}}'
make build 2>&1 | tail -3; make test 2>&1 | tail -20
python3 -m venv .venv && . .venv/bin/activate && pip install -q -e "./pipeline[dev]" 2>&1 | tail -3
make pytest 2>&1 | tail -30; make schema-check | tail -2; make check-packaging 2>&1 | tail -4; make content-release-dev 2>&1 | tail -2
