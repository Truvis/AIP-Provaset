#!/usr/bin/env python3
"""Checks for the packaging and the documentation.

Run from anywhere:  python3 .github/scripts/check_packaging.py   (or: make check-packaging)
                    python3 .github/scripts/check_packaging.py --root <other tree>

It reads files and runs "make -n" (a dry run that executes no recipe), "sh -n"
(reads a script and executes nothing) and shellcheck. It builds nothing,
starts no container and contacts no network. It exits non-zero when a check
fails.

What it checks:
  dockerfile   multi-stage, static build, non-root, healthcheck, labels,
               entry point, and that every COPY source exists and is inside
               the build context that .dockerignore allows
  compose      every compose file: command, hardening, memory limit, the mounts
  examples     the example configurations use only documented keys
  scripts      every script in scripts/: mode, first line, "set -eu", help,
               syntax, the switches and habits that no script may have, and
               the helper image. Runs shellcheck when it is installed
  lab on Proxmox  the same for the scripts in scripts/proxmox/, and no real
               key in them
  workflows    triggers, least-privilege permissions, pinned actions, where
               each secret may appear, what may run next to the signing key
  locks        the pinned Python packages of the workflows with a secret
  makefile     required targets exist and parse, and "clean" removes only
               the two fixed build paths
  docs         required files and sections, no em dashes, JSON blocks parse,
               paths named in the docs exist, the worked example matches its
               file and validates against the schema
  secrets      no private key material in the files this script covers

Needs PyYAML. Uses jsonschema and referencing when they are installed and
says so when they are not.
"""
from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    print("check_packaging: PyYAML is required (pip install PyYAML)")
    sys.exit(2)

ROOT = pathlib.Path(__file__).resolve().parents[2]

FAILURES: list[str] = []
NOTES: list[str] = []
COUNT = 0


def check(ok: bool, what: str) -> bool:
    """Record one check. Returns ok so callers can skip dependent checks."""
    global COUNT
    COUNT += 1
    if not ok:
        FAILURES.append(what)
    return bool(ok)


def note(text: str) -> None:
    NOTES.append(text)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def exists(rel: str) -> bool:
    return (ROOT / rel).exists()


# --------------------------------------------------------------------------
# Files this role owns
# --------------------------------------------------------------------------

REQUIRED_FILES = [
    "Dockerfile",
    ".dockerignore",
    "compose.yaml",
    ".env.example",
    "Makefile",
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/AUTHORING.md",
    "docs/SECURITY.md",
    "docs/RUNBOOK.md",
    "docs/LIMITS.md",
    "docs/VM_TESTING.md",
    "docs/CONSOLE_GUIDE.md",
    "docs/PROXMOX_LAB.md",
    "docs/COMMAND_LINE.md",
    "docs/DEVELOPING.md",
    "examples/README.md",
    "examples/console/docker-compose.yml",
    "examples/console/docker-compose.open.yml",
    "examples/provaset.yaml",
    "examples/scanner/docker-compose.yml",
    "examples/host-rootfs/docker-compose.yml",
    "examples/host-rootfs/provaset.yaml",
    "examples/ssh/docker-compose.yml",
    "examples/ssh/provaset.yaml",
    "examples/ssh/known_hosts.example",
    "examples/detections/PROVASET-EXAMPLE-0001.json",
    ".github/workflows/ci.yml",
    ".github/workflows/content-release.yml",
    ".github/workflows/content-propose.yml",
    ".github/workflows/content-intel.yml",
    ".github/workflows/content-deliver.yml",
    ".github/workflows/version-data.yml",
    ".github/workflows/image.yml",
    ".github/workflows/content-added.yml",
    ".github/workflows/only-adds.yml",
    ".github/workflows/run-alive.yml",
]

DOC_FILES = [
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/AUTHORING.md",
    "docs/SECURITY.md",
    "docs/RUNBOOK.md",
    "docs/LIMITS.md",
    "docs/VM_TESTING.md",
    "docs/CONSOLE_GUIDE.md",
    "docs/PROXMOX_LAB.md",
    "docs/COMMAND_LINE.md",
    "docs/DEVELOPING.md",
    "examples/README.md",
]


def listed_files(base: str) -> list[str]:
    """The files below base that belong to the repository.

    Asked from git: tracked files and new files that are not ignored. A key
    or a known_hosts file that a user put into examples/ssh/secrets as the
    README says is not part of the repository and is not looked at. Outside a
    git checkout every file counts.
    """
    git = shutil.which("git")
    if git is not None and (ROOT / ".git").exists():
        proc = subprocess.run([git, "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", base],
                              capture_output=True, text=True, timeout=60)
        if proc.returncode == 0:
            return sorted({rel for rel in proc.stdout.split("\0") if rel and (ROOT / rel).is_file()})
    return sorted(str(p.relative_to(ROOT)) for p in (ROOT / base).rglob("*") if p.is_file() and "__pycache__" not in p.parts)


def owned_text_files() -> list[str]:
    """Every text file this script is responsible for."""
    out = [
        "Dockerfile",
        ".dockerignore",
        "compose.yaml",
        ".env.example",
        "Makefile",
        "README.md",
    ]
    out += [f for f in DOC_FILES if f not in out]
    for base in ("examples", "scripts", ".github"):
        out += listed_files(base)
    return [f for f in out if exists(f)]


# --------------------------------------------------------------------------
# Dockerfile
# --------------------------------------------------------------------------

DOCKER_INSTRUCTIONS = {
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM",
    "HEALTHCHECK", "LABEL", "ONBUILD", "RUN", "SHELL", "STOPSIGNAL", "USER",
    "VOLUME", "WORKDIR",
}


def parse_dockerfile(text: str) -> list[tuple[str, str]]:
    """Return (INSTRUCTION, arguments) pairs with line continuations joined."""
    out: list[tuple[str, str]] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if buf and line.lstrip().startswith("#"):
            continue  # a comment inside a continued instruction
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        parts = buf.strip().split(None, 1)
        out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        buf = ""
    if buf.strip():
        out.append(("<unterminated>", buf))
    return out


def dockerignore_allows(rel: str, patterns: list[str]) -> bool:
    """Small model of .dockerignore for the allowlist style used here:
    a leading "*" excludes everything and "!name" lines re-include a top
    level file or directory, or one file by its whole path. Later "**/"
    patterns exclude by file name."""
    top = rel.strip("/").split("/")[0]
    allowed = True
    for pat in patterns:
        negate = pat.startswith("!")
        body = pat[1:] if negate else pat
        body = body.rstrip("/")
        if body == "*":
            allowed = negate
        elif "/" not in body and "*" not in body and body == top:
            allowed = negate
        elif "/" in body and "*" not in body and body == rel.strip("/"):
            allowed = negate
    return allowed


def check_dockerfile() -> None:
    text = read("Dockerfile")
    ins = parse_dockerfile(text)
    names = [n for n, _ in ins]
    check(all(n in DOCKER_INSTRUCTIONS for n in names),
          f"Dockerfile: unknown instruction in {sorted(set(names) - DOCKER_INSTRUCTIONS)}")
    check(names and names[0] in ("ARG", "FROM"), "Dockerfile: must start with ARG or FROM")

    froms = [a for n, a in ins if n == "FROM"]
    check(len(froms) >= 2, "Dockerfile: must be multi-stage (at least two FROM)")
    check(any(re.search(r"\bAS\s+build\b", f, re.I) for f in froms), "Dockerfile: no stage named build")
    for f in froms:
        image = f.split()[0]
        check(not image.endswith(":latest"), f"Dockerfile: {image} uses the latest tag")
    check("ADD" not in names, "Dockerfile: ADD is not used (COPY only)")

    # Split into stages and look at the last one.
    last_from = max(i for i, (n, _) in enumerate(ins) if n == "FROM")
    build_stage, final = ins[:last_from], ins[last_from:]
    build_text = "\n".join(f"{n} {a}" for n, a in build_stage)
    check("CGO_ENABLED=0" in build_text, "Dockerfile: the build stage must set CGO_ENABLED=0")
    check(re.search(r"go build\b.*\./cmd/provaset", build_text) is not None,
          "Dockerfile: the build stage must build ./cmd/provaset")
    check("ca-certificates.crt" in build_text, "Dockerfile: the CA bundle must be placed in the final tree")

    final_names = [n for n, _ in final]
    final_base = final[0][1].split()[0]
    check(final_base == "scratch" or "distroless" in final_base,
          f"Dockerfile: the final image must be minimal, found {final_base}")
    check("RUN" not in final_names, "Dockerfile: the final stage runs no command")

    users = [a.strip() for n, a in final if n == "USER"]
    if check(bool(users), "Dockerfile: the final stage must set USER"):
        uid = users[-1].split(":")[0]
        check(uid.isdigit() and int(uid) != 0, f"Dockerfile: USER must be a numeric id that is not 0, found {users[-1]}")

    check(any(re.search(r"\bGOMEMLIMIT=[0-9]+[KMG]iB\b", a) for n, a in final if n == "ENV"), "Dockerfile: the final stage must set GOMEMLIMIT")
    check("HEALTHCHECK" in final_names, "Dockerfile: no HEALTHCHECK")
    hc = [a for n, a in final if n == "HEALTHCHECK"]
    if hc:
        check("CMD [" in hc[-1], "Dockerfile: HEALTHCHECK must use the exec form (there is no shell)")
        check("/usr/local/bin/provaset" in hc[-1], "Dockerfile: HEALTHCHECK must call the scanner binary")

    ep = [a for n, a in final if n == "ENTRYPOINT"]
    if check(bool(ep), "Dockerfile: no ENTRYPOINT"):
        try:
            argv = json.loads(ep[-1])
        except ValueError:
            argv = None
        check(isinstance(argv, list) and len(argv) == 1 and argv[0].endswith("/provaset"),
              f"Dockerfile: ENTRYPOINT must be the exec form of the provaset binary, found {ep[-1]}")

    vols = " ".join(a for n, a in final if n == "VOLUME")
    check('"/data"' in vols, "Dockerfile: VOLUME /data is missing")

    labels = " ".join(a for n, a in final if n == "LABEL")
    for key in ("title", "description", "version", "revision", "created"):
        check(f"org.opencontainers.image.{key}=" in labels, f"Dockerfile: label org.opencontainers.image.{key} is missing")

    # COPY sources that come from the build context must exist and must not
    # be excluded by .dockerignore.
    patterns = [ln.strip() for ln in read(".dockerignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
    check(patterns and patterns[0] == "*", ".dockerignore: must start by excluding everything")
    for forbidden in (".dev-keys", ".git", "content", "work", "bin", "scripts"):
        check(not dockerignore_allows(forbidden, patterns), f".dockerignore: {forbidden} must stay out of the build context")
    context_sources: list[str] = []
    for n, a in ins:
        if n != "COPY":
            continue
        words = a.split()
        if any(w.startswith("--from=") for w in words):
            continue
        srcs = [w for w in words if not w.startswith("--")][:-1]
        context_sources += srcs
    check(bool(context_sources), "Dockerfile: nothing is copied from the build context")
    for src in context_sources:
        rel = src.rstrip("/")
        check(exists(rel), f"Dockerfile: COPY source {src} does not exist in the repository")
        check(dockerignore_allows(rel, patterns), f"Dockerfile: COPY source {src} is excluded by .dockerignore")
    for needed in ("go.mod", "go.sum", "cmd", "internal", "schema"):
        check(any(s.rstrip("/") == needed for s in context_sources), f"Dockerfile: {needed} is not copied into the build stage")


# --------------------------------------------------------------------------
# Compose files
# --------------------------------------------------------------------------

COMPOSE_FILES = [
    "examples/scanner/docker-compose.yml",
    "examples/host-rootfs/docker-compose.yml",
    "examples/ssh/docker-compose.yml",
]
RUN_COMMAND = ["run", "--config", "/config/provaset.yaml"]
CONSOLE_COMPOSE = "examples/console/docker-compose.yml"
CONSOLE_COMPOSE_OPEN = "examples/console/docker-compose.open.yml"
CONSOLE_COMMAND = ["console", "--config", "/console/console.yaml"]


def mounts_by_target(service: dict) -> dict[str, dict]:
    out = {}
    for v in service.get("volumes", []):
        if isinstance(v, dict):
            out[v.get("target", "")] = v
        else:  # short syntax source:target[:mode]
            parts = str(v).split(":")
            if len(parts) >= 2:
                out[parts[1]] = {"type": "bind", "source": parts[0], "target": parts[1],
                                 "read_only": len(parts) > 2 and "ro" in parts[2].split(",")}
    return out


def check_console_compose() -> None:
    rel = CONSOLE_COMPOSE
    try:
        svc = yaml.safe_load(read(rel))["services"]["console"]
        more = yaml.safe_load(read(CONSOLE_COMPOSE_OPEN))["services"]["console"]
    except (yaml.YAMLError, KeyError, TypeError) as err:
        check(False, f"{rel}: not usable: {err}")
        return
    check(svc.get("command") == CONSOLE_COMMAND, f"{rel}: command must be {CONSOLE_COMMAND}")
    check(svc.get("read_only") is True, f"{rel}: read_only must be true")
    check(svc.get("cap_drop") == ["ALL"] and "cap_add" not in svc, f"{rel}: cap_drop must be [ALL], and nothing is added")
    check(svc.get("security_opt") == ["no-new-privileges:true"], f"{rel}: security_opt must be [no-new-privileges:true]")
    check(not svc.get("privileged") and "network_mode" not in svc, f"{rel}: privileged and network_mode must not be set")
    check(svc.get("user") == "${PROVASET_CONSOLE_USER:-65532:65532}", f"{rel}: the user must be 65532 unless somebody names another one")
    check(re.match(r"^[0-9]+[mg]$", str(svc.get("mem_limit", ""))) is not None, f"{rel}: no mem_limit")
    check(svc.get("restart") == "unless-stopped", f"{rel}: restart must be unless-stopped")
    grace = re.match(r"^([0-9]+)s$", str(svc.get("stop_grace_period", "")))
    check(grace is not None and int(grace[1]) >= 30, f"{rel}: stop_grace_period must be at least 30s, so that the console can close its database")
    test = (svc.get("healthcheck") or {}).get("test") or []
    check(test[:1] == ["CMD"] and test[2:4] == ["console", "health"], f"{rel}: the health check must be \"console health\"")
    ports = svc.get("ports") or []
    check(bool(ports) and all(str(p).startswith("127.0.0.1:") for p in ports), f"{rel}: the port must be published on 127.0.0.1 only")
    check(set(more) == {"ports"} and [p for p in more["ports"] if not str(p).startswith("${PROVASET_CONSOLE_OPEN_ADDRESS:?")] == [],
          f"{CONSOLE_COMPOSE_OPEN}: may only publish the port on the address that somebody names")
    env = svc.get("environment") or []
    check(isinstance(env, list) and all("=" not in str(e) for e in env), f"{rel}: environment must not carry values, only names")

    mounts = {v["target"]: v for v in svc.get("volumes", []) if isinstance(v, dict)}
    written = sorted(str(v).rsplit(":", 1)[-1] for v in svc.get("volumes", []) if not isinstance(v, dict))
    for target in ("/console/console.yaml", "/console/master.key", "/console/trust", "/console/tls", "/content"):
        check(target in mounts and mounts[target].get("read_only") is True, f"{rel}: {target} must be mounted read-only")
    check(set(mounts) == {"/console/console.yaml", "/console/master.key", "/console/trust", "/console/tls", "/content"}, f"{rel}: only the known files and directories may be mounted")
    check(written == ["/console/data", "/console/state"], f"{rel}: the console may write to /console/data and /console/state only, found {written}")
    check(any(str(t).startswith("/data:ro") for t in svc.get("tmpfs") or []), f"{rel}: /data must be covered by a read-only tmpfs, or every start leaves a volume behind")
    for v in svc.get("volumes", []):
        check("docker.sock" not in str(v), f"{rel}: the Docker socket must not be mounted")
    dockerfile = read("Dockerfile")
    check("/rootfs/console/data /rootfs/console/state" in dockerfile and re.search(r"chmod 0700 [^\n]*/rootfs/console/data /rootfs/console/state", dockerfile) is not None
          and re.search(r"chown -R 65532:65532 [^\n]*/rootfs/console ", dockerfile) is not None,
          "Dockerfile: /console/data and /console/state must belong to 65532 with mode 0700, because a new volume takes both from the image")


# compose.yaml, which a person pastes into a program. Each volume is there for one reader or
# writer, and "ro" is a part of that: the key that signs is in "signing", the key that opens the
# stored logins in "master-key".
STACK = "compose.yaml"
STACK_ENV = ".env.example"
STACK_COMMANDS = {"console": ["console", "--from-env"], "fetch": ["helper", "fetch"], "sign": ["helper", "sign"], "backup": ["helper", "backups"]}
STACK_VOLUMES = {
    "console": {"console:/console", "master-key:/key", "published:/published:ro"},
    "fetch": {"version-data:/fetch", "published:/published:ro"},
    "sign": {"signing:/sign", "published:/published", "version-data:/fetch:ro"},
    "backup": {"console:/console", "signing:/sign", "published:/published", "backups:/backups"},
}
STACK_NEEDED = {"PROVASET_NETWORKS", "PROVASET_ADDRESS"}
VARIABLE = re.compile(r"\$\{([A-Z_]+)(?:(:[-?])([^}]*))?\}")


def env_example(text: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#") and "=" in line)


def check_stack() -> None:
    text = read(STACK)
    try:
        services = yaml.safe_load(text)["services"]
    except (yaml.YAMLError, KeyError, TypeError) as err:
        check(False, f"{STACK}: not usable: {err}")
        return
    check(set(services) == set(STACK_COMMANDS), f"{STACK}: expected the services {sorted(STACK_COMMANDS)}, found {sorted(services)}")
    for name, svc in services.items():
        at = f"{STACK}: {name}"
        check(svc.get("command") == STACK_COMMANDS.get(name), f"{at}: command must be {STACK_COMMANDS.get(name)}")
        check(svc.get("read_only") is True and svc.get("cap_drop") == ["ALL"] and "cap_add" not in svc and svc.get("security_opt") == ["no-new-privileges:true"],
              f"{at}: read_only, cap_drop and no-new-privileges must be set, and nothing is added")
        check(not svc.get("privileged") and "user" not in svc and "devices" not in svc and "pid" not in svc, f"{at}: must run as the user of the image, without rights")
        check(re.match(r"^[0-9]+[mg]$", str(svc.get("mem_limit", ""))) is not None, f"{at}: no mem_limit")
        check(svc.get("restart") == "unless-stopped" and "healthcheck" in svc, f"{at}: restart and healthcheck must be set")
        check("container_name" not in svc and "build" not in svc and "env_file" not in svc, f"{at}: container_name, build and env_file do not work with every program that deploys it")
        # A folder of the machine, or its socket, is never a volume here.
        check(set(svc.get("volumes") or []) == STACK_VOLUMES.get(name, set()), f"{at}: the volumes must be {sorted(STACK_VOLUMES.get(name, set()))}")
        check(name == "console" or "ports" not in svc, f"{at}: only the console has a port")
        check(name not in ("sign", "backup") or svc.get("network_mode") == "none", f"{at}: what has the key that signs has no network")
        check(name in ("sign", "backup") or "network_mode" not in svc, f"{at}: network_mode must not be set")
        wanted = "${PROVASET_IMAGE:-ghcr.io/truvis/provaset}:" + ("" if name == "console" else "tools-") + "${PROVASET_TAG:-latest}"
        check(svc.get("image") == wanted, f"{at}: the image must be {wanted}, so that both images are of one version")
    check(any(str(t).startswith("/data:ro") for t in services.get("console", {}).get("tmpfs") or []), f"{STACK}: /data must be covered, or every start leaves a volume behind")
    test = (services.get("console", {}).get("healthcheck") or {}).get("test") or []
    check(test[:1] == ["CMD"] and test[2:] == ["console", "health", "--from-env"], f"{STACK}: the health check of the console must be \"console health --from-env\"")
    after = services.get("console", {}).get("depends_on") or {}
    check(all(after.get(n) == {"condition": "service_healthy"} for n in ("backup", "sign")), f"{STACK}: the console must wait for the backup of before and for content")

    # Each variable stands in both files, and the values that both name are the same.
    example = env_example(read(STACK_ENV))
    used: dict[str, set[tuple[str, str]]] = {}
    for name, kind, value in VARIABLE.findall(re.sub(r"(?m)^\s*#.*$", "", text)):
        used.setdefault(name, set()).add((kind, value))
    check(set(used) == set(example), f"{STACK} and {STACK_ENV}: only in one of them: {sorted(set(used) ^ set(example))}")
    for name, forms in used.items():
        defaults = {value for kind, value in forms if kind == ":-"}
        needed = any(kind == ":?" for kind, _ in forms)
        check(needed == (name in STACK_NEEDED) and len(defaults) <= 1, f"{STACK}: {name} must have one default, or stop with a message when it is needed")
        if not needed:
            check(example.get(name) == next(iter(defaults), ""), f"{STACK_ENV}: {name} is {example.get(name)!r}, and {STACK} takes {next(iter(defaults), '')!r} without it")
        else:
            check(example.get(name) == "", f"{STACK_ENV}: {name} is for the person to fill in")
    for name in ("PROVASET_MASTER_KEY", "PROVASET_PROXY_CA"):
        check(example.get(name) == "", f"{STACK_ENV}: {name} must be empty")

    # A new volume takes owner and mode from the image that mounts it first.
    main, helper = read("Dockerfile"), read(f"{SCRIPT_DIR}/tools/Dockerfile")
    for where in ("/console/data", "/console/state", "/published/content", "/published/trust", "/published/status"):
        check(f"/rootfs{where}" in main and f" {where}" in helper, f"Dockerfile and {SCRIPT_DIR}/tools/Dockerfile: both must have {where}, because {STACK} mounts the same volume in both")
    check("chmod 0700 /rootfs/console /rootfs/console/data /rootfs/console/state /rootfs/key" in main, "Dockerfile: /key must be for the console alone (mode 0700)")
    check("chmod 0700 /console /console/data /console/state /sign " in helper, f"{SCRIPT_DIR}/tools/Dockerfile: the volumes with keys must have the mode 0700")

    # The README has both files to copy. They must be these.
    readme = read("README.md")
    for rel, kind in ((STACK, "yaml"), (STACK_ENV, "sh")):
        check(f"```{kind}\n{read(rel)}```" in readme, f"README.md: the text of {rel} in it is not the one of the file. Copy it over")


def check_compose() -> None:
    check_console_compose()
    check_stack()
    for rel in COMPOSE_FILES:
        try:
            doc = yaml.safe_load(read(rel))
        except yaml.YAMLError as err:
            check(False, f"{rel}: not valid YAML: {err}")
            continue
        services = (doc or {}).get("services", {})
        if not check("scanner" in services, f"{rel}: no service named scanner"):
            continue
        svc = services["scanner"]
        check(svc.get("command") == RUN_COMMAND, f"{rel}: command must be {RUN_COMMAND}")
        check(svc.get("read_only") is True, f"{rel}: read_only must be true")
        check(svc.get("cap_drop") == ["ALL"], f"{rel}: cap_drop must be [ALL]")
        check("no-new-privileges:true" in (svc.get("security_opt") or []), f"{rel}: no-new-privileges is missing")
        check(not svc.get("privileged"), f"{rel}: privileged must not be set")
        check("user" not in svc or str(svc["user"]).split(":")[0] != "0", f"{rel}: must not run as uid 0 by default")
        check("cap_add" not in svc, f"{rel}: cap_add must not be used")
        mounts = mounts_by_target(svc)
        check(re.match(r"^[0-9]+[mg]$", str(svc.get("mem_limit", ""))) is not None, f"{rel}: no mem_limit")
        for target in ("/config/provaset.yaml", "/trust", "/content"):
            if check(target in mounts, f"{rel}: no mount at {target}"):
                check(mounts[target].get("read_only") is True, f"{rel}: {target} must be read-only")
        for target in ("/data/state", "/data/reports"):
            check(target in mounts, f"{rel}: no volume at {target}")
        for target, m in mounts.items():
            src = str(m.get("source", ""))
            check("docker.sock" not in src, f"{rel}: the Docker socket must not be mounted")
            if target in ("/host", "/secrets/ssh", "/content"):
                check(m.get("read_only") is True, f"{rel}: {target} must be read-only")
        env = svc.get("environment") or []
        if isinstance(env, dict):
            check(all(v in (None, "") for v in env.values()), f"{rel}: environment must not carry values, only names")
        else:
            check(all("=" not in str(e) for e in env), f"{rel}: environment must not carry values, only names")

    host = yaml.safe_load(read("examples/host-rootfs/docker-compose.yml"))["services"]["scanner"]
    hm = mounts_by_target(host)
    check("/host" in hm and hm["/host"].get("source") == "/", "examples/host-rootfs: / must be mounted at /host")
    ssh = yaml.safe_load(read("examples/ssh/docker-compose.yml"))["services"]["scanner"]
    check("/secrets/ssh" in mounts_by_target(ssh), "examples/ssh: the secrets directory must be mounted at /secrets/ssh")


# --------------------------------------------------------------------------
# Example configurations
# --------------------------------------------------------------------------

CONFIG_KEYS = {
    "version": None,
    "content": {"source", "trust_dir", "state_dir", "pull_interval", "pull_jitter", "max_content_age"},
    "scan": {"interval", "jitter", "on_start", "strict", "threat_reports"},
    "ssh": {"key_file", "known_hosts_file"},
    "report": {"dir", "format"},
    "targets": None,
}
DURATION_KEYS = {("content", "pull_interval"), ("content", "pull_jitter"), ("content", "max_content_age"),
                 ("scan", "interval"), ("scan", "jitter")}
GO_DURATION = re.compile(r"^(0|([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+)$")
TARGET = re.compile(r"^(local:|rootfs:/\S+|docker:[A-Za-z0-9][A-Za-z0-9_.-]*|ssh://[^@\s/]+@[^\s/:]+(:[0-9]{1,5})?|https?://[^\s/]+(:[0-9]{1,5})?/?)$")
CONFIG_FILES = ["examples/provaset.yaml", "examples/host-rootfs/provaset.yaml", "examples/ssh/provaset.yaml"]


def check_configs() -> None:
    for rel in CONFIG_FILES:
        try:
            cfg = yaml.safe_load(read(rel))
        except yaml.YAMLError as err:
            check(False, f"{rel}: not valid YAML: {err}")
            continue
        if not check(isinstance(cfg, dict), f"{rel}: must be a mapping"):
            continue
        check(cfg.get("version") == 1, f"{rel}: version must be 1")
        check(set(cfg) <= set(CONFIG_KEYS), f"{rel}: unknown top-level keys {sorted(set(cfg) - set(CONFIG_KEYS))}")
        for section, allowed in CONFIG_KEYS.items():
            if allowed is None or section not in cfg:
                continue
            got = cfg[section]
            if check(isinstance(got, dict), f"{rel}: {section} must be a mapping"):
                check(set(got) <= allowed, f"{rel}: unknown keys in {section}: {sorted(set(got) - allowed)}")
                for key, value in got.items():
                    if (section, key) in DURATION_KEYS:
                        check(GO_DURATION.match(str(value)) is not None,
                              f"{rel}: {section}.{key} is not a Go duration: {value!r}")
        for key in ("source", "trust_dir", "state_dir", "pull_interval", "pull_jitter", "max_content_age"):
            check(key in cfg.get("content", {}), f"{rel}: content.{key} is missing")
        for key in ("interval", "jitter", "on_start", "strict"):
            check(key in cfg.get("scan", {}), f"{rel}: scan.{key} is missing")
        check(isinstance(cfg.get("scan", {}).get("strict"), bool), f"{rel}: scan.strict must be a boolean")
        targets = cfg.get("targets")
        if check(isinstance(targets, list) and targets, f"{rel}: targets must be a non-empty list"):
            for t in targets:
                check(isinstance(t, str) and TARGET.match(t) is not None, f"{rel}: not a target: {t!r}")
            if any(isinstance(t, str) and t.startswith("ssh://") for t in targets):
                check({"key_file", "known_hosts_file"} <= set(cfg.get("ssh", {})),
                      f"{rel}: ssh targets need ssh.key_file and ssh.known_hosts_file")
        text = read(rel)
        check(re.search(r"(password|passphrase|token)\s*:", text, re.I) is None, f"{rel}: must not hold a secret")

    # The reference example names every kind of target.
    main = yaml.safe_load(read("examples/provaset.yaml"))
    main_text = read("examples/provaset.yaml")
    targets = [t for t in main.get("targets", []) if isinstance(t, str)]
    for prefix in ("local:", "rootfs:", "ssh://", "http"):
        check(any(t.startswith(prefix) for t in targets), f"examples/provaset.yaml: no {prefix} target")
    check("docker:" in main_text, "examples/provaset.yaml: the docker: target kind is not mentioned")
    check(str(main["content"]["source"]).startswith("https://raw.githubusercontent.com/"),
          "examples/provaset.yaml: content.source must be a GitHub raw base URL placeholder")
    check(str(main["content"]["source"]).endswith("/content"), "examples/provaset.yaml: content.source must end in /content")
    host = yaml.safe_load(read("examples/host-rootfs/provaset.yaml"))
    check(host.get("targets") == ["rootfs:/host"], "examples/host-rootfs/provaset.yaml: the target must be rootfs:/host")


# --------------------------------------------------------------------------
# Scripts for the person who installs and tries the scanner
# --------------------------------------------------------------------------

SCRIPT_DIR = "scripts"
SCRIPT_NAMES = [
    "backup-console.sh", "change-master-key.sh", "check-machine.sh", "collect-results.sh", "get-version-data.sh", "install.sh", "make-signing-keys.sh", "prepare-target.sh",
    "reset-admin.sh", "restore-console.sh", "scan-image.sh", "scan-recorded.sh", "scan-ssh.sh", "scan-this-machine.sh", "scan-web.sh",
    "start-console.sh", "start-test-targets.sh", "stop-console.sh", "stop-test-targets.sh", "take-daily-checks.sh", "update-console.sh", "update-content.sh",
]
# The guide for the console names these as well.
CONSOLE_SCRIPTS = [
    "backup-console.sh", "change-master-key.sh", "get-version-data.sh", "reset-admin.sh", "restore-console.sh", "start-console.sh", "stop-console.sh", "update-console.sh",
]
# What no script may contain, whatever the reason.
SCRIPT_NEVER = [
    (re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(env\s+)?(ba|da)?sh\b"), "pipes a download into a shell"),
    (re.compile(r"\bcurl\b[^\n]*\s(-[a-zA-Z]*k[a-zA-Z]*|--insecure)\b"), "downloads without checking the certificate"),
    (re.compile(r"--no-check-certificate|--allow-unauthenticated|--allow-insecure-repositories|--force-yes|trusted=yes|--no-gpg-check|--nosignature", re.I),
     "switches the check of a package or certificate off"),
    (re.compile(r"--ssh-insecure-host-key|--probe-insecure-tls|--allow-unsigned|--accept-unverified-previous"), "switches a check of the scanner off"),
    (re.compile(r"StrictHostKeyChecking|UserKnownHostsFile", re.I), "changes how a host key is checked"),
    (re.compile(r"--privileged|--cap-add|docker\.sock"), "gives a container rights on the machine"),
    (re.compile(r"NOPASSWD|usermod\s+-aG\s+docker"), "gives an account the rights of an administrator"),
    (re.compile(r"chmod\s+(-R\s+)?(0?777|a\+rwx|o\+w)"), "opens files to everybody"),
    (re.compile(r"\beval\b"), "uses eval"),
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f?\s+(--\s+)?(/|~|\$HOME|\"\$HOME\"|\"?\$DATA_DIR\"?|\"?\$PROJECT_DIR\"?)(\s|$)"), "removes a whole home, data or project directory"),
]
# The lab on a Proxmox VE server. Two of these are pasted into the shell of that
# server, so each one works alone.
LAB_DIR = f"{SCRIPT_DIR}/proxmox"
LAB_SCRIPTS = {"create-lab.sh": "#!/bin/bash", "make-paste.sh": "#!/bin/sh", "remove-lab.sh": "#!/bin/bash"}
LAB_KEY = re.compile(r"\bssh-(?:ed25519|rsa) AAAA[A-Za-z0-9+/]{8}")
# The account of the lab has a key and no password, so its sudo cannot ask for one.
LAB_ALLOWED = {"create-lab.sh": 'sudo: "ALL=(ALL) NOPASSWD:ALL"'}
# None when it is not installed. The self-test sets it to None for most cases,
# because one run takes seconds.
SHELLCHECK = shutil.which("shellcheck")
SHELLCHECK_ARGS = ["--external-sources", "--source-path=SCRIPTDIR"]


def check_lab() -> None:
    """The scripts that build and remove the lab on a Proxmox VE server."""
    found = sorted(rel.rsplit("/", 1)[1] for rel in listed_files(LAB_DIR))
    check(found == sorted(LAB_SCRIPTS), f"{LAB_DIR}: expected {sorted(LAB_SCRIPTS)}, found {found}")
    page = read("docs/PROXMOX_LAB.md") if exists("docs/PROXMOX_LAB.md") else ""
    for name in found:
        rel, text = f"{LAB_DIR}/{name}", read(f"{LAB_DIR}/{name}")
        check((ROOT / rel).stat().st_mode & 0o111 == 0o111, f"{rel}: is not executable")
        check(text.startswith(LAB_SCRIPTS.get(name, "#!") + "\n# "), f"{rel}: must start with {LAB_SCRIPTS.get(name)} and a comment that says what it does")
        check(re.search(r"^set -eu(o pipefail)?$", text, re.M) is not None, f"{rel}: set -eu is missing")
        check("Exit code" in text and "--dry-run" in text, f"{rel}: the help text must name --dry-run and the exit codes")
        check(name in page, f"docs/PROXMOX_LAB.md: does not mention {name}")
        for pattern, what in SCRIPT_NEVER:
            hits = [line.strip()[:80] for line in re.sub(r"\\\n", " ", text).splitlines() if pattern.search(line) and line.strip() != LAB_ALLOWED.get(name)]
            check(not hits, f"{rel}: {what}: {hits[:1]}")
        if SHELLCHECK is not None:
            proc = subprocess.run([SHELLCHECK, "--format=gcc", str(ROOT / rel)], capture_output=True, text=True, timeout=120)
            check(proc.returncode == 0, f"{rel}: shellcheck: {proc.stdout.strip()[:400]}")
        # The key of a real lab stays out of the repository. make-paste.sh puts it into the block.
        check(LAB_KEY.search(text) is None, f"{rel}: holds a public key")


def check_scripts() -> None:
    found = sorted(rel.split("/", 1)[1] for rel in listed_files(SCRIPT_DIR) if re.match(rf"^{SCRIPT_DIR}/[^/]+\.sh$", rel))
    check(found == SCRIPT_NAMES, f"scripts: expected {SCRIPT_NAMES}, found {found}")
    guide = read("docs/VM_TESTING.md") if exists("docs/VM_TESTING.md") else ""
    shell_files = [f"{SCRIPT_DIR}/{name}" for name in found]
    libraries = [rel for rel in listed_files(f"{SCRIPT_DIR}/lib") + listed_files(f"{SCRIPT_DIR}/tools") if rel.endswith(".sh")]

    for rel in shell_files:
        text = read(rel)
        name = rel.split("/")[-1]
        check((ROOT / rel).stat().st_mode & 0o111 == 0o111, f"{rel}: is not executable")
        check(text.startswith("#!/bin/sh\n# "), f"{rel}: must start with #!/bin/sh and a comment that says what it does")
        check(re.search(r"^set -eu$", text, re.M) is not None, f"{rel}: set -eu is missing")
        block = text.split("\n", 1)[1].split("\nset -eu\n")[0]
        check(all(line.startswith("#") for line in block.splitlines()), f"{rel}: only the help text may stand before set -eu")
        for needed in ("--help", "Exit code"):
            check(needed in block, f"{rel}: the help text does not mention: {needed}")
        check("-h | --help)" in text, f"{rel}: has no --help")
        check(f"{SCRIPT_DIR}/{name}" in guide, f"docs/VM_TESTING.md: does not mention {SCRIPT_DIR}/{name}")
        if name in CONSOLE_SCRIPTS and exists("docs/CONSOLE_GUIDE.md"):
            check(f"{SCRIPT_DIR}/{name}" in read("docs/CONSOLE_GUIDE.md"), f"docs/CONSOLE_GUIDE.md: does not mention {SCRIPT_DIR}/{name}")
        if name not in ("prepare-target.sh", "make-signing-keys.sh"):  # the first is copied to another machine alone, the second needs no installation
            check('. "$SCRIPTS_DIR/lib/common.sh"' in text, f"{rel}: must use lib/common.sh")
    check("lib/common.sh" not in read(f"{SCRIPT_DIR}/prepare-target.sh"), f"{SCRIPT_DIR}/prepare-target.sh: must work as a single file")

    for rel in shell_files + libraries:
        lines = re.sub(r"\\\n", " ", read(rel)).splitlines()  # a continued command is one line
        for pattern, what in SCRIPT_NEVER:
            hits = [line.strip()[:80] for line in lines if pattern.search(line)]
            check(not hits, f"{rel}: {what}: {hits[:1]}")
        if not rel.endswith("/update-content.sh"):
            check("--allow-unreviewed" not in read(rel), f"{rel}: only update-content.sh may sign detections that no person has reviewed")
        shell = shutil.which("sh")
        if shell:
            proc = subprocess.run([shell, "-n", str(ROOT / rel)], capture_output=True, text=True, timeout=60)
            check(proc.returncode == 0, f"{rel}: syntax: {proc.stderr.strip()[:200]}")
    check("9DC858229FC7DD38854AE2D88D81803C0EBFCD88" in read(f"{SCRIPT_DIR}/install.sh"), f"{SCRIPT_DIR}/install.sh: must compare the key of the Docker repository with its fingerprint")

    # Every script that the guide or the README tells a person to start exists.
    for rel in ("docs/VM_TESTING.md", "docs/CONSOLE_GUIDE.md", "README.md"):
        if exists(rel):
            for name in sorted(set(re.findall(rf"\b{SCRIPT_DIR}/([a-z-]+\.sh)\b", read(rel)))):
                check(exists(f"{SCRIPT_DIR}/{name}"), f"{rel}: names {SCRIPT_DIR}/{name}, which does not exist")

    # The helper image: nothing but pinned packages, never root, a closed build context.
    ins = parse_dockerfile(read(f"{SCRIPT_DIR}/tools/Dockerfile"))
    users = [a.split(":")[0] for n, a in ins if n == "USER"]
    check(bool(users) and users[-1].isdigit() and users[-1] != "0", f"{SCRIPT_DIR}/tools/Dockerfile: USER must be a numeric id that is not 0")
    for n, a in ins:
        if n == "RUN" and re.search(r"\bpip\b.*\binstall\b", a):
            check("--require-hashes" in a and "-r /opt/provaset/requirements.lock" in a, f"{SCRIPT_DIR}/tools/Dockerfile: packages must be installed from the lock file with hashes")
        check(n != "ADD", f"{SCRIPT_DIR}/tools/Dockerfile: ADD is not used (COPY only)")
        if n == "COPY" and "--from=" not in a:
            for src in a.split()[:-1]:
                check(exists(src.rstrip("/")) or src.startswith(("pipeline/provaforge", "content/")), f"{SCRIPT_DIR}/tools/Dockerfile: COPY source {src} does not exist in the repository")
    ignore = [ln.strip() for ln in read(f"{SCRIPT_DIR}/tools/Dockerfile.dockerignore").splitlines() if ln.strip() and not ln.startswith("#")]
    check(bool(ignore) and ignore[0] == "*", f"{SCRIPT_DIR}/tools/Dockerfile.dockerignore: must start by excluding everything")
    check("**/*.private.json" in ignore, f"{SCRIPT_DIR}/tools/Dockerfile.dockerignore: must keep private keys out")

    if SHELLCHECK is None:
        note("shellcheck is not installed: the scripts were not linted")
        return
    for rel in shell_files + libraries:
        proc = subprocess.run([SHELLCHECK, *SHELLCHECK_ARGS, "--format=gcc", str(ROOT / rel)], capture_output=True, text=True, timeout=120)
        check(proc.returncode == 0, f"{rel}: shellcheck: {proc.stdout.strip()[:400]}")


# --------------------------------------------------------------------------
# Workflows
# --------------------------------------------------------------------------

# A tag can be moved to other code, a commit cannot. Some workflows hold a secret, and a run
# without a person merges when the others are green.
COMMIT_PINNED = re.compile(r"^actions/[A-Za-z0-9_-]+(/[a-z]+)?@[0-9a-f]{40}$")
LOCKED_INSTALL = re.compile(r"^python -m pip install --require-hashes --only-binary :all: --no-deps -r pipeline/requirements(-signing)?\.lock$")
WRITE_SCOPES_ALLOWED = {
    "ci.yml": set(),
    "content-release.yml": {"contents", "pull-requests"},
    "content-propose.yml": {"contents", "pull-requests"},
    "content-intel.yml": {"contents", "pull-requests"},
    "content-deliver.yml": {"contents"},
    "version-data.yml": {"contents", "pull-requests"},
    "image.yml": {"packages", "id-token", "attestations"},
    "lab-conditions.yml": set(),
    "lab-proof.yml": set(),
    "content-added.yml": {"contents"},
    "only-adds.yml": set(),
    "run-alive.yml": set(),
}
SECRETS_ALLOWED = {
    "ci.yml": set(),
    "content-release.yml": {"PROVAFORGE_SIGNING_KEY"},
    "content-propose.yml": {"ANTHROPIC_API_KEY"},
    "content-intel.yml": set(),
    "content-deliver.yml": set(),
    "version-data.yml": set(),
    "image.yml": set(),
    "lab-conditions.yml": set(),
    "lab-proof.yml": set(),
    "content-added.yml": {"PROVAFORGE_ADDING_KEY"},
    "only-adds.yml": set(),
    "run-alive.yml": set(),
}
# The step of a person: one look at the summary of changes, and a name. Nothing
# that runs by itself may take it, whatever terminal it pretends to have. There
# are too many ways to write the command, so the word itself is looked for, in
# any form: "approve", "approval.json", "content/approvals", "approval.record".
# What may stand in a workflow, a script or a recipe is listed line by line.
# A program that hides the word, for example in two halves, gets past this.
PERSONS_STEP = re.compile(r"approv", re.I)
WITH_THE_WORD = {
    r'''echo "- Version data under \"bundles\" names the person who approved it. The approvals are in content/approvals."''',
    r'''say "REMEMBER: this data is for tests. No person has approved it, and a finding that says \"exposed by"''',
    r'''[ "$releases" -eq 0 ] || say "  Version data ($releases files) is in it. Nobody has approved it, and every report says so."''',
    # The host key of a machine of the lab, in the console. No version data.
    r'''send "$keys/$(machine)" "$keys/$(machine)/decide" do=approve''',
    r'''is "the approval of the host key" "$STATUS" 303''',
    # The same about a device of the lab.
    r'''return facts.get("device", {}).get("approved")''',
}


def persons_step(text: str) -> str:
    """The first line that could take the step of a person, "" when there is none. A line that begins with # is a comment."""
    lines = (line.strip() for line in text.splitlines())
    return next((line for line in lines if PERSONS_STEP.search(line) and not line.startswith("#") and line not in WITH_THE_WORD), "")


def values(node: object):
    """Every text in a job but its names. A command can take its words from the environment."""
    if isinstance(node, dict):
        for key, item in node.items():
            if key != "name":
                yield str(key)
                yield from values(item)
    elif isinstance(node, list):
        for item in node:
            yield from values(item)
    else:
        yield str(node)


def check_persons_step() -> None:
    """Nothing but a person approves version data."""
    for rel in listed_files(".github/workflows"):
        doc = yaml.safe_load(read(rel)) or {}
        for job_name, job in (doc.get("jobs") or {}).items():
            line = next((found for text in values(job) if (found := persons_step(text))), "")
            check(not line, f"{rel.rsplit('/', 1)[1]}: job {job_name} approves version data. Only a person does that: {line[:120]}")
        check(not next((t for t in values(doc.get("env") or {}) if persons_step(t)), ""), f"{rel.rsplit('/', 1)[1]}: the environment approves version data. Only a person does that")
    for rel in [*listed_files("scripts"), *listed_files("lab")]:
        if rel.endswith((".sh", ".py")) and not rel.startswith("scripts/tests/"):
            line = persons_step(read(rel))
            check(not line, f"{rel}: approves version data. Only a person does that: {line[:120]}")
    # An approval holds for the bytes of a report, and git for Windows changes line ends unless it is told not to.
    check(exists(".gitattributes") and "/content/** -text" in read(".gitattributes").splitlines(), ".gitattributes: git must not change line ends below content/")
    # The function that writes the file belongs to the command that asks, and to nothing else.
    for rel in listed_files("pipeline/provaforge"):
        if rel.endswith(".py") and rel != "pipeline/provaforge/approval.py":
            text = read(rel)
            check(re.search(r"\bapproval\.record\b|\bapproval\s+import\b[^\n]*\b(record|\*)", text) is None, f"{rel}: only provaforge approve writes an approval")




def triggers(doc: dict) -> dict:
    # YAML 1.1 reads the key "on" as the boolean true.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {name: None for name in on}
    return on or {}


def walk_steps(doc: dict):
    for job_name, job in (doc.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            yield job_name, job, step


def version_data_kinds() -> tuple[str, list[str]]:
    """What signing takes as a file of version data: the expression, and the top of each kind below content/."""
    found = re.search(r'^BUNDLE_PATH_RE = re\.compile\(r"(.+)"\)$', read("pipeline/provaforge/signing.py"), re.M)
    if not check(found is not None, "pipeline/provaforge/signing.py: BUNDLE_PATH_RE is not where this check looks for it"):
        return "", []
    pattern = found.group(1).replace("(?:", "(")
    return pattern, [kind.split("/")[0].replace("\\", "") + ("/" if "/" in kind else "") for kind in pattern.removeprefix("^(").removesuffix(")$").split("|")]


def check_version_data_kinds(docs: dict) -> None:
    """A new kind of version data has to be known to every step that handles the files by name. One that forgets it stops
    each release, or lets nobody take a wrong file out."""
    pattern, kinds = version_data_kinds()
    if not pattern:
        return
    ignored = read(".gitignore").splitlines()
    for kind in kinds:
        check(f"/content/{kind}" in ignored, f".gitignore: content/{kind} is version data, which git must never hold")
    if "content-release.yml" in docs:
        doc, _text = docs["content-release.yml"]
        runs = {str(s.get("name", "")): str(s.get("run", "")) for job in doc["jobs"].values() for s in job["steps"]}
        copied = re.search(r"for part in ([^;]+); do", runs.get("Take the files over", ""))
        check(copied is not None and sorted(copied.group(1).split()) == sorted(k.rstrip("/") for k in kinds),
              f"content-release.yml: the step that takes the files over must copy every kind of version data: {' '.join(kinds)}")
        check(f"'{pattern}'" in runs.get("Check the inputs", ""), "content-release.yml: drop_bundles must take every kind of version data, with the expression of BUNDLE_PATH_RE")
    if "version-data.yml" in docs:
        doc, _text = docs["version-data.yml"]
        check(any(f"'{pattern}'" in str(s.get("run", "")) for job in doc["jobs"].values() for s in job["steps"]),
              "version-data.yml: accept_move must take every kind of version data, with the expression of BUNDLE_PATH_RE")


def check_workflows() -> None:
    wf_dir = ROOT / ".github" / "workflows"
    found = sorted(p.name for p in wf_dir.glob("*.y*ml"))
    check(found == sorted(WRITE_SCOPES_ALLOWED), f"workflows: expected {sorted(WRITE_SCOPES_ALLOWED)}, found {found}")
    docs = {}
    for name in found:
        text = (wf_dir / name).read_text(encoding="utf-8")
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as err:
            check(False, f"{name}: not valid YAML: {err}")
            continue
        docs[name] = (doc, text)
        on = triggers(doc)
        check("pull_request_target" not in on or name == "only-adds.yml", f"{name}: pull_request_target must not be used")

        # Permissions: declared at the top, nothing broader than read there,
        # and write scopes only where the workflow is allowed to have them.
        top = doc.get("permissions")
        check(top is not None, f"{name}: no top-level permissions")
        check(isinstance(top, dict), f"{name}: top-level permissions must be a mapping, not a shorthand")
        if isinstance(top, dict):
            check(all(v in ("read", "none") for v in top.values()), f"{name}: top-level permissions must not grant write")
        allowed = WRITE_SCOPES_ALLOWED.get(name, set())
        for job_name, job in (doc.get("jobs") or {}).items():
            perms = job.get("permissions")
            if perms is None:
                continue
            if check(isinstance(perms, dict), f"{name}: job {job_name} permissions must be a mapping"):
                writes = {k for k, v in perms.items() if v == "write"}
                check(writes <= allowed, f"{name}: job {job_name} grants write on {sorted(writes - allowed)}")
            check("timeout-minutes" in job, f"{name}: job {job_name} has no timeout-minutes")
        for job_name, job in (doc.get("jobs") or {}).items():
            check("timeout-minutes" in job, f"{name}: job {job_name} has no timeout-minutes")
            check(str(job.get("runs-on", "")).startswith("ubuntu-") and not str(job.get("runs-on")).endswith("latest"),
                  f"{name}: job {job_name} must name a runner image version")

        # Actions pinned by commit, first-party only.
        for job_name, _job, step in walk_steps(doc):
            uses = step.get("uses")
            if uses is None:
                continue
            check(COMMIT_PINNED.match(uses) is not None, f"{name}: {uses} is not pinned by commit")
            check(uses.startswith("actions/"), f"{name}: {uses} is not a first-party action")

        # Secrets only where expected, and only in the env of a step.
        used = set(re.findall(r"secrets\.([A-Za-z0-9_]+)", text))
        check(used <= SECRETS_ALLOWED.get(name, set()),
              f"{name}: uses secrets it should not: {sorted(used - SECRETS_ALLOWED.get(name, set()))}")
        check("secrets." not in json.dumps(doc.get("env", {})), f"{name}: a secret is set in workflow-level env")
        for job_name, job in (doc.get("jobs") or {}).items():
            check("secrets." not in json.dumps(job.get("env", {})), f"{name}: job {job_name} sets a secret in job-level env")
        for job_name, _job, step in walk_steps(doc):
            run = str(step.get("run", ""))
            check("${{ secrets." not in run and "${{secrets." not in run,
                  f"{name}: job {job_name} pastes a secret into a script")
            check(re.search(r"\$\{\{\s*(inputs|github\.event)\.", run) is None,
                  f"{name}: job {job_name} pastes an input or event field into a script")
            check("curl " not in run or "| sh" not in run, f"{name}: job {job_name} pipes a download into a shell")

    if "ci.yml" in docs:
        doc, text = docs["ci.yml"]
        on = triggers(doc)
        check("pull_request" in on and "push" in on, "ci.yml: must run on push and pull_request")
        for needle, what in (("go build ./...", "Go build"), ("make vet", "go vet"), ("go test", "Go tests"),
                             ("make pytest", "Python tests"), ("make lint-content", "content lint"),
                             ("make docker", "Docker build"), ("make check-packaging", "packaging check"),
                             ("make check-scripts", "script tests")):
            check(needle in text, f"ci.yml: {what} step is missing ({needle})")
        for _job_name, job in doc["jobs"].items():
            check(not job.get("permissions"), "ci.yml: no job may widen the read-only permissions")
        for _job_name, _job, step in walk_steps(doc):
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                check((step.get("with") or {}).get("persist-credentials") is False,
                      "ci.yml: checkout must set persist-credentials: false")

    # What runs next to a secret or a token that can write is fixed: actions
    # by commit, Python packages by hash, no cache that another run filled.
    for name in ("content-release.yml", "content-propose.yml", "content-intel.yml", "content-deliver.yml", "version-data.yml", "image.yml"):
        if name not in docs:
            continue
        for job_name, _job, step in walk_steps(docs[name][0]):
            uses = step.get("uses")
            if uses is not None:
                check(COMMIT_PINNED.match(uses) is not None, f"{name}: job {job_name}: {uses} must be pinned by commit")
            if str(uses).startswith("actions/setup-go@"):
                check((step.get("with") or {}).get("cache") is False, f"{name}: job {job_name}: setup-go must set cache: false")
            for line in str(step.get("run", "")).splitlines():
                if re.search(r"\b(pip|pipx|uv|npm|npx|apt-get)\b.*\binstall\b", line):
                    check(LOCKED_INSTALL.match(line.strip()) is not None,
                          f"{name}: job {job_name}: packages must be installed from a lock file with hashes: {line.strip()}")

    # Images come from the default branch only, and one job alone may publish.
    if "image.yml" in docs:
        doc, text = docs["image.yml"]
        on = triggers(doc)
        check(set(on) == {"push", "workflow_dispatch"} and (on.get("push") or {}).get("branches") == ["main"], "image.yml: only main may publish images")
        for job_name, job in doc["jobs"].items():
            check(job_name == "publish" or not job.get("permissions"), f"image.yml: job {job_name} may not write")
        check(doc["jobs"].get("publish", {}).get("if") == "github.ref == 'refs/heads/main'", "image.yml: publish must be tied to main")
        check("build_images " in text and "ready_key" in text, "image.yml: must build with the functions of scripts/lib/common.sh")
        check("publish latest tools-latest" in text and 'docker manifest inspect "$IMAGE:$VERSION"' in text, "image.yml: both images must get their tags as a pair, and a number that is published must stay what it is")

    # The rule for the run without a person. It has to come from the default branch, and nothing of a pull request may be started there.
    if "only-adds.yml" in docs:
        doc, text = docs["only-adds.yml"]
        check(set(triggers(doc)) == {"pull_request_target"}, "only-adds.yml: the rule must come from the default branch: pull_request_target and nothing else")
        for job_name, job, step in walk_steps(doc):
            check(not job.get("if"), f"only-adds.yml: job {job_name} must run for every pull request")
            uses = str(step.get("uses", ""))
            if uses:
                check(uses.startswith("actions/checkout@") and COMMIT_PINNED.match(uses) is not None and step.get("with") == {"persist-credentials": False}, "only-adds.yml: one checkout of the default branch, without a login, and no other action")
            else:
                check(str(step.get("run", "")).strip() == 'python3 -m provaforge.onlyadds --pull "$PULL" --repo "$REPO" --by "$BY"', "only-adds.yml: the program of the default branch judges, and nothing else runs")

    # Checks that no person has read: signed after a merge, with a key of their own.
    if "content-added.yml" in docs:
        doc, text = docs["content-added.yml"]
        on = triggers(doc)
        check(set(on) == {"push", "schedule", "workflow_dispatch"} and (on.get("push") or {}).get("branches") == ["main"], "content-added.yml: triggers must be push to main, schedule and workflow_dispatch")
        check({"content/added/**", "content/tests/**", "content/withdrawn.yaml"} <= set((on.get("push") or {}).get("paths") or []), "content-added.yml: a new check, a new test and a check that is taken back must each start it")
        first = str(doc["jobs"].get("check", {}).get("if", ""))
        check("vars.PROVAFORGE_ADDED_ENABLED == 'true'" in first and "github.event.repository.default_branch" in first, "content-added.yml: job check must be off by default and run on the default branch alone")
        for job_name, job in doc["jobs"].items():
            check(job_name == "check" or job.get("needs"), f"content-added.yml: job {job_name} must need the job before it")
            check(job_name == "deliver" or not job.get("permissions"), f"content-added.yml: job {job_name} may not write")
            check((job.get("environment") == "content-added") == (job_name == "sign"), f"content-added.yml: only job sign may use the environment content-added, found it on {job_name}")
            check("secrets." not in json.dumps(job) or job_name == "sign", f"content-added.yml: job {job_name} must not see a secret")
        for job_name, _job, step in walk_steps(doc):
            uses = str(step.get("uses", ""))
            check(not uses or COMMIT_PINNED.match(uses) is not None, f"content-added.yml: job {job_name}: {uses} must be pinned by commit")
            if job_name == "sign":
                check("setup-go" not in uses and "make " not in str(step.get("run", "")), "content-added.yml: the job with the key must not build or start the scanner")
            for line in str(step.get("run", "")).splitlines():
                if "pip install" in line:
                    check(LOCKED_INSTALL.match(line.strip()) is not None, f"content-added.yml: job {job_name}: packages must be installed from a lock file with hashes: {line.strip()}")

    check_version_data_kinds(docs)

    if "content-release.yml" in docs:
        doc, text = docs["content-release.yml"]
        on = triggers(doc)
        check(set(on) == {"push", "workflow_dispatch"}, f"content-release.yml: triggers must be push and workflow_dispatch, found {sorted(map(str, on))}")
        push = on.get("push") or {}
        check(push.get("paths") == ["content/detections/**", "content/platforms.json", "content/retired.json", "content/intel/tti.json", "content/intel/provaset.json", "content/approvals/*/approval.json"],
              f"content-release.yml: push must be limited to content/detections/**, content/platforms.json, content/retired.json, content/intel/tti.json, content/intel/provaset.json and the approvals, found {push.get('paths')}")
        check(push.get("branches") == ["main"], f"content-release.yml: push must be limited to the default branch, found {push.get('branches')}")
        check((doc.get("concurrency") or {}).get("cancel-in-progress") is False, "content-release.yml: runs must be serialised")
        jobs = doc.get("jobs") or {}
        if check(set(jobs) == {"index", "sign", "publish"}, f"content-release.yml: jobs must be index, sign and publish, found {sorted(jobs)}"):
            index, sign, publish = jobs["index"], jobs["sign"], jobs["publish"]
            index_text, publish_text = json.dumps(index), json.dumps(publish)
            sign_runs = "\n".join(str(s.get("run", "")) for s in sign["steps"])

            cond = " ".join(str(index.get("if", "")).split())
            check("vars.PROVAFORGE_RELEASE_ENABLED == 'true'" in cond, "content-release.yml: the repository variable switch is missing")
            check("default_branch" in cond, "content-release.yml: the job must be limited to the default branch")
            check("github-actions[bot]" in cond, "content-release.yml: the job must skip pushes made by the Actions bot")
            check(sign.get("needs") == "index" and "if" not in sign, "content-release.yml: sign must depend on index and on nothing that overrides it")
            check(publish.get("needs") == "sign" and "always()" not in str(publish.get("if", "")), "content-release.yml: publish must depend on sign")

            # The key: one job, behind an environment, with nothing else in it.
            check("secrets." not in index_text and "secrets." not in publish_text, "content-release.yml: only the sign job may see a secret")
            check(sign.get("environment") == "content-release", "content-release.yml: the sign job must use the content-release environment")
            check(index.get("permissions") == {"contents": "read"} == sign.get("permissions"),
                  "content-release.yml: the index and sign jobs must be read-only")
            key_steps = [s for s in sign["steps"] if "PROVAFORGE_SIGNING_KEY" in json.dumps(s)]
            check(1 <= len(key_steps) <= 2 and all("run" in s for s in key_steps),
                  "content-release.yml: the signing key may reach the presence check and the signing step only")
            check("setup-go" not in json.dumps(sign) and re.search(r"\b(make|go|npm|docker|curl)\b", sign_runs) is None,
                  "content-release.yml: the sign job may run Python and provaforge.signing only")
            installs = [ln.strip() for ln in sign_runs.splitlines() if "install" in ln]
            check(len(installs) == 1 and installs[0].endswith("pipeline/requirements-signing.lock"),
                  "content-release.yml: the sign job may install pipeline/requirements-signing.lock only")
            check("python -m provaforge.signing" in sign_runs, "content-release.yml: the sign job must sign with provaforge.signing")
            # What may be revoked comes from the person who started the run, never from the index job.
            signing = next((s for s in sign["steps"] if "python -m provaforge.signing" in str(s.get("run", ""))), {})
            named = signing.get("env") or {}
            check(named.get("IN_REVOKE") == "${{ inputs.revoke }}" and named.get("IN_UNREVOKE") == "${{ inputs.unrevoke }}"
                  and '--revoke "$IN_REVOKE"' in sign_runs and '--unrevoke "$IN_UNREVOKE"' in sign_runs and "needs." not in json.dumps(signing),
                  "content-release.yml: the signer must get the ids to revoke and to restore from the inputs of the run")

            # The files of version data come from the index job. Who approved them does not: that is read from the checkout.
            check('--content content --bundles "$RUNNER_TEMP/unsigned"' in sign_runs and named.get("IN_DROP") == "${{ inputs.drop_bundles }}" and '--drop-bundle "$IN_DROP"' in sign_runs,
                  "content-release.yml: the signer must read the approvals from the reviewed checkout, and what may be taken out from the inputs of the run")
            taken = [str((s.get("with") or {}).get("path", "")) for s in sign["steps"] if str(s.get("uses", "")).startswith("actions/download-artifact@")]
            check(bool(taken) and all(path.startswith("${{ runner.temp }}/") for path in taken), "content-release.yml: files of other jobs must stay out of the checkout that the signer reads")
            reads_only = re.compile(r'(if git rev-parse --verify --quiet "refs/remotes/origin/\$RELEASE_BRANCH" > /dev/null; then|git show "refs/remotes/origin/\$RELEASE_BRANCH:content/(index\.json(?:\.sig)?)" > "\$RUNNER_TEMP/earlier/\2")')
            check("cp " not in sign_runs and "mv " not in sign_runs and all(reads_only.fullmatch(ln.strip()) for ln in sign_runs.splitlines() if re.search(r"\bgit\b", ln)),
                  "content-release.yml: the sign job must not change the checkout before it signs")
            check(sign_runs.count("git show ") == 2 and '--pending "$RUNNER_TEMP/earlier"' in sign_runs and "pending" not in json.dumps([s.get("with") for s in sign["steps"]]),
                  "content-release.yml: the sign job must read the pending release itself")
            check(named.get("SKIP") == "${{ (inputs.skip_version_data || inputs.drop_bundles != '') && '--skip-version-data' || '' }}" and sign_runs.count("--skip-version-data") == 0,
                  "content-release.yml: only the person who starts the run may leave an approved batch out")

            order = [str(s.get("run", "")) for s in index["steps"]]
            lint = next((n for n, r in enumerate(order) if "make lint-content" in r), None)
            build = next((n for n, r in enumerate(order) if "make content-release-index" in r), None)
            check(lint is not None and build is not None and lint < build, "content-release.yml: content must be linted before it is signed")
            check("PENDING=" in (order[build] if build is not None else ""), "content-release.yml: the pending release must count for the next version")
            check(any("provaforge.cli collect --no-fetch --out" in r for r in order) and 'BATCH="$batch"' in (order[build] if build is not None else ""),
                  "content-release.yml: an approved batch must be collected and go into the index")

            check("index\\.json(\\.sig)?" in text, "content-release.yml: the guard on changed files is missing")
            runs = [str(s.get("run", "")) for s in publish["steps"]]
            verify = next((n for n, r in enumerate(runs) if "content pull --source content --trust content/keys" in r), None)
            pushed = next((n for n, r in enumerate(runs) if "git push" in r), None)
            check(verify is not None and pushed is not None and verify < pushed,
                  "content-release.yml: the new index must be verified with the scanner")
            check(verify is not None and 'select(.status != "current" or .skipped != null)' in runs[verify], "content-release.yml: a release with a file of version data that the scanner does not take must stop")
        check("gh pr create" in text, "content-release.yml: must open a pull request")
        check("--json number,isCrossRepository --jq '[.[] | select(.isCrossRepository | not)] | length'" in text, "content-release.yml: a pull request from a fork must not count as ours")
        check(re.search(r"git push[^\n]*\$DEFAULT_BRANCH", text) is None and "origin main" not in text,
              "content-release.yml: must never push to the default branch")

    if "content-deliver.yml" in docs:
        doc, text = docs["content-deliver.yml"]
        on = triggers(doc)
        check(set(on) == {"push", "workflow_dispatch"}, f"content-deliver.yml: triggers must be push and workflow_dispatch, found {sorted(map(str, on))}")
        push = on.get("push") or {}
        check(push.get("branches") == ["main"] and push.get("paths") == ["content/index.json", "content/index.json.sig"],
              f"content-deliver.yml: push must be limited to the signed index on the default branch, found {push}")
        check((doc.get("concurrency") or {}).get("cancel-in-progress") is False, "content-deliver.yml: runs must be serialised")
        check(set(doc["jobs"]) == {"deliver"}, f"content-deliver.yml: the only job must be deliver, found {sorted(doc['jobs'])}")
        cond = " ".join(str(doc["jobs"]["deliver"].get("if", "")).split())
        check("vars.PROVAFORGE_RELEASE_ENABLED == 'true'" in cond and "default_branch" in cond, "content-deliver.yml: the repository variable switch or the limit to the default branch is missing")
        runs = "\n".join(str(s.get("run", "")) for s in doc["jobs"]["deliver"]["steps"])
        check("provaforge.cli deliver --provaset-bin bin/provaset" in runs and "git push" not in runs,
              "content-deliver.yml: only provaforge deliver may push, because it checks the release first")

    if "version-data.yml" in docs:
        doc, text = docs["version-data.yml"]
        on = triggers(doc)
        check(set(on) == {"schedule", "workflow_dispatch"}, f"version-data.yml: triggers must be schedule and workflow_dispatch, found {sorted(map(str, on))}")
        check((doc.get("concurrency") or {}).get("cancel-in-progress") is False, "version-data.yml: runs must be serialised")
        if check(set(doc["jobs"]) == {"read", "offer"}, f"version-data.yml: jobs must be read and offer, found {sorted(doc['jobs'])}"):
            reads, offers = doc["jobs"]["read"], doc["jobs"]["offer"]
            cond = " ".join(str(reads.get("if", "")).split())
            check("vars.PROVAFORGE_VERSION_DATA_ENABLED == 'true'" in cond, "version-data.yml: the repository variable switch is missing")
            check("default_branch" in cond, "version-data.yml: the read job must be limited to the default branch")
            # The job that parses what others wrote has nothing to lose.
            check(reads.get("permissions") == {"contents": "read"}, "version-data.yml: the read job must be read-only")
            check("secrets." not in json.dumps(reads) and "github.token" not in json.dumps(reads) and "GITHUB_TOKEN" not in json.dumps(reads),
                  "version-data.yml: the read job must have no secret and no token")
            checkouts = [s for s in reads["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
            check(bool(checkouts) and all((s.get("with") or {}).get("persist-credentials") is False for s in checkouts), "version-data.yml: the read job must not keep the token in its checkout")
            runs = "\n".join(str(s.get("run", "")) for s in reads["steps"])
            # The same two programs as in scripts/get-version-data.sh, or the two ways give other data.
            check("provaforge.cli gather --work work/gather" in runs and "provaforge.cli bundle --content content --gathered work/gather" in runs and runs.index("provaforge.cli gather") < runs.index("provaforge.cli bundle"),
                  "version-data.yml: the makers must be asked before the batch is made, and the batch must take what they said")
            kept = [s for s in reads["steps"] if str(s.get("uses", "")).startswith("actions/cache")]
            check([str(s["uses"]).split("@")[0] for s in kept] == ["actions/cache/restore", "actions/cache/save"] and all((s.get("with") or {}).get("path") == "work/gather" for s in kept) and "always()" in str(kept[-1].get("if", "")),
                  "version-data.yml: what the makers said must be taken from the run before and kept for the next one, also when this one fails")
            check(offers.get("needs") in ("read", ["read"]) and "always()" not in str(offers.get("if", "")), "version-data.yml: offer must depend on read")
            fresh = [s.get("with") or {} for s in offers["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
            check(bool(fresh) and all(w.get("ref") == "${{ github.event.repository.default_branch }}" and w.get("fetch-depth") == 0 for w in fresh),
                  "version-data.yml: the offer job must check out the default branch of now with its history, and not the commit that the run began with")
            offer_runs = "\n".join(str(s.get("run", "")) for s in offers["steps"])
            check("provaforge.cli bundle" not in offer_runs and "make content-bundle" not in offer_runs, "version-data.yml: the job that can write must not read the public lists")
            check('provaforge.cli offer --bundles "$RUNNER_TEMP/batch"' in offer_runs and "git push" not in offer_runs, "version-data.yml: only provaforge offer may push, because it makes the report again first")
        check("provaforge.signing" not in text and "PROVAFORGE_SIGNING_KEY" not in text, "version-data.yml: must not reference the signing key")

    for name in ("content-deliver.yml", "version-data.yml"):
        if name in docs:
            check(re.search(r"git push[^\n]*(\$DEFAULT_BRANCH|\bmain\b)", docs[name][1]) is None, f"{name}: must never push to the default branch")

    if "content-propose.yml" in docs:
        doc, text = docs["content-propose.yml"]
        on = triggers(doc)
        check(set(on) == {"workflow_dispatch"}, f"content-propose.yml: the only trigger must be workflow_dispatch, found {sorted(map(str, on))}")
        check(doc.get("permissions") == {}, "content-propose.yml: top-level permissions must be empty")
        draft = doc["jobs"]["draft"]
        check("PROVAFORGE_PROPOSE_ENABLED" in str(draft.get("if", "")), "content-propose.yml: the repository variable switch is missing")
        check("confirm_spend" in str(draft.get("if", "")), "content-propose.yml: the spend confirmation is missing")
        check(draft.get("permissions") == {"contents": "read"}, "content-propose.yml: the draft job must be read-only")
        publish = doc["jobs"]["publish"]
        check(publish.get("needs") in ("draft", ["draft"]), "content-propose.yml: publish must depend on draft")
        check("ANTHROPIC_API_KEY" not in json.dumps(publish), "content-propose.yml: the publish job must not see the API key")
        check("PROVAFORGE_SIGNING_KEY" not in text, "content-propose.yml: must not reference the signing key")
        inputs = (on.get("workflow_dispatch") or {}).get("inputs") or {}
        check(inputs.get("confirm_spend", {}).get("default") is False, "content-propose.yml: confirm_spend must default to false")

    if "content-intel.yml" in docs:
        doc, text = docs["content-intel.yml"]
        on = triggers(doc)
        check(set(on) == {"schedule", "workflow_dispatch"}, f"content-intel.yml: triggers must be schedule and workflow_dispatch, found {sorted(map(str, on))}")
        check(len(on.get("schedule") or []) == 1 and re.fullmatch(r"[0-9]+ [0-9]+ \* \* \*", str(on["schedule"][0].get("cron", ""))) is not None,
              "content-intel.yml: the site is read at most once a day")
        check(doc.get("permissions") == {}, "content-intel.yml: top-level permissions must be empty")
        jobs = doc.get("jobs") or {}
        if check(set(jobs) == {"read", "propose"}, f"content-intel.yml: jobs must be read and propose, found {sorted(jobs)}"):
            read, propose = jobs["read"], jobs["propose"]
            cond = " ".join(str(read.get("if", "")).split())
            check("vars.PROVAFORGE_INTEL_ENABLED == 'true'" in cond, "content-intel.yml: the repository variable switch is missing")
            check("default_branch" in cond, "content-intel.yml: the job must be limited to the default branch")
            check(read.get("permissions") == {"contents": "read"}, "content-intel.yml: the read job must be read-only")
            check(propose.get("needs") == "read" and "always()" not in str(propose.get("if", "")), "content-intel.yml: propose must depend on read")
            runs = "\n".join(str(s.get("run", "")) for s in propose["steps"])
            check("actions/cache@" not in json.dumps(propose), "content-intel.yml: the job with a token that can write must not use a cache")
            check(re.search(r"provaforge\.cli|content-intel\b(?!/)|\bcurl\b", runs) is None, "content-intel.yml: the job with a token that can write must not read the site")
            check(0 <= runs.find("make lint-intel") < runs.find("git push"), "content-intel.yml: the links must be checked again before they are pushed")
        check(re.search(r"git push[^\n]*\$DEFAULT_BRANCH", text) is None and "origin main" not in text, "content-intel.yml: must never push to the default branch")


# --------------------------------------------------------------------------
# Makefile
# --------------------------------------------------------------------------

MAKE_TARGETS = [
    "all", "build", "test", "vet", "fmt-check", "schema-check", "lint-content", "pytest",
    "dev-keys", "content-release-dev", "docker", "e2e", "e2e-detections", "e2e-coverage", "demo", "clean",
    "lint-examples", "check-packaging", "check-scripts", "content-release", "content-release-index", "content-bundle", "content-lists", "sources-doc", "sources-check", "content-intel", "lint-intel", "approve-batch", "approve-version-data", "lock", "content-draft", "content-publish", "help",
]


def check_locks() -> None:
    """Both lock files pin every package by version and hash, and the signing one is a small part of the other."""
    pins: dict[str, dict[str, str]] = {}
    for rel in ("pipeline/requirements.lock", "pipeline/requirements-signing.lock"):
        if not check(exists(rel), f"missing file: {rel}"):
            return
        found: dict[str, str] = {}
        for entry in re.sub(r"\\\n", " ", read(rel)).splitlines():
            line = entry.split("#")[0].strip()
            if not line:
                continue
            m = re.match(r"^([A-Za-z0-9._-]+)==([A-Za-z0-9._+!-]+)(\s+--hash=sha256:[0-9a-f]{64})+$", line)
            if check(m is not None, f"{rel}: not pinned by version and hash: {line[:80]}"):
                found[m.group(1).lower()] = m.group(2)
        pins[rel] = found
    full, signing = pins["pipeline/requirements.lock"], pins["pipeline/requirements-signing.lock"]
    check(set(signing) == {"cryptography", "cffi", "pycparser"}, f"pipeline/requirements-signing.lock: more than cryptography needs: {sorted(signing)}")
    check(all(full.get(name) == version for name, version in signing.items()), "pipeline/requirements-signing.lock: other versions than pipeline/requirements.lock (run make lock)")
    if exists("pipeline/pyproject.toml"):
        block = re.search(r"^dependencies = \[(.*?)^\]", read("pipeline/pyproject.toml"), re.M | re.S)
        names = {n.lower() for n in re.findall(r'"([A-Za-z0-9_-]+)', block.group(1))} if block else set()
        check(bool(names) and names <= set(full), f"pipeline/requirements.lock: lacks {sorted(names - set(full))} (run make lock)")


def check_makefile() -> None:
    text = read("Makefile")
    for target in MAKE_TARGETS:
        check(re.search(rf"^{re.escape(target)}:", text, re.M) is not None, f"Makefile: target {target} is missing")
    joined = text.replace("\\\n", " ")
    phony = " ".join(re.findall(r"^\.PHONY:(.*)$", joined, re.M)).split()
    for target in MAKE_TARGETS:
        if target != "fmt-check" or "fmt-check" in phony:
            check(target in phony, f"Makefile: {target} is not declared .PHONY")

    # clean removes two fixed paths below the Makefile's own directory.
    m = re.search(r"^clean:[^\n]*\n((?:\t[^\n]*\n?)+)", text, re.M)
    if check(m is not None, "Makefile: clean has no recipe"):
        recipe = [ln.strip() for ln in m.group(1).splitlines() if ln.strip()]
        check(recipe == ['rm -f "$(ROOT)bin/provaset"', 'rm -rf "$(ROOT)dist"'],
              f"Makefile: clean must remove only the binary and dist, found {recipe}")
    # A target that approves is started by a person and by nothing else.
    for other in re.finditer(r"^([A-Za-z0-9_-]+):([^\n]*)\n((?:\t[^\n]*\n?)*)", text, re.M):
        if other.group(1) not in ("approve-batch", "approve-version-data"):
            check(not persons_step(other.group(2).replace("approve-batch approve-version-data", "") if other.group(1) == ".PHONY" else other.group(2) + "\n" + other.group(3)),
                  f"Makefile: target {other.group(1)} approves version data. Only a person does that")
    # No other recipe deletes.
    for other in re.finditer(r"^([A-Za-z0-9_-]+):[^\n]*\n((?:\t[^\n]*\n?)+)", text, re.M):
        if other.group(1) != "clean":
            check(re.search(r"\brm\b|\bgit clean\b|--delete\b", other.group(2)) is None,
                  f"Makefile: target {other.group(1)} must not delete anything")

    make = shutil.which("make")
    if make is None:
        note("make is not installed: the dry run of the targets was skipped")
        return
    for target in MAKE_TARGETS:
        proc = subprocess.run([make, "-n", "-C", str(ROOT), target], capture_output=True, text=True, timeout=120)
        check(proc.returncode == 0, f"Makefile: 'make -n {target}' failed: {proc.stderr.strip()[:200]}")


# --------------------------------------------------------------------------
# Documentation
# --------------------------------------------------------------------------

DASHES = {"\u2014": "em dash", "\u2013": "en dash", "\u2015": "horizontal bar"}
STRIDE_SECTIONS = ["Pipeline inputs", "Model provider", "Signing key", "Content repository",
                   "Distribution", "Scanner", "Credentials", "Targets"]
SECURITY_PHRASES = ["The Update Framework", "offline", "threshold", "rotation", "transparency log",
                    "two-person", "before parsing", "Roles"]
LIMITS_PHRASES = ["No real appliance was asked", "Programs were tried with written answers only", "Debian", "CC BY-SA 4.0", "Ubuntu", "Alpine",
                  "docs/SOURCES.md", "reviewed by a person", "named approver", "lab validation",
                  "not parity"]
RUNBOOK_PHRASES = ["Key generation", "First release", "Rotating", "Revoking", "verification fails"]
# What a person who installs it has to find on the first page, and what may not be left out there.
README_PHRASES = ["## Deploy it", "## What you need", "### Give Provaset access", "### Take the access away", "`-Undo`", "userdel provaset",
                  "Only scan machines that you own or may scan", "Never open the console to the internet",
                  "## What it does not do", "## What is not ready", "No person has approved a check or version data",
                  "no real appliance was asked", "on none that people use", "make build", "make e2e", "docs/LIMITS.md"]
COMMAND_LINE_PHRASES = ["rootfs:", "ssh://", "content pull", "Exit codes", "affected_exposure_unknown"]
DEVELOPING_PHRASES = ["make build", "make test", "make e2e", "make content-release-dev", "The review gate", "reviewed_by", "docs/LIMITS.md"]
# The pictures of the README, each one light and dark (lab/console_ui/pictures.js).
PICTURES = "docs/images"
ONE_PICTURE, ALL_PICTURES = 250_000, 2_000_000
# The link stands on a line of its own: <source> begins a block for GitHub, and behind <a><picture> on one line it falls out
# of the picture. Then nobody sees the dark one.
PICTURE = re.compile(r'(?:^<a href="([^"]+)">\n)?<picture>(.*?)</picture>', re.S | re.M)
# Top-level directories whose contents other builders own. A path under one
# of these that does not exist yet is reported as a note, not a failure.
OTHER_OWNERS = ("lab/", "pipeline/", "content/", "internal/", "cmd/", "bin/")
PATH_IN_TICKS = re.compile(r"`((?:docs|examples|scripts|schema|content|internal|cmd|lab|pipeline|\.github)/[A-Za-z0-9_./-]+)`")
MD_LINK = re.compile(r"\[[^\]]+\]\(([^)\s#]+)(?:#[^)]*)?\)")
FENCE = re.compile(r"^```([A-Za-z0-9_-]*)\n(.*?)^```", re.M | re.S)


def heading_anchors(text: str) -> set[str]:
    """The anchors that GitHub gives to the headings of a page."""
    out = set()
    for title in re.findall(r"^#{1,6} (.+)$", FENCE.sub("", text), re.M):
        out.add(re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-"))
    return out


def check_readme_page() -> None:
    """The pictures of the README: there, small, light and dark, with a text and a link to the large one, and none that nothing shows. And its links into a page."""
    if not exists("README.md"):
        return
    text = read("README.md")
    shown = set()
    for link, block in PICTURE.findall(text):
        dark = re.search(r'<source media="\(prefers-color-scheme: dark\)" srcset="([^"]+)">', block)
        light = re.search(r'<img src="([^"]+)" width="\d+" alt="([^"]*)">', block)
        if not check(bool(dark and light), f"README.md: a picture needs a dark <source> and an <img> with src, width and alt: {block.strip()[:120]}"):
            continue
        check(dark[1] == light[1].replace("-light.", "-dark.") != light[1], f"README.md: {light[1]} and {dark[1]} are not the same picture in light and dark")
        check(link == light[1], f"README.md: {light[1]}: GitHub makes it small and links no <picture>. Put <a href=\"{light[1]}\"> on the line before it")
        check(len(light[2]) >= 60, f"README.md: {light[1]}: the text for people who cannot see it is too short")
        shown |= {dark[1], light[1]}
    check(len(re.findall(r"<img\b|!\[", text)) == len(PICTURE.findall(text)), "README.md: a picture stands outside of <picture>, so it has no dark one")
    for rel in sorted(shown):
        if check(exists(rel), f"README.md: shows {rel}, which does not exist"):
            size = (ROOT / rel).stat().st_size
            check(size <= ONE_PICTURE, f"{rel}: {size} bytes, and a picture may have {ONE_PICTURE}")
    there = listed_files(PICTURES) if (ROOT / PICTURES).is_dir() else []
    for rel in there:
        check(rel in shown, f"{rel}: README.md does not show it")
    total = sum((ROOT / rel).stat().st_size for rel in there)
    check(total <= ALL_PICTURES, f"{PICTURES}: {total} bytes, and all pictures together may have {ALL_PICTURES}")
    for target, anchor in re.findall(r"\]\(([^)\s#]*)#([^)\s]+)\)", FENCE.sub("", text)):
        rel = target or "README.md"
        if not re.match(r"^[a-z][a-z0-9+.-]*:", rel) and exists(rel):
            check(anchor in heading_anchors(read(rel)), f"README.md: {rel} has no heading for #{anchor}")


def check_docs() -> None:
    for rel in REQUIRED_FILES:
        check(exists(rel), f"missing file: {rel}")

    for rel in owned_text_files():
        text = read(rel)
        for ch, label in DASHES.items():
            if ch in text:
                line = text[: text.index(ch)].count("\n") + 1
                check(False, f"{rel}:{line}: contains an {label}")
        check(True, "dash scan")
        check("\t" not in text or rel == "Makefile", f"{rel}: contains a tab character")
        check(text.endswith("\n"), f"{rel}: does not end with a newline")

    for rel in DOC_FILES:
        if not exists(rel):
            continue
        text = read(rel)
        base = (ROOT / rel).parent
        for lang, body in FENCE.findall(text):
            if lang == "json":
                try:
                    json.loads(body)
                except ValueError as err:
                    check(False, f"{rel}: a json block does not parse: {err}")
                else:
                    check(True, "json block")
            if lang in ("yaml", "yml"):
                try:
                    yaml.safe_load(body)
                except yaml.YAMLError as err:
                    check(False, f"{rel}: a yaml block does not parse: {err}")
                else:
                    check(True, "yaml block")
        prose = FENCE.sub("", text)
        for target in MD_LINK.findall(prose):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target):
                continue  # an absolute URL
            check((base / target).exists(), f"{rel}: link target does not exist: {target}")
        for path in sorted(set(PATH_IN_TICKS.findall(text))):
            clean = path.rstrip("/.")
            if "<" in clean or "*" in clean:
                continue
            if (ROOT / clean).exists():
                check(True, "path")
            elif clean.startswith(OTHER_OWNERS):
                note(f"{rel} names {clean}, which is not in this checkout")
            else:
                check(False, f"{rel}: names a path that does not exist: {clean}")

    if exists("docs/SECURITY.md"):
        sec = read("docs/SECURITY.md")
        for i, title in enumerate(STRIDE_SECTIONS, start=1):
            m = re.search(rf"^### 2\.{i} {re.escape(title)}\n(.*?)(?=^##+ |\Z)", sec, re.M | re.S)
            if check(m is not None, f"docs/SECURITY.md: STRIDE section 2.{i} {title} is missing"):
                letters = re.findall(r"^\| ([STRIDE]) \|", m.group(1), re.M)
                check(set(letters) == set("STRIDE"), f"docs/SECURITY.md: section 2.{i} {title} lacks rows for {sorted(set('STRIDE') - set(letters))}")
        steps = re.findall(r"^\| ([1-6]) \| ", sec, re.M)
        check(steps == ["1", "2", "3", "4", "5", "6"], "docs/SECURITY.md: the verification order must list steps 1 to 6 in order")
        for phrase in SECURITY_PHRASES:
            check(phrase.lower() in sec.lower(), f"docs/SECURITY.md: does not mention: {phrase}")
    for rel, phrases in (("docs/LIMITS.md", LIMITS_PHRASES), ("docs/RUNBOOK.md", RUNBOOK_PHRASES), ("README.md", README_PHRASES),
                         ("docs/COMMAND_LINE.md", COMMAND_LINE_PHRASES), ("docs/DEVELOPING.md", DEVELOPING_PHRASES)):
        if exists(rel):
            low = read(rel).lower()
            for phrase in phrases:
                check(phrase.lower() in low, f"{rel}: does not mention: {phrase}")

    # Clean room: the documentation makes no use of the excluded vendors'
    # material. Naming them in a rule is fine. Linking to them is not.
    for rel in owned_text_files():
        if rel == ".github/scripts/check_packaging.py":
            continue  # the list below is not a reference
        low = read(rel).lower()
        for host in ("tenable.com", "nessus.org", "qualys.com", "rapid7.com", "greenbone.net", "openvas.org"):
            check(host not in low, f"{rel}: refers to {host}")


def check_worked_example() -> None:
    rel = "examples/detections/PROVASET-EXAMPLE-0001.json"
    if not exists(rel) or not exists("docs/AUTHORING.md"):
        return
    try:
        det = json.loads(read(rel))
    except ValueError as err:
        check(False, f"{rel}: not valid JSON: {err}")
        return
    check(det.get("id") == "PROVASET-EXAMPLE-0001", f"{rel}: the id must match the file name")
    text = json.dumps(det)
    check("example.com" in text and "does not describe a real vulnerability" in det.get("summary", ""),
          f"{rel}: must be marked as synthetic")
    urls = re.findall(r"https?://[^\"\s]+", text)
    check(all(u.startswith("https://example.com/") for u in urls), f"{rel}: every URL must be under example.com")

    verdicts = {t["expect"]["verdict"] for t in det.get("tests", [])}
    for needed in ("exposed", "not_affected", "affected_not_exposed", "affected_exposure_unknown"):
        check(needed in verdicts, f"{rel}: no test expects {needed}")

    # Fragments in the guide must be the file's own values.
    guide = read("docs/AUTHORING.md")
    fragments = 0
    for lang, body in FENCE.findall(guide):
        if lang != "json":
            continue
        try:
            frag = json.loads(body)
        except ValueError:
            continue  # reported by check_docs
        if not isinstance(frag, dict):
            continue
        if set(frag) <= set(det):
            fragments += 1
            for key, value in frag.items():
                check(det[key] == value, f"docs/AUTHORING.md: the fragment for {key!r} differs from {rel}")
        elif {"name", "facts", "expect"} <= set(frag):
            fragments += 1
            check(frag in det.get("tests", []), f"docs/AUTHORING.md: the test fragment {frag.get('name')!r} is not in {rel}")
    check(fragments >= 6, f"docs/AUTHORING.md: expected at least 6 fragments of the worked example, found {fragments}")
    shown = set()
    for lang, body in FENCE.findall(guide):
        if lang == "json":
            try:
                frag = json.loads(body)
            except ValueError:
                continue
            if isinstance(frag, dict) and set(frag) <= set(det):
                shown |= set(frag)
    check(set(det) - shown == {"tests", "probes"}, f"docs/AUTHORING.md: fields of the example not shown: {sorted(set(det) - shown - {'tests', 'probes'})}")
    for test in det.get("tests", []):
        check(test["name"] in guide, f"docs/AUTHORING.md: the test {test['name']!r} is not in the table")

    # Validate against the repository schemas, as docs/API.md shows.
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError:
        note("jsonschema or referencing is not installed: schema validation of the worked example was skipped")
        return
    base = "https://provaset.example/schema/"
    schemas = [json.loads(p.read_text()) for p in sorted((ROOT / "schema").glob("*.schema.json"))]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
    validator = Draft202012Validator({"$ref": base + "detection.schema.json"}, registry=registry)
    errors = sorted(validator.iter_errors(det), key=lambda e: list(e.absolute_path))
    for err in errors[:10]:
        check(False, f"{rel}: schema: /{'/'.join(str(p) for p in err.absolute_path)}: {err.message[:160]}")
    check(not errors, f"{rel}: does not validate against schema/detection.schema.json")
    # The probe shown in the guide is a valid probe.
    probe_validator = Draft202012Validator({"$ref": base + "detection.schema.json#/$defs/probe"}, registry=registry)
    probes = 0
    for lang, body in FENCE.findall(guide):
        if lang != "json":
            continue
        try:
            frag = json.loads(body)
        except ValueError:
            continue
        if isinstance(frag, dict) and frag.get("protocol") == "http":
            probes += 1
            check(not list(probe_validator.iter_errors(frag)), "docs/AUTHORING.md: the probe example does not validate")
    check(probes == 1, f"docs/AUTHORING.md: expected one probe example, found {probes}")


# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a PEM private key"),
    (re.compile(r'"private_key"\s*:\s*"[A-Za-z0-9+/]{40,}={0,2}"'), "a provaset private key file"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}"), "an Anthropic API key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "a GitHub token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "an AWS access key id"),
]


def check_secrets() -> None:
    for rel in owned_text_files():
        text = read(rel)
        for pattern, label in SECRET_PATTERNS:
            check(pattern.search(text) is None, f"{rel}: looks like it contains {label}")
    gitignore = read(".gitignore") if exists(".gitignore") else ""
    check(".dev-keys/" in gitignore, ".gitignore: .dev-keys/ must be ignored")
    check(exists("examples/ssh/.gitignore") and "secrets/" in read("examples/ssh/.gitignore"),
          "examples/ssh/.gitignore: secrets/ must be ignored")


SECTIONS = [
    ("docs", check_docs),
    ("first page", check_readme_page),
    ("dockerfile", check_dockerfile),
    ("compose", check_compose),
    ("examples", check_configs),
    ("scripts", check_scripts),
    ("lab on Proxmox", check_lab),
    ("workflows", check_workflows),
    ("person's step", check_persons_step),
    ("makefile", check_makefile),
    ("worked example", check_worked_example),
    ("locks", check_locks),
    ("secrets", check_secrets),
]


def run(root: pathlib.Path) -> tuple[int, list[str], list[str], list[tuple[str, int]]]:
    """Run every section against the tree at root.

    Returns (number of checks, failures, notes, failures per section). The
    self-test in test_check_packaging.py calls this on mutated copies.
    """
    global ROOT, COUNT
    ROOT = pathlib.Path(root).resolve()
    COUNT = 0
    FAILURES.clear()
    NOTES.clear()
    per_section = []
    for name, fn in SECTIONS:
        before = len(FAILURES)
        try:
            fn()
        except FileNotFoundError as err:
            check(False, f"{name}: {err}")
        except Exception as err:  # a broken file must fail the check, not crash it
            check(False, f"{name}: could not be checked: {type(err).__name__}: {err}")
        per_section.append((name, len(FAILURES) - before))
    return COUNT, list(FAILURES), list(NOTES), per_section


def main(argv: list[str]) -> int:
    root = ROOT
    if len(argv) == 2 and argv[0] == "--root":
        root = pathlib.Path(argv[1])
    elif argv:
        print("usage: check_packaging.py [--root <directory>]")
        return 2
    count, failures, notes, per_section = run(root)
    for name, failed in per_section:
        print(f"{name:15s} {'ok' if failed == 0 else str(failed) + ' failed'}")
    for text in notes:
        print(f"note: {text}")
    for text in failures:
        print(f"FAIL: {text}")
    print(f"check_packaging: {count} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
