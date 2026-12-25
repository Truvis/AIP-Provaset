import pathlib, sys
p = pathlib.Path("/home/user/vscan/lab/e2e.py")
s = p.read_text()

def rep(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"expected {count} match(es), found {n}: {old[:110]!r}")
    s = s.replace(old, new)

def cut(start, end, new):
    """Replace from the start marker up to (not including) the end marker."""
    global s
    if s.count(start) != 1:
        sys.exit(f"start marker found {s.count(start)} times: {start!r}")
    i = s.index(start)
    j = s.index(end, i)
    s = s[:i] + new + s[j:]

# ---- state, records, workers ------------------------------------------------
rep('''        self.timings: dict[str, float] = {}
        self.containers: list[str] = []
        self.network_created = False
        self.broken: set[str] = set()  # fixtures that are not usable for verdict checks
        self.rootfs: dict[str, Path] = {}
''', '''        self.timings: dict[str, float] = {}
        self.network_created = False
        # Workers write to these two, each only the entry of its own fixture.
        self.broken: set[str] = set()  # fixtures that are not usable for verdict checks
        self.rootfs: dict[str, Path] = {}
        self.with_probes = 0  # detections in the content directory that have a probe
''')
rep('''        if seconds is not None:
            rec["seconds"] = round(seconds, 2)
        self.records.append(rec)
        return rec
''', '''        if seconds is not None:
            rec["seconds"] = round(seconds, 2)
        buffered = getattr(_buffer, "records", None)
        (self.records if buffered is None else buffered).append(rec)
        return rec

    # ---- workers ----------------------------------------------------------

    def usable(self) -> list[dict]:
        return [fx for fx in self.fixtures if fx["name"] not in self.broken]

    def per_fixture(self, fixtures: list[dict], work) -> None:
        """Run work(fixture) for every fixture, at most --jobs of them at a time.

        What a fixture records and logs is held back until every fixture
        before it is done. Checks of one fixture always run one after the
        other, so they cannot disturb each other.
        """

        def task(fx):
            _buffer.lines, _buffer.records = [], []
            try:
                work(fx)
                return _buffer.lines, _buffer.records
            finally:
                _buffer.lines = _buffer.records = None

        pool = ThreadPoolExecutor(max_workers=self.args.jobs)
        try:
            for future in [pool.submit(task, fx) for fx in fixtures]:
                lines, records = future.result()
                for line in lines:
                    log(line)
                self.records.extend(records)
        except BaseException:
            CHILDREN.stop()
            raise
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
''')
rep('''        log(f"docker server {out.strip()}, run id {self.run_id}")
''', '''        log(f"docker server {out.strip()}, run id {self.run_id}, {self.args.jobs} fixture(s) at a time")
''')
rep('''        if "rootfs" in self.args.modes or "ssh" in self.args.modes:
            code, _, err = run(["docker", "image", "inspect", self.args.image], timeout=30)
            if code != 0:
                raise LabError(f"scanner image {self.args.image} does not exist (build it with 'make docker'): {first_lines(err)}")
''', '''        if set(self.args.modes) - {"docker"}:
            code, _, err = run(["docker", "image", "inspect", self.args.image], timeout=30)
            if code != 0:
                raise LabError(f"scanner image {self.args.image} does not exist (build it with 'make docker'): {first_lines(err)}")
        for path in sorted((content / "detections").glob("*.json")):
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue  # judged by the scanner, which has to skip and report it
            if isinstance(doc, dict) and doc.get("probes"):
                self.with_probes += 1
''')

# ---- build ------------------------------------------------------------------
cut('''        if self.args.no_build:
            for fx in self.fixtures:
''', '''    # ---- start ------------------------------------------------------------
''', '''        if self.args.no_build:
            self.per_fixture(self.fixtures, self.check_image)
            return
        extra = self.build_settings()
        self.per_fixture(self.fixtures, lambda fx: self.build_one(fx, extra, context, build_logs))

    def check_image(self, fx: dict):
        code, _, err = run(["docker", "image", "inspect", self.image(fx)], timeout=30)
        if code != 0:
            self.broken.add(fx["name"])
            self.record("build", fx["name"], FAIL, expected="image exists", got="missing", detail=first_lines(err))
        else:
            self.record("build", fx["name"], PASS, expected="image exists", got="image exists", detail="--no-build")

    def build_one(self, fx: dict, extra: list[str], context: Path, build_logs: Path):
        t0 = time.monotonic()
        argv = ["docker", "build", *extra, "-f", str(context / fx["dockerfile"]), "-t", self.image(fx), str(context)]
        code, out, err = run(argv, timeout=self.args.build_timeout)
        seconds = time.monotonic() - t0
        (build_logs / f"{fx['name']}.log").write_text(
            "$ " + " ".join(shlex.quote(a) for a in argv) + "\\n" + out + err, encoding="utf-8"
        )
        if code != 0:
            self.broken.add(fx["name"])
            self.record(
                "build", fx["name"], FAIL, expected="build succeeds", got=f"exit {code}",
                detail=f"see {build_logs / (fx['name'] + '.log')}: " + first_lines((err or out)[-600:]), seconds=seconds,
            )
            log(f"build {fx['name']}: FAILED in {seconds:.1f} s")
        else:
            self.record("build", fx["name"], PASS, expected="build succeeds", got="built", seconds=seconds)
            log(f"build {fx['name']}: ok in {seconds:.1f} s")

''')

# ---- start ------------------------------------------------------------------
cut('''        for fx in self.fixtures:
            if fx["name"] in self.broken:
                continue
            name = self.container(fx)
            argv = [
                "docker", "run", "-d",
''', '''    def wait_ready(self''', '''        self.per_fixture(self.usable(), self.start_one)

    def start_one(self, fx: dict):
        name = self.container(fx)
        argv = [
            "docker", "run", "-d",
            "--name", name,
            "--hostname", fx["name"],
            "--network", self.network,
            "--network-alias", fx["name"],
            "--label", f"{LABEL_RUN}={self.run_id}",
            "--label", f"{LABEL_FIXTURE}={fx['name']}",
        ]
        if fx["privileged"]:
            argv.append("--privileged")
        for t in fx["tmpfs"]:
            argv += ["--tmpfs", t]
        argv.append(self.image(fx))
        t0 = time.monotonic()
        code, out, err = run(argv, timeout=120)
        if code != 0:
            self.broken.add(fx["name"])
            self.record("start", fx["name"], FAIL, expected="container starts", got=f"exit {code}", detail=first_lines(err))
            log(f"start {fx['name']}: FAILED")
            return
        ok, detail = self.wait_ready(fx, name)
        seconds = time.monotonic() - t0
        if ok:
            self.record("start", fx["name"], PASS, expected="ready", got="ready", seconds=seconds)
        else:
            self.broken.add(fx["name"])
            self.record("start", fx["name"], FAIL, expected="ready", got="not ready", detail=detail, seconds=seconds)
        log(f"start {fx['name']}: {'ready' if ok else 'NOT READY'} in {seconds:.1f} s")

''')

# ---- state ------------------------------------------------------------------
cut('''    def check_state(self):
''', '''    # ---- rootfs export ----------------------------------------------------
''', '''    def check_state(self):
        self.per_fixture(self.usable(), self.check_state_one)

    def check_state_one(self, fx: dict):
        name = self.container(fx)
        for st in fx["state"]:
            code, out, err = run(["docker", "exec", name, *st["argv"]], timeout=60)
            text = (out + err).strip()
            want_exit = int(st.get("exit", 0))
            problems = []
            if code != want_exit:
                problems.append(f"exit {code}, expected {want_exit}")
            if "equals" in st and text != str(st["equals"]):
                problems.append("output differs")
            if "contains" in st and str(st["contains"]) not in text:
                problems.append("expected text not found")
            if "not_contains" in st and str(st["not_contains"]) in text:
                problems.append("unexpected text found")
            want = st.get("equals", st.get("contains", "not: " + str(st.get("not_contains", ""))))
            # Output that is only searched can hold process ids and port
            # numbers that differ between runs, so it is shown on failure only.
            got = first_lines(text, 80) if problems or "equals" in st else "found" if "contains" in st else "not found"
            if problems:
                self.broken.add(fx["name"])
            self.record(
                "state", fx["name"], FAIL if problems else PASS,
                detection=st["name"], expected=str(want), got=got, detail="; ".join(problems),
            )

''')

# ---- export and mount -------------------------------------------------------
cut('''    def export_rootfs(self):
''', '''    # ---- ssh --------------------------------------------------------------
''', '''    def export_rootfs(self):
        self.rootfs_base.mkdir(parents=True, exist_ok=True)
        self.per_fixture(self.usable(), self.export_one)

    def export_one(self, fx: dict):
        t0 = time.monotonic()
        dest = self.rootfs_base / fx["name"]
        dest.mkdir()
        tmp = f"vscan-lab-{self.run_id}-export-{fx['name']}"
        try:
            # A container that is created and never started: the image at rest.
            must(
                ["docker", "create", "--name", tmp, "--label", f"{LABEL_RUN}={self.run_id}", self.image(fx)],
                what="creating the export container",
            )
            stats = self.unpack_export(tmp, dest)
            osr = parse_os_release(read_in_root(dest, "etc/os-release").decode("utf-8", "replace"))
            live = parse_os_release(must(["docker", "exec", self.container(fx), "cat", "/etc/os-release"]))
            same = (osr.get("ID"), osr.get("VERSION_ID")) == (live.get("ID"), live.get("VERSION_ID"))
            seconds = time.monotonic() - t0
            if not same:
                raise LabError(f"os-release in the export ({osr.get('ID')} {osr.get('VERSION_ID')}) differs from the container")
            self.rootfs[fx["name"]] = dest
            self.record(
                "export", fx["name"], PASS, mode="rootfs",
                expected="root filesystem exported", got=f"{osr.get('ID')} {osr.get('VERSION_ID')}",
                detail=f"{stats['files']} files, {stats['symlinks']} symlinks, {stats['skipped']} skipped", seconds=seconds,
            )
            log(f"export {fx['name']}: {stats['files']} files in {seconds:.1f} s")
        except (LabError, OSError, ValueError) as exc:
            self.record("export", fx["name"], FAIL, mode="rootfs", expected="root filesystem exported", got="failed", detail=first_lines(str(exc)))
            log(f"export {fx['name']}: FAILED: {first_lines(str(exc))}")

    @staticmethod
    def unpack_export(container: str, dest: Path) -> dict:
        """Pipe "docker export" into this script's --unpack mode.

        Unpacking is Python code that never waits, so threads would take
        turns at it. A process per fixture uses the CPUs that are there.
        """
        exporter = CHILDREN.start(["docker", "export", container], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            unpacker = CHILDREN.start(
                [sys.executable, Path(__file__).resolve(), "--unpack", dest],
                stdin=exporter.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                # Only the unpacker holds the pipe now, so the exporter ends if it does.
                exporter.stdout.close()
                out, unpack_err = unpacker.communicate()
            finally:
                CHILDREN.kill(unpacker)
                CHILDREN.forget(unpacker)
            export_err = exporter.stderr.read()
            code = exporter.wait()
        finally:
            CHILDREN.kill(exporter)
            exporter.wait()
            exporter.stderr.close()
            CHILDREN.forget(exporter)
        if unpacker.returncode != 0:
            raise LabError(f"unpacking the export failed: {first_lines(unpack_err.decode('utf-8', 'replace'))}")
        if code != 0:
            raise LabError(f"docker export failed: {first_lines(export_err.decode('utf-8', 'replace'))}")
        return json.loads(out)

    def check_rootfs_mount(self):
        """The export can be mounted read-only into a container with no network."""
        self.per_fixture([fx for fx in self.fixtures if fx["name"] in self.rootfs], self.check_mount_one)

    def check_mount_one(self, fx: dict):
        script = (
            "test -e /target/etc/os-release || test -L /target/etc/os-release || { echo missing; exit 1; }; "
            "if touch /target/.lab-write-probe 2>/dev/null; then echo writable; exit 1; fi; echo read-only"
        )
        code, out, err = run(
            [
                "docker", "run", "--rm", "--network", "none", "--user", self.user,
                "--label", f"{LABEL_RUN}={self.run_id}",
                "-v", f"{self.rootfs[fx['name']]}:/target:ro",
                "--entrypoint", "sh", self.image(fx), "-c", script,
            ],
            timeout=120,
        )
        ok = code == 0 and out.strip() == "read-only"
        self.record(
            "mount", fx["name"], PASS if ok else FAIL, mode="rootfs",
            expected="read-only", got=first_lines(out or err, 60),
            detail="" if ok else "the export could not be mounted read-only",
        )

''')

# ---- ssh --------------------------------------------------------------------
rep('''    def ssh_fixtures(self) -> list[dict]:
        return [fx for fx in self.fixtures if fx["ssh"] and fx["name"] not in self.broken]
''', '''    def ssh_fixtures(self) -> list[dict]:
        return [fx for fx in self.usable() if fx["ssh"]]
''')
cut('''        known_hosts: list[str] = []
        install = (
''', '''    # ---- scanner ----------------------------------------------------------
''', '''        host_keys: dict[str, list[str]] = {}
        self.per_fixture(fixtures, lambda fx: self.trust_one(fx, helper, public, host_keys))
        known_hosts = [line for fx in fixtures for line in host_keys.get(fx["name"], [])]
        (self.ssh_dir / "known_hosts").write_text("\\n".join(known_hosts) + "\\n", encoding="ascii")

    def trust_one(self, fx: dict, helper: str, public: str, host_keys: dict[str, list[str]]):
        """Install the public key in one fixture and collect its host keys."""
        install = (
            "umask 077; mkdir -p /root/.ssh && cat > /root/.ssh/authorized_keys && "
            "if id labscan >/dev/null 2>&1; then "
            "mkdir -p /home/labscan/.ssh && cp /root/.ssh/authorized_keys /home/labscan/.ssh/authorized_keys && "
            "chown -R labscan:labscan /home/labscan/.ssh; fi"
        )
        name = self.container(fx)
        try:
            must(["docker", "exec", "-i", name, "sh", "-c", install], input_bytes=public.encode("ascii"), what="installing the public key")
            # Host keys as the server holds them, read through docker exec.
            trusted = set()
            listing = must(["docker", "exec", name, "sh", "-c", "cat /etc/ssh/ssh_host_*_key.pub"])
            for line in listing.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    trusted.add((parts[0], parts[1]))
            # Host keys as seen over the lab network.
            code, scanned, err = run(
                [
                    "docker", "run", "--rm", "--network", self.network, "--label", f"{LABEL_RUN}={self.run_id}",
                    "--entrypoint", "ssh-keyscan", helper, "-T", "10", "-t", "rsa,ecdsa,ed25519", fx["name"],
                ],
                timeout=120,
            )
            lines = []
            for line in scanned.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[0] == fx["name"] and not line.startswith("#"):
                    lines.append(line.strip())
                    if (parts[1], parts[2]) not in trusted:
                        raise LabError(f"ssh-keyscan returned a {parts[1]} key that is not the container's host key")
            if code != 0 or not lines:
                raise LabError(f"ssh-keyscan found no host key: {first_lines(err)}")
            host_keys[fx["name"]] = lines
            self.record("ssh", fx["name"], PASS, mode="ssh", detection="host keys", expected="keyscan matches container", got=f"{len(lines)} keys")
        except LabError as exc:
            self.broken.add(fx["name"])
            self.record("ssh", fx["name"], FAIL, mode="ssh", detection="host keys", expected="keyscan matches container", got="failed", detail=first_lines(str(exc)))

    def check_ssh_login(self):
        """Log in from a second container with strict host key checking."""
        if self.ssh_dir is not None:
            self.per_fixture(self.ssh_fixtures(), self.check_login_one)

    def check_login_one(self, fx: dict):
        for user in dict.fromkeys([self.args.ssh_user, "labscan"]):
            code, out, err = run(
                [
                    "docker", "run", "--rm", "--network", self.network, "--label", f"{LABEL_RUN}={self.run_id}",
                    "-v", f"{self.ssh_dir}:/lab-ssh:ro",
                    "--entrypoint", "ssh", self.image(fx),
                    "-i", "/lab-ssh/id_ed25519",
                    "-o", "UserKnownHostsFile=/lab-ssh/known_hosts",
                    "-o", "GlobalKnownHostsFile=/dev/null",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "BatchMode=yes",
                    "-o", "IdentitiesOnly=yes",
                    "-o", "ConnectTimeout=10",
                    f"{user}@{fx['name']}", "id -un; cat /etc/hostname",
                ],
                timeout=120,
            )
            want = f"{user} {fx['name']}"
            got = " ".join(out.split())
            ok = code == 0 and got == want
            self.record(
                "ssh", fx["name"], PASS if ok else FAIL, mode="ssh", detection=f"login as {user}",
                expected=want, got=got or f"exit {code}", detail="" if ok else first_lines(err),
            )

    # ---- http -------------------------------------------------------------

    def check_http(self):
        """Each web server answers on the lab network with the banner it should have."""
        self.per_fixture([fx for fx in self.usable() if fx["http"]], self.check_http_one)

    def check_http_one(self, fx: dict):
        # A second container of the same image sends the request. These images
        # have bash and no HTTP client.
        port = fx["http"]["port"]
        script = (
            f"exec 3<>/dev/tcp/{fx['name']}/{port} && "
            f"printf 'GET / HTTP/1.1\\\\r\\\\nHost: {fx['name']}\\\\r\\\\nUser-Agent: vscan-lab-check\\\\r\\\\nConnection: close\\\\r\\\\n\\\\r\\\\n' >&3 && "
            "cat <&3"
        )
        code, out, err = run(
            [
                "docker", "run", "--rm", "--network", self.network, "--label", f"{LABEL_RUN}={self.run_id}",
                "--entrypoint", "bash", self.image(fx), "-c", script,
            ],
            timeout=60,
        )
        head = out.replace("\\r\\n", "\\n").split("\\n\\n", 1)[0].split("\\n")[1:]
        servers = [line.split(":", 1)[1].strip() for line in head if line.lower().startswith("server:")]
        got = ", ".join(servers) or f"no Server header (exit {code})"
        ok = servers == [fx["http"]["server"]]
        if not ok:
            self.broken.add(fx["name"])
        self.record(
            "http", fx["name"], PASS if ok else FAIL, mode="http", detection=f"banner on port {port}",
            expected=fx["http"]["server"], got=got, detail="" if ok else first_lines(err or out),
        )

    def http_requests(self, fx: dict) -> list[str]:
        """What the web server of a fixture has logged so far."""
        name = self.container(fx)
        log_file = fx["http"]["access_log"]
        # The official nginx image logs to standard output, which "docker logs" shows.
        argv = ["docker", "exec", name, "cat", log_file] if log_file else ["docker", "logs", name]
        code, out, err = run(argv, timeout=60)
        if code != 0:
            raise LabError(f"cannot read the access log of {fx['name']}: {first_lines(err)}")
        return access_log_requests(out)

    def check_requests(self, fx: dict, before: int, seconds: float = 5.0):
        """Judge what the scan sent, from the log of the server that received it."""
        deadline = time.monotonic() + seconds
        sent = self.http_requests(fx)[before:]
        while not sent and time.monotonic() < deadline:
            time.sleep(0.2)
            sent = self.http_requests(fx)[before:]
        limit = MAX_REQUESTS_PER_DETECTION * self.with_probes
        ok, got, detail = judge_requests(sent, limit)
        self.record(
            "requests", fx["name"], PASS if ok else FAIL, mode="http",
            expected=f"1 to {limit} GET, HEAD or OPTIONS requests", got=got, detail=detail,
        )

''')

# ---- scanner ----------------------------------------------------------------
rep('''        else:
            mapping = {"{target}": f"ssh://{self.args.ssh_user}@{fx['name']}:22", "{content}": "/content"}
''', '''        elif mode == "http":
            mapping = {"{target}": f"http://{fx['name']}:{fx['http']['port']}", "{content}": "/content"}
            base += ["--network", self.network]
            tail = []
        else:
            mapping = {"{target}": f"ssh://{self.args.ssh_user}@{fx['name']}:22", "{content}": "/content"}
''')
cut('''    def modes_for(self, fx: dict) -> list[str]:
''', '''    def check_facts(self, fx''', '''    def modes_for(self, fx: dict) -> list[str]:
        """The modes that apply to a fixture, whatever became of it in this run."""
        return [m for m in self.args.modes if (m != "ssh" or fx["ssh"]) and (m != "http" or fx["http"])]

    def scan_all(self):
        (self.out_dir / "reports").mkdir(parents=True, exist_ok=True)
        self.per_fixture(self.fixtures, self.scan_fixture)

    def scan_fixture(self, fx: dict):
        name = fx["name"]
        for mode in self.modes_for(fx):
            if name in self.broken or (mode == "rootfs" and name not in self.rootfs):
                self.not_scanned(fx, mode, "not run", "the fixture failed an earlier step")
                continue
            self.scan_one(fx, mode)

    def expectations(self, fx: dict, mode: str) -> dict:
        """Detection id to the accepted verdicts, or to the probe result for http."""
        verdicts = self.expected["fixtures"][fx["name"]]["verdicts"]
        if mode == "http":
            return {det: v["http"] for det, v in verdicts.items() if "http" in v}
        return {det: expected_for_mode(v, mode) for det, v in verdicts.items()}

    def not_scanned(self, fx: dict, mode: str, got: str, detail: str, seconds=None):
        """One error per expected verdict, so a scan that did not happen is never overlooked."""
        for det, exp in self.expectations(fx, mode).items():
            text = exp if isinstance(exp, str) else " | ".join(exp)
            self.record("verdict", fx["name"], ERROR, mode=mode, detection=det, expected=text, got=got, detail=detail, seconds=seconds)

    def scan_one(self, fx: dict, mode: str):
        name = fx["name"]
        detections = self.expected["detections"]
        entry = self.expected["fixtures"][name]
        reports_dir = self.out_dir / "reports"
        expected = self.expectations(fx, mode)
        requests_before = len(self.http_requests(fx)) if mode == "http" else 0
        t0 = time.monotonic()
        argv, env = self.scanner_argv(
            fx, mode, ["scan", "--target", "{target}", "--content", "{content}", "--format", "json", *self.args.scan_arg]
        )
        code, out, err = run(argv, timeout=self.args.scan_timeout, env=env)
        seconds = time.monotonic() - t0
        (reports_dir / f"{name}.{mode}.scan.json").write_text(out, encoding="utf-8")
        (reports_dir / f"{name}.{mode}.scan.stderr").write_text(err, encoding="utf-8")
        # Exit 0: no exposed or potential finding. Exit 1: findings. Both are a completed scan.
        if code not in (0, 1):
            self.not_scanned(fx, mode, f"exit {code}", first_lines(err or out), seconds)
            log(f"scan {name} [{mode}]: scanner exit {code}")
            return
        try:
            report = parse_json_output(out)
        except ValueError as exc:
            self.not_scanned(fx, mode, "no report", f"stdout is not JSON ({exc}): {first_lines(out, 120)}", seconds)
            log(f"scan {name} [{mode}]: no report")
            return
        if mode == "http":
            recs = compare_http_report(report, detections, expected)
        else:
            missing = {det: v["missing_facts"] for det, v in entry["verdicts"].items() if "missing_facts" in v}
            recs = compare_report(report, detections, expected, missing)
        # Exit code 1 if and only if an exposed or potential finding is listed.
        actionable = any(
            isinstance(f, dict) and f.get("verdict") in ("exposed", "potential")
            for t in report.get("targets", []) if isinstance(t, dict)
            for f in t.get("findings", []) or []
        ) if isinstance(report, dict) else False
        want_code = 1 if actionable else 0
        recs.append(
            check_record(
                "exit", PASS if code == want_code else FAIL, f"exit {want_code}", f"exit {code}",
                "" if code == want_code else "exit code does not match the findings in the report",
            )
        )
        for r in recs:
            self.record(r["kind"], name, r["status"], mode=mode, detection=r["detection"], expected=r["expected"], got=r["got"], detail=r["detail"], seconds=seconds if r is recs[0] else None)
        if mode == "http":
            self.check_requests(fx, requests_before)
        bad = sum(1 for r in recs if r["status"] in (FAIL, ERROR))
        log(f"scan {name} [{mode}]: {'ok' if not bad else str(bad) + ' problem(s)'} in {seconds:.1f} s")

        # An http target has probes only and no facts.
        if mode != "http" and not self.args.no_facts and entry["facts"]:
            self.check_facts(fx, mode, entry["facts"], reports_dir)

''')

# ---- observations -----------------------------------------------------------
cut('''        for fx in self.fixtures:
            if fx["name"] in self.broken:
                log(f"observe {fx['name']}: skipped''', '''    # ---- cleanup ----------------------------------------------------------
''', '''        self.per_fixture(self.fixtures, lambda fx: self.observe_one(fx, base / fx["name"]))

    def observe_one(self, fx: dict, dest: Path):
        if fx["name"] in self.broken:
            log(f"observe {fx['name']}: skipped, the fixture is not in its declared state")
            return
        if dest.exists():
            remove_tree(dest)
        dest.mkdir(parents=True)
        Observer(self, fx, dest).capture()
        log(f"observe {fx['name']}: written to {dest}")

''')

# ---- cleanup ----------------------------------------------------------------
cut('''    def cleanup(self):
''', '''# --------------------------------------------------------------------------
# Observations: what a read-only collector would see
''', '''    def own_containers(self) -> list[str]:
        """Every container of this run, by label: scanner and helper containers too."""
        _, out, _ = run(["docker", "ps", "-a", "--filter", f"label={LABEL_RUN}={self.run_id}", "--format", "{{.Names}}"], timeout=60)
        return sorted(out.split())

    def cleanup(self):
        CHILDREN.allow()
        names = self.own_containers()
        if self.args.keep:
            log("--keep: leaving containers, network and files in place")
            log(f"  containers: {' '.join(names) or '(none)'}")
            log(f"  network:    {self.network if self.network_created else '(none)'}")
            log(f"  rootfs:     {self.rootfs_base}")
            log(f"  ssh files:  {self.ssh_dir or '(none)'}")
            return
        problems = []
        if names:
            code, _, err = run(["docker", "rm", "-f", "-v", *names], timeout=300)
            if code != 0:
                problems.append(first_lines(err))
        if self.network_created:
            code, _, err = run(["docker", "network", "rm", self.network], timeout=60)
            if code != 0:
                problems.append(first_lines(err))
        if problems:
            log(f"clean-up is not complete, run lab/e2e.py --purge: {'; '.join(problems)}")
        if self.rootfs_base.exists():
            self.per_fixture(self.fixtures, lambda fx: remove_tree(self.rootfs_base / fx["name"]))
            remove_tree(self.rootfs_base)
        if self.ssh_dir is not None and self.ssh_dir.exists():
            remove_tree(self.ssh_dir)


''')

# ---- options and main -------------------------------------------------------
rep('''        description="Build the lab fixtures, scan them three ways and compare the verdicts with expected.yaml.",
''', '''        description="Build the lab fixtures, scan them up to four ways and compare the verdicts with expected.yaml.",
''')
rep('''help="scanner container image for the rootfs: and ssh:// targets (default: vscan:dev)")''', '''help="scanner container image for the rootfs:, ssh:// and http:// targets (default: vscan:dev)")''')
rep('''help="comma-separated scan modes: docker, rootfs, ssh (default: all)")
''', '''help="comma-separated scan modes: docker, rootfs, ssh, http (default: all)")
    p.add_argument("--jobs", type=int, default=min(MAX_DEFAULT_JOBS, os.cpu_count() or 1), metavar="N", help=f"fixtures handled at the same time (default: the number of CPUs, at most {MAX_DEFAULT_JOBS})")
''')
rep('''help="do everything that needs no scanner: build, start, state, export, ssh login")''', '''help="do everything that needs no scanner: build, start, state, export, ssh login, http banner")''')
rep('''    args = p.parse_args(argv)
    args.modes = [m for m in args.modes.split(",") if m]
''', '''    p.add_argument("--unpack", default=None, metavar="DIR", help=argparse.SUPPRESS)  # internal, see Lab.unpack_export
    args = p.parse_args(argv)
    if args.jobs < 1:
        p.error("--jobs must be at least 1")
    args.modes = [m for m in args.modes.split(",") if m]
''')
rep('''def main(argv=None) -> int:
    args = parse_args(argv)
    if args.purge:
''', '''def unpack(dest: Path) -> int:
    """The --unpack mode: a "docker export" stream on stdin, the statistics on stdout."""
    try:
        stats = extract_rootfs(sys.stdin.buffer, dest)
    except (LabError, OSError, tarfile.TarError) as exc:
        sys.stderr.write(f"{exc}\\n")
        return 2
    print(json.dumps(stats))
    return 0


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.unpack is not None:
        return unpack(Path(args.unpack))
    if args.purge:
''')
rep('''        expected = load_expected(Path(args.expected), [fx["name"] for fx in fixtures])
''', '''        expected = load_expected(Path(args.expected), fixtures)
''')
rep('''            phases += [("ssh setup", lab.setup_ssh), ("ssh login", lab.check_ssh_login)]
''', '''            phases += [("ssh setup", lab.setup_ssh), ("ssh login", lab.check_ssh_login)]
        if "http" in args.modes:
            phases.append(("http banner", lab.check_http))
''')
rep('''    lab.cleanup()
    lab.timings["total"] = round(time.monotonic() - started, 1)
''', '''    t0 = time.monotonic()
    lab.cleanup()
    lab.timings["clean-up"] = round(time.monotonic() - t0, 1)
    lab.timings["total"] = round(time.monotonic() - started, 1)
''')
rep('''        "modes": args.modes,
        "binary"''', '''        "modes": args.modes,
        "jobs": args.jobs,
        "binary"''')
p.write_text(s)
print("ok")
