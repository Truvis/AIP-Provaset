#!/usr/bin/env python3
"""Prove a real test on machines that are started for it (docs/REAL_TESTS.md section 8).

  lab/realtests/prove.py --provaset bin/provaset redis-no-login [kernel-bpf ...]

Reads states/<test>.yaml: which machines there are, how each one is made, and what the test
has to say there. For a test that a run without a person has made there is no such file. Its
machines stand in its proof, as data, and are made from there. For each state it
  1. makes the machine: a container from a Dockerfile here, or a virtual machine (vm/),
  2. asks with "provaset try",
  3. scans with "provaset scan", with the detections of detections/ and the test, to see
     whether the flaw is found there and whether the test then runs by itself. A program that
     is in no package is found by version data ("rows"), and then all of it goes to the
     scanner as a release that is signed for this run,
  4. in the states with "row: true" asks 200 times in a row and reads the logs of the machine
     before and after.
The result goes to content/tests/<test>.proof.json. Whatever does not fit is said, and then
no proof is written. Nothing is asked but what was started here.
"""
import argparse, collections, datetime, gzip, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, time

import yaml

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PREFIX = os.environ.get("REALTESTS_PREFIX", "provaset-rt-")  # of the containers and images, when several people prove on one machine
RUNS = 200
# What an administrator would take for an attack or a fault. Lines of the login of the scan
# are named in the file of the states, and count apart.
ALARM = re.compile(r"error|denied|den(y|ied)|fail|attack|warn|invalid|illegal|refus|exploit|segfault|oops|\bBUG\b|violation|abort|corrupt|malformed|bad |unexpected|terminat|panic|suspicious|not allowed", re.I)


def sh(*argv, check=True, text=None, timeout=900):
    r = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(argv)[:300]}\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    return r


class Container:
    """One machine in a container. Its commands run as root."""

    tags = set()

    def __init__(self, name, state, key):
        self.name = PREFIX + name
        sh("docker", "rm", "-f", self.name, check=False)
        base = state.get("image", "debian12")
        image = base if ":" in base or "/" in base else self.base(base)
        self.made = [f"docker: {base}.Dockerfile" if image != base else f"docker: {base}"]
        install = state.get("install", [])
        if install:
            self.made += install
            # One layer, so that a disk with little room is enough
            steps = " && ".join("{ " + x + "; }" for x in install)
            lines = ["FROM " + image, "RUN " + steps]
            tag = PREFIX + "s-" + hashlib.sha256("\n".join(lines).encode()).hexdigest()[:12]
            if sh("docker", "image", "inspect", tag, check=False).returncode:
                # Behind a proxy that looks into TLS its certificate is at hand for curl while the image is made. It stays out of the image.
                bundle = os.environ.get("LAB_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or ""
                secret = ["--secret", f"id=lab_ca,src={bundle}"] if bundle and pathlib.Path(bundle).is_file() else []
                if secret:
                    lines[1] = f"RUN --mount=type=secret,id=lab_ca export CURL_CA_BUNDLE=/run/secrets/lab_ca && {steps}"
                sh("nice", "-n", "15", "docker", "build", "-q", *secret, "-t", tag, "-", text="\n".join(lines))
            Container.tags.add(tag)
            image = tag
        sh("docker", "run", "-d", "--name", self.name, *state.get("docker", []), image, "sh", "-c", "sleep 7200")
        if ":" in base or "/" in base:  # a tag can be moved, so the proof names the very image
            digest = sh("docker", "image", "inspect", "-f", "{{join .RepoDigests \" \"}}", base, check=False).stdout.strip()
            self.made[0] += f" ({digest.split()[0].rpartition('@')[2]})" if digest else " (made on this computer)"
        self.run("umask 022; mkdir -p /home/scan/.ssh /run/sshd && cat > /home/scan/.ssh/authorized_keys && chown -R scan /home/scan/.ssh && chmod 700 /home/scan/.ssh", text=key)
        for x in state.get("start", ["/usr/sbin/sshd -E /var/log/sshd.log"]):
            self.made.append(x)
            self.run(x)
        self.address = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", self.name).stdout.strip()
        self.ssh = f"ssh://scan@{self.address}"

    @staticmethod
    def base(name):
        tag = PREFIX + name
        sh("nice", "-n", "15", "docker", "build", "-q", "-t", tag, "-f", str(HERE / f"{name}.Dockerfile"), str(HERE), timeout=1800)
        return tag

    def run(self, command, text=None, check=True):
        return sh("docker", "exec", *(["-i"] if text is not None else []), self.name, "sh", "-c", command, text=text, check=check).stdout

    def cpu_us(self):
        for line in self.run("cat /sys/fs/cgroup/cpu.stat 2>/dev/null || cat /sys/fs/cgroup/cpuacct/cpuacct.usage", check=False).splitlines():
            if line.startswith("usage_usec"):
                return int(line.split()[1])
            if line.isdigit():
                return int(line) // 1000
        return None

    def close(self):
        sh("docker", "rm", "-f", self.name, check=False)

    @staticmethod
    def forget():
        """Removes the images that this run made, and keeps the base."""
        for tag in Container.tags:
            sh("docker", "rmi", tag, check=False)
        Container.tags.clear()


class Guest:
    """One virtual machine (vm/start.sh). It is shared by all states with the same kernel."""

    running = {}

    def __init__(self, name, state, key):
        which = state["vm"]
        if which not in Guest.running:
            for other in list(Guest.running):
                Guest.running.pop(other)
                sh("docker", "rm", "-f", PREFIX + "vm-" + other, check=False)
            print("  starting", which, flush=True)
            out = sh("bash", str(HERE / "vm" / "start.sh"), which, os.environ["RT_KEY"], timeout=1200).stdout
            Guest.running[which] = out.split()[-1]
        self.address = Guest.running[which]
        self.made = [f"lab/realtests/vm/start.sh {which}"]
        for x in state.get("start", []):
            self.made.append(x)
            self.run(x)
        self.ssh = f"ssh://scan@{self.address}:2222"

    def run(self, command, text=None, check=True):
        return sh("ssh", "-F", "none", "-i", os.environ["RT_KEY"], "-p", "2222", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                  f"root@{self.address}", command, text=text, check=check, timeout=900).stdout

    def cpu_us(self):
        return None

    def close(self):
        pass


def plain(line):
    """A line of a log without what differs from line to line."""
    line = re.sub(r"[^\x20-\x7e]+", " ", line).strip()
    line = re.sub(r"\b[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", "UUID", line)
    line = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "ADDRESS", line)
    line = re.sub(r"SHA256:[A-Za-z0-9+/=]+", "SHA256:KEY", line)
    line = re.sub(r"0x[0-9a-f]+|\b[0-9a-f]{12,}\b", "X", line)
    return re.sub(r"\d+", "N", line)[:300]


def read_logs(machine, logs):
    lines = []
    for x in logs:
        lines += machine.run(x if " " in x else f"cat {x} 2>/dev/null || true", check=False).splitlines()
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tests", nargs="+")
    ap.add_argument("--provaset", default=str(ROOT / "bin" / "provaset"))
    ap.add_argument("--only", help="a part of the name of the states to run. Writes no proof")
    ap.add_argument("--keep", action="store_true", help="leave the machines")
    ap.add_argument("--leave", type=pathlib.Path, metavar="FILE", help="leave the machines for somebody who attacks the test, and write into FILE where they are and with which key one logs in. They end by themselves after two hours")
    ap.add_argument("--states", type=pathlib.Path, default=HERE / "states", help="the directory with <test>.yaml. A run that may not write here keeps them in its work directory, and the proof has the commands")
    ap.add_argument("--rows", type=pathlib.Path, metavar="FILE", help="version data about a program that is in no package, in the form of a release (rows/programs-all.jsonl, also packed as .gz). Of it the lines about the flaws of the test are used and kept in the proof. Without it the description of the machines has them, or the detections alone count")
    ap.add_argument("--detection", type=pathlib.Path, action="append", default=[], help="one more detection that the scan uses, for a flaw that is not in detections/")
    args = ap.parse_args()
    args.left = []
    args.keep = args.keep or args.leave is not None
    work = pathlib.Path(tempfile.mkdtemp(prefix="realtests-"))
    key = work / "key"
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "scan", "-f", str(key))
    os.environ["RT_KEY"] = str(key)
    failed = []
    for name in args.tests:
        try:
            if not prove(name, args, work, key):
                failed.append(name)
        except SystemExit as e:
            print("  STOPPED", e, flush=True)
            failed.append(name)
        finally:
            if not args.keep:
                Container.forget()
                for which in list(Guest.running):
                    if len(args.tests) == 1 or name == args.tests[-1]:
                        sh("docker", "rm", "-f", PREFIX + "vm-" + which, check=False)
    if args.leave:
        args.leave.parent.mkdir(parents=True, exist_ok=True)
        args.leave.write_text(json.dumps({"key": str(key), "machines": args.left}, indent=2) + "\n")
        print(f"  {len(args.left)} machines are left: {args.leave}", flush=True)
    else:
        shutil.rmtree(work, ignore_errors=True)
    if failed:
        raise SystemExit("not proven: " + ", ".join(failed))


# Words for "docker run" that the description of a machine may have when it comes out of a proof. A proof is a file that
# somebody else wrote, and "--privileged" or "-v /:/host" in it would hand over the computer that repeats it.
HARMLESS = {("--security-opt", "seccomp=unconfined"), ("--security-opt", "apparmor=unconfined"), ("--cap-add", "SYS_PTRACE"), ("--init",)}


def machines_of(name, states):
    """The machines of a test: from the file of states, else from the proof of the test."""
    file, proof = states / f"{name}.yaml", ROOT / "content" / "tests" / f"{name}.proof.json"
    if file.is_file():
        return yaml.safe_load(file.read_text())
    spec = json.loads(proof.read_text()).get("machines") if proof.is_file() else None
    if not spec:
        raise SystemExit(f"{file} is not there, and the proof of {name} does not say how its machines are made")
    for state in spec["states"]:
        words = list(state.get("docker", []))
        while words:
            found = next((one for one in HARMLESS if tuple(words[:len(one)]) == one), None)
            if found is None:
                raise SystemExit(f"{name}, {state['name']}: the proof wants \"{' '.join(map(str, words[:2]))}\" for docker run, and a machine out of a proof does not get that. Read it, and write the file of states yourself")
            words = words[len(found):]
        if "vm" in state and state["vm"] not in ("debian12-old", "debian12-new", "debian13-new"):
            raise SystemExit(f"{name}, {state['name']}: there is no virtual machine {state['vm']}")
    print(f"  the machines of {name} come out of its proof. Their commands run inside of them", flush=True)
    return spec


def about(path, ids):
    """[head, lines] of a file with version data: what it says about these flaws, and nothing else of it. A flaw is named there without "CVE-"."""
    raw = path.read_bytes()
    head, *lines = (gzip.decompress(raw) if path.suffix == ".gz" else raw).decode().splitlines()
    short, out = {one.removeprefix("CVE-") for one in ids}, [head]

    def cut(value):
        """Every list of flaws in it with these ones alone, and nothing of what is empty then."""
        if isinstance(value, list):
            if all(isinstance(x, str) for x in value):
                return [x for x in value if x in short]
            return [x for x in map(cut, value) if x.get("ids")]
        if "ids" in value:
            return value | {"ids": cut(value["ids"])}
        return {k: v for k, v in ((k, cut(v)) for k, v in value.items()) if v}

    for line in lines:
        row = json.loads(line)
        said = {k: v for k, v in ((k, cut(v)) for k, v in row.items() if isinstance(v, (list, dict))) if v}
        if said:
            out.append(json.dumps({k: v for k, v in row.items() if isinstance(v, str)} | said))
    if len(out) == 1:
        raise SystemExit(f"{path} names none of {', '.join(sorted(ids))}")
    return out


def release(content, test, rows):
    """Turns the directory into a release: an index, the version data, the test, and a key that lives as long as this run. The
    scanner takes version data from a signed release only, and it reads this one like every other."""
    sys.path.insert(0, str(ROOT / "pipeline"))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from provaforge import platforms, signing
    from provaforge.bundles import files
    from provaforge.util import rfc3339, sha256_hex, utc_now

    key, now = signing.SigningKey("dev-proof", Ed25519PrivateKey.generate()), utc_now()
    head = json.loads(rows[0])
    entries = []
    for path in sorted((content / "detections").glob("*.json")):
        raw = path.read_bytes()
        entries.append({"id": path.stem, "path": f"detections/{path.name}", "sha256": sha256_hex(raw), "size": len(raw), "tier": json.loads(raw)["validation"]["tier"]})
    bundle = files.write(content, f"rows/{head['distro']}-{head['release']}.jsonl.gz", ("\n".join(rows) + "\n").encode(), len(rows) - 1, head, complete=False)
    index = {"schema_version": "1.6", "content_version": 1, "generated_at": rfc3339(now), "expires_at": rfc3339(now + datetime.timedelta(days=2)), "min_engine": "0.5.0",
             "entries": entries, "bundles": [bundle], "revoked": [], "revoked_rows": [], "platforms": platforms.load(ROOT / "content")}
    raw = (json.dumps(index) + "\n").encode()
    signing.write_signed_index(content, raw, signing.signature_document(key, raw))
    (content / "keys").mkdir(exist_ok=True)
    (content / "keys" / f"{key.key_id}.json").write_text(json.dumps(key.public_document()))
    tests = (json.dumps({"schema_version": "1.0", "holds": "real-tests", "index_sha256": sha256_hex(raw), "min_engine": "0.5.0", "tests": [test]}) + "\n").encode()
    (content / "real-tests.json").write_bytes(tests)
    (content / "real-tests.json.sig").write_text(json.dumps(signing.signature_document(key, tests)))


def missed(ids, seen):
    """What to say about the flaws of a test that no machine of it has: the test was never tried for them."""
    return [f"{one}: the scanner found it on no machine, so nothing was proven for it. Give its detection with --detection, and a machine that has the flaw" for one in sorted(ids - seen)]


def prove(name, args, work, key):
    spec = machines_of(name, args.states)
    file = ROOT / "content" / "tests" / f"{name}.json"
    raw = file.read_bytes()
    test = json.loads(raw)
    content = work / f"content-{name}"
    shutil.copytree(HERE / "detections", content / "detections", dirs_exist_ok=True)
    for flaw in test["flaws"]:  # what the daily run has built, for a flaw that is not in detections/
        made = ROOT / "content" / "added" / "detections" / f"{flaw['id']}.json"
        if made.is_file() and not (content / "detections" / made.name).exists():
            shutil.copy2(made, content / "detections" / made.name)
    for more in args.detection:
        shutil.copy2(more, content / "detections" / more.name)
        if (number := json.loads(more.read_text()).get("id")) != more.stem:
            raise SystemExit(f"{more}: the scanner reads a detection only from a file with its number as the name, {number}.json")
    (content / "tests").mkdir(exist_ok=True)
    (content / "tests" / file.name).write_bytes(raw)
    ids = {f["id"] for f in test["flaws"]}
    if args.rows:
        spec["rows"] = about(args.rows, ids)
    unsigned = ["--allow-unsigned"]
    if spec.get("rows"):
        release(content, test, spec["rows"])
        unsigned = []
    ssh = ["--ssh-key", str(key), "--ssh-insecure-host-key"]
    states, rows, cost, wrong, seen = [], [], None, [], set()
    print(name, flush=True)
    for n, state in enumerate(spec["states"]):
        if args.only and args.only not in state["name"]:
            continue
        machine = (Guest if "vm" in state else Container)(f"{name}-{n}", state, key.with_suffix(".pub").read_text())
        try:
            for _ in range(60):  # until the login works
                if sh("ssh", "-F", "none", "-i", str(key), "-p", "2222" if "vm" in state else "22", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                      "-o", "ConnectTimeout=3", f"scan@{machine.address}", "true", check=False).returncode == 0:
                    break
                time.sleep(1)
            time.sleep(state.get("wait", 1))
            if "vm" in state:  # an emulated machine is slow after its start, and the first answer would run out of time
                machine.run("perl -e 1; for i in $(seq 60); do read -r l r < /proc/loadavg; [ \"${l%%.*}\" = 0 ] && break; sleep 2; done")
            target = state.get("target", "{ssh}").format(ssh=machine.ssh, address=machine.address)
            args.left.append({"container": getattr(machine, "name", "") or PREFIX + "vm-" + state.get("vm", ""), "kind": state["kind"], "state": state["name"], "target": target, "login": machine.ssh})
            software = [" ".join(x.split()) for c in state["software"] for x in machine.run(c, check=False).split("\n") if x.strip()]

            def ask(times):
                if times > 1 and all(s["step"] == "ssh-hello" for s in test["steps"]):
                    # The answer is from the login of the scan, so a row is a row of logins.
                    each = [ask(1) for _ in range(times)]
                    runs = collections.Counter(next(iter(x["runs"])) for x in each)
                    return dict(each[-1], runs=dict(runs), median_ms=sorted(x["median_ms"] for x in each)[times // 2])
                r = sh("nice", "-n", "15", args.provaset, "try", "--test", str(file), "--target", target, "--times", str(times), *(["--touch"] if test["class"] == "touches" else []), *ssh, check=False)
                if not r.stdout.strip():
                    raise SystemExit(f"{state['name']}: {r.stderr[-1500:]}")
                return json.loads(r.stdout)

            one = ask(1)
            last = one["last"]
            whole = json.loads(sh("nice", "-n", "15", args.provaset, "scan", "--content", str(content), *unsigned, "--target", machine.ssh, *ssh, check=False).stdout)
            report = whole["targets"][0]
            if left := [f"{x.get('id') or x.get('path')}: {x['reason']}" for x in whole["content"]["detections_skipped"]]:
                raise SystemExit("the scanner did not load a detection: " + "; ".join(left)[:600])
            if report.get("error"):
                raise SystemExit(f"{state['name']}: {report['error']}")
            found = sorted(f["id"] for f in report["findings"] if f["id"] in ids)
            tried = [t for t in report.get("tried", []) if t["test"] == name]
            got = {"kind": state["kind"], "name": state["name"], "software": software, "made_with": [" ".join(x.split()) for x in machine.made], "expected": state["expected"], "got": last["result"], "finding": bool(found),
                   "answers": {s["id"]: {k: v for k, v in (("outcome", x["outcome"]), ("fields", x.get("got")), ("why", x.get("why"))) if v} for s, x in zip(test["steps"], last["exchange"])}
                   or {test["steps"][0]["id"]: {"outcome": "not-asked", "why": last.get("reason", "")[:300]}}}
            note = state.get("note")
            if note:
                got["note"] = note
            seen.update(found)
            states.append(got)
            print(f"  {state['kind']:9} {state['name']}: {last['result']}, flaws found: {', '.join(found) or 'none'}", last.get("reason", ""), flush=True)
            if last["result"] != state["expected"]:
                wrong.append(f"{state['name']}: {last['result']} and not {state['expected']} ({last.get('reason')}, {last['exchange']})")
            if bool(found) != state["finding"]:
                wrong.append(f"{state['name']}: the scanner finds {found or 'no flaw'}")
            # A test about a server over ssh:// runs in the scan by itself, and only with a finding.
            if target == machine.ssh and [t["result"] for t in tried] != ([state["expected"]] if found else []):
                wrong.append(f"{state['name']}: in the scan the test said {[(t['result'], t.get('reason')) for t in tried]}")
            if state.get("row"):
                logs = spec["logs"] + state.get("logs", [])
                before, cpu = read_logs(machine, logs), machine.cpu_us()
                many = ask(RUNS)
                cpu2 = machine.cpu_us()
                time.sleep(15)  # Tomcat for example writes its access log every ten seconds
                after = read_logs(machine, logs)
                new = collections.Counter(after)
                new.subtract(collections.Counter(before))
                kinds = collections.Counter()
                for line, k in new.items():
                    if k > 0 and line.strip():
                        kinds[plain(line)] += k
                login = re.compile(spec.get("login", r"Accepted publickey|ssh_packet_send_debug|session (opened|closed)|Connection (from|closed)|Disconnected from|Received disconnect|Server listening|pam_unix|systemd-logind|systemd\[N\]|New session|Session N|user-runtime|User Manager|Starting Session|Started Session"))
                lines = [{"text": t, "count": k, **({"from_login": True} if login.search(t) else {})} for t, k in kinds.most_common()]
                alarms = [x for x in lines if ALARM.search(x["text"]) and not x.get("from_login")]
                alarming = sum(x["count"] for x in alarms)
                # What the question itself left comes first, so that the 40 that a proof keeps hide none of it
                lines = sorted(lines, key=lambda x: (x not in alarms, x.get("from_login", False), -x["count"]))[:40]
                same = many["runs"].get(state["expected"], 0)
                rows.append({"state": state["name"], "runs": RUNS, "same": same, "logs": logs, "lines": lines, "alarming": alarming})
                print(f"    {same} of {RUNS} the same, {len(lines)} kinds of lines, {alarming} alarming, {many['median_ms']} ms", flush=True)
                for x in lines:
                    print("     ", x["count"], x["text"][:200], flush=True)
                if same != RUNS or alarming:
                    wrong.append(f"{state['name']}: {same} of {RUNS} the same, {alarming} alarming lines: {[x for x in lines if ALARM.search(x['text'])]}, {many['last'].get('reason')}")
                if state["kind"] == "open" or cost is None:
                    cost = {"connections": many["connections"], "commands": many["commands"], "sent_bytes": many["sent_bytes"], "received_bytes": many["received_bytes"], "median_ms": many["median_ms"],
                            "target_cpu_ms": round((cpu2 - cpu) / RUNS / 1000, 2) if cpu is not None and cpu2 is not None else None,
                            "how": f"median of {RUNS} runs. Processor time: that of the whole machine during the row, divided by {RUNS}, with one login" if cpu is not None else f"median of {RUNS} runs in an emulated virtual machine, where processor time says nothing"}
        finally:
            if not args.keep:
                machine.close()
    if not args.only:
        wrong += missed(ids, seen)
    for x in wrong:
        print("  WRONG", x)
    if wrong or args.only:
        return not wrong
    if spec.get("cost"):
        cost["target_cpu_ms"], cost["how"] = spec["cost"]["target_cpu_ms"], spec["cost"]["how"]
    version = sh(args.provaset, "version").stdout.strip()
    built = dict(re.findall(r"vcs\.(revision|modified)=(\w+)", pathlib.Path(args.provaset).read_bytes().decode("latin-1")))
    commit = built.get("revision", "unknown")[:12] + (" with changes" if built.get("modified") == "true" else "")
    proof = {"schema_version": "1.0", "test": name, "test_version": test["version"], "test_sha256": hashlib.sha256(raw).hexdigest(), "made_on": datetime.date.today().isoformat(),
             "engine": f"{version}, commit {commit}", "states": states, "flaws_found": sorted(seen), "row": rows, "cost": cost, "not_proven": spec["not_proven"]}
    if not (HERE / "states" / f"{name}.yaml").is_file():  # the file of states stays on this computer, so the proof takes it along
        proof["machines"] = spec
    (ROOT / "content" / "tests" / f"{name}.proof.json").write_text(json.dumps(proof, indent=2, ensure_ascii=False) + "\n")
    print("  proven")
    return True


if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
    main()
