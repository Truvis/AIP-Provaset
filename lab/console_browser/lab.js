// What stands around the browser: a Docker network with machines, the console
// in its own container from examples/console/docker-compose.yml, signed
// content, and a mail server and a webhook that keep what they get.
//
// Everything in Docker has the name of the lab in front: provaset-cbr. With
// PROVASET_LAB_NAME, PROVASET_LAB_NET and PROVASET_LAB_PORT two labs stand side
// by side.
"use strict";
const { spawn, spawnSync } = require("child_process");
const crypto = require("crypto"), fs = require("fs"), http = require("http"), https = require("https"), net = require("net"), path = require("path"), tls = require("tls");

const ROOT = path.resolve(__dirname, "..", "..");
const NAME = process.env.PROVASET_LAB_NAME || "provaset-cbr";
const NET = process.env.PROVASET_LAB_NET || "10.20.1";
const PORT = Number(process.env.PROVASET_LAB_PORT || 9643);
const MACHINE = "provaset-cbr/machine:lab";
const MAIL = "mail.example.com", CHAT = "chat.example.com";
const MAIL_PORT = 465, HOOK_PORT = 8443, PROXY_PORT = 3128;
const USER = "65532:65532";

const run = (cmd, args, options = {}) => {
  const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 1 << 28, timeout: 900000, ...options });
  if (r.error) throw r.error;
  return { code: r.status, out: r.stdout, all: (r.stdout + r.stderr).trim() };
};
const must = (cmd, args, options) => {
  const r = run(cmd, args, options);
  if (r.code !== 0) throw new Error(`${cmd} ${args.join(" ")} ended with ${r.code}:\n${r.all.slice(-3000)}`);
  return r.out.trim();
};
const aside = (cmd, args) => new Promise((ok, no) => {
  const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], timeout: 900000 });
  let all = "";
  for (const s of [child.stdout, child.stderr]) s.setEncoding("utf8").on("data", (d) => { all += d; });
  child.on("error", no).on("close", (code) => ok({ code, all: all.trim() }));
});
const docker = (...args) => must("docker", args);

class Lab {
  constructor(options) {
    this.work = options.work;
    this.options = options;
    this.base = `https://localhost:${PORT}`;
    this.mails = []; this.hooks = [];
    this.servers = [];
  }

  file(...parts) { return path.join(this.work, ...parts); }

  /* A folder of the lab without the files of an earlier run. */
  fresh(...parts) {
    const dir = this.file(...parts);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  }

  // ---- before the first start ------------------------------------------------

  /* Makes the network, the content and the files of the console. */
  prepare() {
    fs.mkdirSync(this.work, { recursive: true, mode: 0o700 });
    for (const image of [this.options.image, MACHINE, "provaset-lab/ssh-vuln:lab", "provaset-lab/ssh-fixed:lab", "provaset-lab/ssh-vuln-lgt0:lab", "provaset-lab/rpm:lab", "provaset-lab/nginx-vuln-on:lab"])
      if (run("docker", ["image", "inspect", image]).code !== 0) throw new Error(`the image ${image} is not there. README.md says how to build it`);
    docker("network", "create", "--subnet", `${NET}.0/24`, "--gateway", `${NET}.1`, NAME);
    this.certificates();
    if (this.options.content) this.signed(path.resolve(this.options.content)); else this.content(1);
    this.files();
  }

  /* A certificate authority of this run, as a company has one, and the
     certificate of the mail server and the chat. */
  certificates() {
    const dir = this.file("ca"), at = (f) => path.join(dir, f);
    fs.mkdirSync(dir, { recursive: true });
    must("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", at("ca.key"), "-out", at("ca.crt"), "-days", "30", "-subj", "/CN=Example internal CA", "-addext", "basicConstraints=critical,CA:TRUE"]);
    must("openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", at("server.key"), "-out", at("server.csr"), "-subj", `/CN=${MAIL}`]);
    fs.writeFileSync(at("ext"), `subjectAltName=DNS:${MAIL},DNS:${CHAT}\n`);
    must("openssl", ["x509", "-req", "-in", at("server.csr"), "-CA", at("ca.crt"), "-CAkey", at("ca.key"), "-CAcreateserial", "-out", at("server.crt"), "-days", "30", "-extfile", at("ext")]);
    fs.chmodSync(dir, 0o755); fs.chmodSync(at("ca.crt"), 0o644);
  }

  /* Signs the detections and the version data the way scripts/update-content.sh
     does: with a development key, and approved by nobody. Release 1 leaves one
     detection out, so that release 2 has something new. */
  content(release, dir = "release") {
    const made = this.file(dir), key = this.file("signing", "dev-browser.private.json");
    if (!fs.existsSync(key)) must("go", ["run", "./internal/tools/devkeys", "-out", this.file("signing"), "-key-id", "dev-browser"], { cwd: ROOT });
    // Bundles that were compared with a release follow it, as they do in real use.
    if (release === 1 && this.options.after && !fs.existsSync(path.join(made, "index.json")))
      for (const f of ["index.json", "index.json.sig", "keys", "rows", "meta", "attacks", "applies", "signals.json.gz", "kernel.jsonl.gz"])
        if (fs.existsSync(path.join(this.options.after, f))) fs.cpSync(path.join(this.options.after, f), path.join(made, f), { recursive: true });
    fs.mkdirSync(path.join(made, "detections"), { recursive: true }); fs.mkdirSync(path.join(made, "keys"), { recursive: true });
    for (const f of fs.readdirSync(path.join(ROOT, "content", "detections"), { recursive: true }))
      if (f.endsWith(".json") && !(release === 1 && f.includes(this.options.later))) fs.copyFileSync(path.join(ROOT, "content", "detections", f), path.join(made, "detections", path.basename(f)));
    for (const f of ["platforms.json", "retired.json", "taxonomy.yaml", "withdrawn.yaml"]) fs.copyFileSync(path.join(ROOT, "content", f), path.join(made, f));
    // Links to threat reports, our own claims with the files that they are made from, and the rules
    // that say what a device is.
    for (const d of ["intel", "claims", "fingerprints"]) fs.cpSync(path.join(ROOT, "content", d), path.join(made, d), { recursive: true });
    fs.copyFileSync(this.file("signing", "dev-browser.public.json"), path.join(made, "keys", "dev-browser.json"));
    const env = { ...process.env, PYTHONPATH: path.join(ROOT, "pipeline"), PROVASET_BIN: this.binary() };
    const bundles = release === 1 && this.options.bundles ? ["--bundles", path.resolve(this.options.bundles)] : [];
    must(this.options.python, ["-m", "provaforge.cli", "release", "--content", made, "--key-file", key, "--require-provaset", "--allow-unreviewed", "--expires-days", "14", ...bundles], { env, cwd: ROOT });
    must(this.options.python, ["-m", "provaforge.cli", "catalogue", "--content", made, "--index", made, "--key-file", key, "--out", this.fresh(dir + "-catalogue")], { env, cwd: ROOT });
    must(this.options.python, ["-m", "provaforge.cli", "devices", "--content", made, "--index", made, "--key-file", key, "--allow-unreviewed", "--out", this.fresh(dir + "-devices")], { env, cwd: ROOT });
    // The console reads the new files first and the list that names them last.
    const to = this.file("content");
    fs.mkdirSync(to, { recursive: true });
    for (const f of ["rows", "meta", "attacks", "applies", "intel", "detections", "keys", "platforms.json", "signals.json.gz", "kernel.jsonl.gz", "index.json", "index.json.sig"])
      if (fs.existsSync(path.join(made, f))) fs.cpSync(path.join(made, f), path.join(to, f), { recursive: true });
    fs.cpSync(this.file(dir + "-catalogue"), to, { recursive: true });
    fs.cpSync(this.file(dir + "-devices"), to, { recursive: true });
    must("chmod", ["-R", "a+rX", to]);
  }

  /* A release that is signed already, with its public key in keys/. The steps that need a
     second release cannot run with it. */
  signed(from) {
    const keys = fs.readdirSync(path.join(from, "keys")).filter((f) => f.endsWith(".json"));
    if (keys.length !== 1) throw new Error(`${from}/keys has to have exactly one public key`);
    fs.mkdirSync(this.file("signing"), { recursive: true });
    fs.copyFileSync(path.join(from, "keys", keys[0]), this.file("signing", "dev-browser.public.json"));
    fs.cpSync(from, this.file("content"), { recursive: true });
    must("chmod", ["-R", "a+rX", this.file("content")]);
  }

  binary() {
    const bin = this.file("provaset");
    if (!fs.existsSync(bin)) must("go", ["build", "-trimpath", "-o", bin, "./cmd/provaset"], { cwd: ROOT, env: { ...process.env, CGO_ENABLED: "0" } });
    return bin;
  }

  /* The four steps that stand at the top of the compose file. */
  files() {
    const home = this.file("console");
    fs.mkdirSync(home, { recursive: true });
    must("chown", [USER, home]);
    docker("run", "--rm", "--name", `${NAME}-init`, "--network", "none", "-v", `${home}:/console`, this.options.image, "console", "init", "--dir", "/console");
    for (const d of ["data", "state", "tls"]) fs.mkdirSync(path.join(home, d), { recursive: true, mode: 0o700 });
    fs.copyFileSync(this.file("signing", "dev-browser.public.json"), path.join(home, "trust", "dev-browser.json"));
    let text = fs.readFileSync(path.join(home, "console.yaml"), "utf8");
    const set = (from, to) => { if (text.split(from).length !== 2) throw new Error(`the configuration of "console init" has another form: ${from}`); text = text.replace(from, () => to); };
    set("  listen: 127.0.0.1:8443", "  listen: 0.0.0.0:8443");
    set("  public_url: https://localhost:8443", `  public_url: ${this.base}`);
    text = text.replace(/^  source: .*$/m, "  source: /content");
    set("  notification_networks: []", `  notification_networks: ["${NET}.1/32"]`);
    set("  discovery_networks: []", `  discovery_networks: ["${NET}.0/24"]`);
    fs.writeFileSync(path.join(home, "console.yaml"), text);
    // Detections that wait for a review. The console writes the name of the
    // reviewer into them.
    fs.cpSync(path.join(ROOT, "content", "detections"), this.file("review"), { recursive: true });
    text = text.replace(/^(review:\n(?: *#.*\n)*) {2}dir: ""$/m, '$1  dir: "/review"');
    if (!text.includes('dir: "/review"')) throw new Error("the configuration of \"console init\" has another form: review");
    fs.writeFileSync(path.join(home, "console.yaml"), text);
    must("chown", ["-R", USER, home, this.file("review")]);
    fs.writeFileSync(this.file("compose.env"), [
      `PROVASET_CONSOLE_DIR=${home}`, `PROVASET_CONSOLE_DATA=${home}/data`, `PROVASET_CONSOLE_STATE=${home}/state`, `PROVASET_CONTENT_DIR=${this.file("content")}`,
      `PROVASET_IMAGE=${this.options.image}`, `PROVASET_CONSOLE_PORT=${PORT}`, ""].join("\n"));
    // What a person adds to the compose file: the network of the machines, the
    // names and the authority of the own mail server, the files for the review.
    fs.writeFileSync(this.file("compose.lab.yml"), `services:
  console:
    container_name: ${NAME}-console
    networks: [machines]
    environment: ["SSL_CERT_FILE=/ca/ca.crt"]
    extra_hosts: ["${MAIL}:${NET}.1", "${CHAT}:${NET}.1"]
    volumes:
      - {type: bind, source: "${this.file("ca", "ca.crt")}", target: /ca/ca.crt, read_only: true}
      - {type: bind, source: "${this.file("review")}", target: /review}${this.options.binary ? `
      - {type: bind, source: "${path.resolve(this.options.binary)}", target: /usr/local/bin/provaset, read_only: true}` : ""}
networks:
  machines: {external: true, name: ${NAME}}
`);
  }

  // ---- the console -----------------------------------------------------------

  compose(...args) {
    return must("docker", ["compose", "-p", `${NAME}-app`, "--env-file", this.file("compose.env"), "-f", path.join(ROOT, "examples", "console", "docker-compose.yml"), "-f", this.file("compose.lab.yml"), ...args]);
  }

  async start() {
    this.compose("up", "-d", "--no-build", "--pull", "never");
    await until("the console", 120, () => run("docker", ["exec", `${NAME}-console`, "/usr/local/bin/provaset", "console", "health", "--config", "/console/console.yaml"]).code === 0);
    // It answers before it has checked the content of an earlier run.
    if (fs.existsSync(this.file("state.json"))) await until("the content", 120, () => /content .*is in use/.test(this.log().split(" is ready at ").at(-1)));
  }

  /* Starts it again, as after an update of the program. */
  async again() { docker("restart", "-t", "40", `${NAME}-console`); await this.start(); }

  log() { return run("docker", ["logs", `${NAME}-console`]).all; }
  fingerprint() { return /SHA-256 fingerprint in the browser:\s+([0-9A-F:]+)/.exec(this.log())[1]; }
  token() { return /one-time setup token:\s+(\S+)/.exec(this.log())[1]; }

  // ---- the machines ----------------------------------------------------------

  /* A machine with an SSH server. The one with systemd has a real sudo and an
     administrator, the small ones of the lab run everything as root. */
  async machine(name, last, image = "machine", command = []) {
    const container = `${NAME}-${name}`, own = image === "machine", address = `${NET}.${last}`;
    if (run("docker", ["container", "inspect", container]).code !== 0) {
      docker("run", "-d", "--name", container, "--hostname", name, "--network", NAME, "--ip", address, "--memory", "768m",
        ...(own ? ["--privileged", "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock"] : []), own ? MACHINE : `provaset-lab/${image}:lab`, ...command);
      if (!own) docker("exec", container, "sh", "-c", `printf '#!/bin/sh\\nexec "$@"\\n' >/usr/local/bin/sudo && chmod 755 /usr/local/bin/sudo`);
      if (own) this.wayOut(container);
    }
    const m = { name, container, address, own };
    await this.up(m);
    return m;
  }

  /* The way to the package servers. Behind a proxy that inspects TLS, the
     administrator of such a network has to name it once on every machine. */
  wayOut(container) {
    const proxy = process.env.HTTPS_PROXY, ca = process.env.PROVASET_BUILD_CA;
    if (!proxy) return;
    const to = proxy.includes("//127.0.0.1:") ? `http://${NET}.1:${PROXY_PORT}` : proxy;
    let apt = `Acquire::https::Proxy "${to}";\n`;
    if (ca) { docker("cp", "-q", ca, `${container}:/etc/ssl/lab-proxy-ca.crt`); apt += 'Acquire::https::CAInfo "/etc/ssl/lab-proxy-ca.crt";\n'; }
    must("docker", ["exec", "-i", container, "sh", "-c", "cat >/etc/apt/apt.conf.d/99proxy; chmod 644 /etc/ssl/lab-proxy-ca.crt; sed -i 's#http://#https://#g' /etc/apt/sources.list"], { input: apt });
  }

  up(m) {
    return until(`the SSH server of ${m.name}`, 60, () => new Promise((done) => {
      const s = net.connect({ host: m.address, port: 22, timeout: 1000 });
      s.once("data", () => { s.destroy(); done(true); }).once("error", () => done(false)).once("timeout", () => { s.destroy(); done(false); });
    }));
  }

  /* Types a command on a machine, as its administrator. It has to work, unless
     may says that it can also fail. This program goes on meanwhile: the way to
     the package servers leads through it. */
  async type(m, command, may = false) {
    const r = await aside("docker", ["exec", ...(m.own ? ["-u", "admin", "-w", "/home/admin"] : []), "-e", "DEBIAN_FRONTEND=noninteractive", m.container, m.own ? "bash" : "sh", "-c", command]);
    if (r.code !== 0 && !may) throw new Error(`on ${m.name}: ${command}\nended with ${r.code}:\n${r.all.slice(-2500)}`);
    return r.all;
  }

  // ---- mail, chat and the way out ----------------------------------------------

  async listen() {
    const pem = { key: fs.readFileSync(this.file("ca", "server.key")), cert: fs.readFileSync(this.file("ca", "server.crt")) };
    const on = (server, port) => new Promise((ok, no) => { server.once("error", no); server.listen(port, `${NET}.1`, () => { this.servers.push(server); ok(); }); });
    await on(https.createServer(pem, (req, res) => {
      const parts = [];
      req.on("data", (d) => parts.push(d)).on("end", () => {
        const body = Buffer.concat(parts).toString();
        this.hooks.push({ at: Date.now(), path: req.url, headers: req.headers, body });
        fs.appendFileSync(this.file("hooks.jsonl"), JSON.stringify(this.hooks.at(-1)) + "\n");
        res.writeHead(204).end();
      });
    }), HOOK_PORT);
    await on(tls.createServer(pem, (s) => this.smtp(s)), MAIL_PORT);
    const proxy = /\/\/127\.0\.0\.1:(\d+)/.exec(process.env.HTTPS_PROXY || "");
    if (proxy) await on(net.createServer((near) => {
      const far = net.connect(Number(proxy[1]), "127.0.0.1");
      near.pipe(far).pipe(near);
      for (const s of [near, far]) s.on("error", () => { near.destroy(); far.destroy(); });
    }), PROXY_PORT);
  }

  /* As much of a mail server as a client needs that logs in and sends. */
  smtp(s) {
    let rest = "", data = null, mail = {};
    const say = (line) => s.write(line + "\r\n");
    s.setEncoding("utf8"); s.on("error", () => {});
    say(`220 ${MAIL} ready`);
    s.on("data", (d) => {
      rest += d;
      for (let i; (i = rest.indexOf("\r\n")) >= 0;) {
        const line = rest.slice(0, i); rest = rest.slice(i + 2);
        if (data) {
          if (line !== ".") { data.push(line.replace(/^\./, "")); continue; }
          this.mails.push({ at: Date.now(), ...mail, text: data.join("\n") });
          fs.appendFileSync(this.file("mails.jsonl"), JSON.stringify(this.mails.at(-1)) + "\n");
          data = null; mail = {}; say("250 kept"); continue;
        }
        const word = line.split(/[ :]/)[0].toUpperCase();
        if (word === "EHLO") { say(`250-${MAIL}`); say("250-AUTH PLAIN LOGIN"); say("250 8BITMIME"); }
        else if (word === "AUTH") { mail.auth = line; say("235 welcome"); }
        else if (word === "MAIL") { mail.from = line; say("250 ok"); }
        else if (word === "RCPT") { mail.to = [...(mail.to || []), line]; say("250 ok"); }
        else if (word === "DATA") { data = []; say("354 go on"); }
        else if (word === "QUIT") { say("221 bye"); s.end(); }
        else say("250 ok");
      }
    });
  }

  stop() { for (const s of this.servers) { s.close(); s.closeAllConnections?.(); } this.servers = []; }

  /* Removes what stands in Docker under the name of the lab, and its files. */
  remove() {
    this.stop();
    const own = docker("ps", "-aq", "--filter", `name=^/${NAME}-`).split("\n").filter(Boolean);
    if (own.length) docker("rm", "-f", "-v", ...own);
    if (docker("network", "ls", "-q", "--filter", `name=^${NAME}$`)) docker("network", "rm", NAME);
    if (run("docker", ["network", "inspect", `${NAME}-app_default`]).code === 0) docker("network", "rm", `${NAME}-app_default`);
    fs.rmSync(this.work, { recursive: true, force: true });
  }
}

/* What Chromium says when it drops a request, because another container has
   changed the network of this machine. */
const DROPPED = /ERR_NETWORK_CHANGED|ERR_ABORTED|ERR_NETWORK_IO|interrupted by another navigation/;
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
async function until(what, seconds, test) {
  for (const end = Date.now() + seconds * 1000; ;) {
    if (await Promise.resolve(test()).catch((e) => { if (!DROPPED.test(e.message)) throw e; })) return;
    if (Date.now() > end) throw new Error(`waited ${seconds} s in vain for ${what}`);
    await sleep(500);
  }
}

module.exports = { Lab, ROOT, NAME, NET, PORT, MAIL, CHAT, MAIL_PORT, HOOK_PORT, docker, run, must, sleep, until, DROPPED, crypto, http };
