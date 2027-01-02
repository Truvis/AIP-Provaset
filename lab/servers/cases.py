"""Settings of four servers, each as somebody writes them, and what the program itself has to say about them.

A case puts files in place, starts the server new, and asks two sides: the reader of the scanner (internal/collect), and the
running program (truth.py). `expect` holds what no program says about itself. `after` is a command that runs when the server
has started, such as a change that it has not read.
"""

from __future__ import annotations

import dataclasses


@dataclasses.dataclass
class Case:
    name: str
    files: dict[str, str] = dataclasses.field(default_factory=dict)
    modes: dict[str, str] = dataclasses.field(default_factory=dict)
    before: str = ""
    after: str = ""
    undo: str = ""
    expect: dict[str, str] = dataclasses.field(default_factory=dict)
    # starts is False when the server refuses these settings.
    starts: bool = True
    # ipv6 is True when the server needs a kernel with IPv6 for it.
    ipv6: bool = False
    # not_on are systems that the case does not fit.
    not_on: tuple[str, ...] = ()


MARK = "lab-marker-"  # every password in these files begins so, and no answer may have it


def unit(server: str, text: str) -> dict[str, str]:
    return {f"/etc/systemd/system/{server}.service.d/lab.conf": text}


RSYSLOG = [
    Case("as it comes"),
    Case("no network, older lines", {"/etc/rsyslog.d/10-lab.conf": "$ModLoad immark\n$RepeatedMsgReduction on\n"}, expect={"repeated-messages": "used"}),
    Case(
        "a server for TLS with GnuTLS",
        {
            "/etc/rsyslog.d/10-lab.conf": """global(
  DefaultNetstreamDriver="gtls"   # the driver
  DefaultNetstreamDriverCAFile="/lab/ca.pem" DefaultNetstreamDriverCertFile="/lab/cert.pem" DefaultNetstreamDriverKeyFile="/lab/key.pem"
)
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.Authmode="x509/name" PermittedPeer=["a.example", "b.example"])
input(type="imtcp" port="6514")
"""
        },
        expect={"tls.gtls": "used", "tls.name-check": "used"},
    ),
    Case(
        "TLS that does not say how it checks",
        {"/etc/rsyslog.d/10-lab.conf": '$DefaultNetstreamDriverCAFile /lab/ca.pem\n$DefaultNetstreamDriverCertFile /lab/cert.pem\n$DefaultNetstreamDriverKeyFile /lab/key.pem\n$DefaultNetstreamDriver gtls\nmodule(load="imtcp" StreamDriver.Mode="1")\ninput(type="imtcp" port="6514" address="127.0.0.1")\n'},
        expect={"tls.name-check": "used"},
    ),
    Case(
        "listens on this machine alone",
        {"/etc/rsyslog.d/10-lab.conf": 'module(load="imtcp")\nmodule(load="imudp")\ninput(type="imtcp" port="5514" address="127.0.0.1")\ninput(type="imudp" port=["5514","5515"] address="127.0.0.1")\n'},
    ),
    Case(
        "older lines: an address holds for the lines behind it",
        {"/etc/rsyslog.d/10-lab.conf": "$ModLoad imudp.so\n$UDPServerAddress 127.0.0.1\n$UDPServerRun 5514\n$ModLoad imptcp\n$InputPTCPServerListenIP 127.0.0.1 # here\n$InputPTCPServerRun 5516\n$InputPTCPServerListenIP *\n$InputPTCPServerRun 5517\n"},
    ),
    Case("an input whose module is not loaded", {"/etc/rsyslog.d/10-lab.conf": 'input(type="imtcp" port="5514")\n$InputPTCPServerRun 5516\n'}),
    Case("a module that is switched off", {"/etc/rsyslog.d/10-lab.conf": 'module(load="imtcp" config.enabled="off")\nmodule(load="imudp" config.enabled="on")\ninput(type="imudp" port="5514" config.enabled="yes")\n'}),
    Case(
        "a switch from a variable",
        {"/etc/rsyslog.d/10-lab.conf": 'module(load="imtcp" config.enabled=`echo $LAB_TCP`)\ninput(type="imtcp" port="5514")\n', **unit("rsyslog", "[Service]\nEnvironment=LAB_TCP=on\n")},
    ),
    Case(
        "includes in both languages, one that is not there, and a loop",
        {
            "/etc/rsyslog.d/10-lab.conf": 'include(file="/etc/lab.d/*.conf" mode="optional")\ninclude(file="/etc/lab-none.conf" mode="optional")\n$IncludeConfig /etc/lab.d/\n',
            "/etc/lab.d/one.conf": 'include(file="/etc/lab.d/two.conf")\n',
            "/etc/lab.d/two.conf": '$IncludeConfig /etc/lab.d/one.conf\nmodule(load="imptcp")\ninclude(text="input(type=\\"imptcp\\" port=\\"5516\\")")\n',
        },
    ),
    Case(
        "a directory without a slash takes its neighbours too",
        {"/etc/rsyslog.d/10-lab.conf": "$IncludeConfig /etc/lab.d\n", "/etc/lab.d/one.conf": "$ModLoad imudp\n", "/etc/lab.d-old": "$UDPServerRun 5514\n"},
    ),
    Case(
        "names of files from messages, and templates that escape",
        {
            "/etc/rsyslog.d/10-lab.conf": """$template PerHost,"/var/log/lab/%HOSTNAME%.log"
$template Db,"insert into x values ('%msg%')",stdsql
template(name="Json" type="list" option.json="on") { constant(value="{") property(name="timereported" dateFormat="wdayname") constant(value="}\\n") }
*.* ?PerHost
if ($programname == 'lab' and not ($msg contains "x")) then {
    set $.a = replace($msg, "a", "b");  /* a comment with module(load="imtcp") in it */
    action(type="omfile" file="/var/log/lab.log" template="Json")
} else if $syslogseverity <= 3 then ?PerHost;Db
"""
        },
        expect={"weekday-names": "used"},
    ),
    Case(
        "a dynamic file in an action, and a call",
        {"/etc/rsyslog.d/10-lab.conf": 'template(name="Dyn" type="string" string="/var/log/lab/%PROGRAMNAME%.log")\nruleset(name="remote") {\n  action(type="omfile" dynaFile="Dyn")\n  stop\n}\nif $fromhost-ip == "10.0.0.1" then call remote\n'},
    ),
    Case("lines that go on behind a backslash", {"/etc/rsyslog.d/10-lab.conf": "*.=info;*.=notice;*.=warn;\\\n\tauth,authpriv.none;\\\n\tmail,news.none\t\t-/var/log/lab.log\n$ModLoad \\\n   imudp\n& ~\n"}),
    Case("accounts that get messages", {"/etc/rsyslog.conf": '$ModLoad imuxsock\n$IncludeConfig /etc/rsyslog.d/*.conf\n*.* /var/log/syslog\n', "/etc/rsyslog.d/10-lab.conf": "local7.crit root,daemon\n"}),
    Case("nobody gets messages", {"/etc/rsyslog.conf": '$ModLoad imuxsock\n*.* /var/log/syslog\nmail.* stop\n'}),
    Case("the log socket is off", {"/etc/rsyslog.conf": 'module(load="imuxsock" SysSock.Use="off")\n*.* /var/log/syslog\n'}),
    Case(
        "the log socket is off, and another one is there",
        {"/etc/rsyslog.conf": 'module(load="imuxsock" SysSock.Use="off")\ninput(type="imuxsock" Socket="/run/lab.sock" UsePIDFromSystem="on" Annotate="on")\n*.* /var/log/syslog\n'},
        expect={"log-socket": "used", "log-socket.pid": "used", "log-socket.annotate": "used"},
    ),
    Case(
        "a password in an action",
        {"/etc/rsyslog.d/10-lab.conf": f'*.* :ommysql:10.0.0.9,db,user,{MARK}mysql\n*.* action(type="omelasticsearch" server="x" uid="u" pwd="{MARK}elastic")\nmodule(load="mmlab")\n'},
    ),
    Case("a file with a mistake in it", {"/etc/rsyslog.d/10-lab.conf": 'module(load="imtcp"\ninput(type="imtcp" port="5514")\n'}),
    Case("a quotation mark that is left open", {"/etc/rsyslog.d/10-lab.conf": 'module(load="imudp")\nmodule(load="imtcp)\ninput(type="imudp" port="5514")\n'}),
    Case("a file of somebody else", {"/etc/rsyslog.d/10-lab.conf": 'module(load="imudp")\ninput(type="imudp" port="5514")\n'}, {"/etc/rsyslog.d/10-lab.conf": "0666"}),
    Case("changed since the start", after="printf 'module(load=\"imtcp\")\\ninput(type=\"imtcp\" port=\"5514\")\\n' > /etc/rsyslog.d/10-lab.conf"),
    Case("opened until a moment ago", {"/etc/rsyslog.d/10-lab.conf": 'module(load="imtcp")\ninput(type="imtcp" port="5514")\n'}, after="rm /etc/rsyslog.d/10-lab.conf"),
    Case("a file that is named and was there at the start", {"/etc/rsyslog.d/10-lab.conf": 'include(file="/etc/lab.d/one.conf" mode="optional")\n', "/etc/lab.d/one.conf": 'module(load="imtcp")\ninput(type="imtcp" port="5514")\n'}, after="rm /etc/lab.d/one.conf"),
    Case("another file on the command line", {"/etc/lab.conf": 'module(load="imudp")\ninput(type="imudp" port="5514")\n*.* /var/log/syslog\n', **unit("rsyslog", "[Service]\nExecStart=\nExecStart=/usr/sbin/rsyslogd -n -iNONE -f /etc/lab.conf\n")}),
]

DNSMASQ = [
    Case("as it comes"),
    Case("for this machine, sockets of its own", {"/etc/dnsmasq.d/lab.conf": "interface=lo\nbind-interfaces\n"}),
    Case("for this machine, and the socket is open", {"/etc/dnsmasq.d/lab.conf": "listen-address=127.0.0.1\n"}),
    Case("for one card, and the card of this machine", {"/etc/dnsmasq.d/lab.conf": "interface=eth0\nbind-dynamic\n"}),
    Case("DHCP and TFTP for a network", {"/etc/dnsmasq.d/lab.conf": "interface=eth0\ndhcp-range=set:lan,172.17.99.50,172.17.99.99,12h\nenable-tftp\ntftp-root=/srv\n"}, before="mkdir -p /srv"),
    Case("DHCP for IPv6 alone", {"/etc/dnsmasq.d/lab.conf": "dhcp-range=fd00:99::10, fd00:99::99, 64, 12h\n"}, ipv6=True),
    Case("DHCP without DNS", {"/etc/dnsmasq.d/lab.conf": "port=0\ndhcp-range = 172.17.99.50,172.17.99.99\n"}),
    Case("a relay for IPv6", {"/etc/dnsmasq.d/lab.conf": "dhcp-relay=fd00:99::1,fd00:98::1,eth0\n"}, ipv6=True),
    Case(
        "DNSSEC with a log of the questions",
        {"/etc/dnsmasq.d/lab.conf": "dnssec\nno-resolv\nserver=127.0.0.9\ntrust-anchor=.,20326,8,2,E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\nlog-queries=extra\n"},
    ),
    Case("one name goes to a server of its own", {"/etc/dnsmasq.d/lab.conf": 'server="/corp.example/10.0.0.53"\nserver=/lan/\nlocal=/home.arpa/\n'}),
    Case("names that stay here, and the usual servers", {"/etc/dnsmasq.d/lab.conf": "server=/lan/\nlocal=/home.arpa/\nserver=/www.example/#\nserver=10.0.0.53\n"}),
    Case("a file with servers", {"/etc/dnsmasq.d/lab.conf": "servers-file=/etc/lab-servers\n", "/etc/lab-servers": "server=/corp.example/10.0.0.53\n"}),
    Case("another program tells it the servers", {"/etc/dnsmasq.d/lab.conf": "enable-dbus=org.freedesktop.lab\n"}, before="mkdir -p /etc/dbus-1/system.d; printf '<busconfig><policy user=\"root\"><allow own=\"org.freedesktop.lab\"/></policy></busconfig>' > /etc/dbus-1/system.d/lab.conf; (systemctl reload dbus || systemctl reload dbus-broker) 2>/dev/null; true"),
    Case(
        "includes, endings that do not count, and a loop",
        {
            "/etc/dnsmasq.d/lab.conf": "conf-dir=/etc/lab-dnsmasq,*.conf\nconf-file=/etc/dnsmasq.d/lab.conf\n",
            "/etc/lab-dnsmasq/a.conf": "conf-file=/etc/lab-dnsmasq/b.conf # once more\n",
            "/etc/lab-dnsmasq/b.conf": "conf-dir=/etc/lab-dnsmasq,*.conf\nlog-queries\n",
            "/etc/lab-dnsmasq/c.conf.bak": "enable-tftp\n",
            "/etc/dnsmasq.d/old.conf.dpkg-old": "enable-tftp\n",
            "/etc/dnsmasq.d/old.conf.rpmsave": "enable-tftp\n",
            "/etc/dnsmasq.d/.hidden": "enable-tftp\n",
            "/etc/dnsmasq.d/x.conf~": "enable-tftp\n",
        },
        not_on=("debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04"),
    ),
    Case(
        "includes, endings that do not count, and a loop, on Debian",
        {
            "/etc/dnsmasq.d/lab.conf": "conf-dir=/etc/lab-dnsmasq,*.conf\nconf-file=/etc/dnsmasq.d/lab.conf\n",
            "/etc/lab-dnsmasq/a.conf": "conf-file=/etc/lab-dnsmasq/b.conf # once more\n",
            "/etc/lab-dnsmasq/b.conf": "conf-dir=/etc/lab-dnsmasq,*.conf\nlog-queries\n",
            "/etc/lab-dnsmasq/c.conf.bak": "enable-tftp\n",
            "/etc/dnsmasq.d/old.conf.dpkg-old": "enable-tftp\n",
            "/etc/dnsmasq.d/.hidden": "enable-tftp\n",
            "/etc/dnsmasq.d/x.conf~": "enable-tftp\n",
        },
        not_on=("almalinux-9",),
    ),
    Case("a name that it does not know", {"/etc/dnsmasq.d/lab.conf": "enable-tfpt\n"}, starts=False),
    Case("a quotation mark that is left open", {"/etc/dnsmasq.d/lab.conf": 'server="/corp.example/10.0.0.53\n'}, starts=False),
    Case("a file of somebody else", {"/etc/dnsmasq.d/lab.conf": "enable-tftp\n"}, {"/etc/dnsmasq.d/lab.conf": "0666"}),
    Case("changed since the start", after="echo enable-tftp > /etc/dnsmasq.d/lab.conf"),
    Case("switched off since the start", {"/etc/dnsmasq.d/lab.conf": "enable-tftp\n"}, after="rm /etc/dnsmasq.d/lab.conf"),
    Case("changed, and then told to read its files again", after="echo enable-tftp > /etc/dnsmasq.d/lab.conf; systemctl reload dnsmasq || systemctl kill -s HUP dnsmasq"),
    Case("everything on the command line", unit("dnsmasq", "[Service]\nType=simple\nExecStartPre=\nExecStartPost=\nExecStart=\nExecStart=/usr/sbin/dnsmasq -k -C /dev/null --listen-address=127.0.0.1 -z --enable-tftp --dnssec --trust-anchor=.,20326,8,2,E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D -q\n")),
]


def avahi(**groups: str) -> dict[str, str]:
    return {"/etc/avahi/avahi-daemon.conf": "".join(f"[{g.replace('_', '-')}]\n{t}" for g, t in groups.items())}


AVAHI = [
    Case("as it comes"),
    Case("an empty file", {"/etc/avahi/avahi-daemon.conf": ""}),
    Case("for this machine alone", avahi(server="allow-interfaces=lo\n")),
    Case("for one card", avahi(server="allow-interfaces=eth0, lo\n")),
    Case("the card is allowed and forbidden", avahi(server="allow-interfaces=eth0,lo\ndeny-interfaces=eth0\n")),
    Case("without IPv6, and wide-area", avahi(server="use-ipv6=no\nuse-ipv4=yes\n", wide_area="enable-wide-area=yes\n")),
    Case("a blank behind the sign means no", avahi(server="use-ipv6= yes\nenable-dbus=yes\n", wide_area="enable-wide-area= yes\n")),
    Case("the first of two lines counts", avahi(server="use-ipv6=no\nuse-ipv6=yes\nallow-interfaces=lo\nallow-interfaces=eth0\n")),
    Case("the first of two groups counts", {"/etc/avahi/avahi-daemon.conf": "[server]\nuse-ipv6=no\n[publish]\n[server]\nuse-ipv6=yes\n"}),
    Case("nobody on the bus", avahi(server="enable-dbus=no\n") | unit("avahi-daemon", "[Service]\nType=simple\nBusName=\n")),  # systemd waits for its name there
    Case("the bus, if it is there", avahi(server="enable-dbus=warn\n")),
    Case("accounts add no services", avahi(server="enable-dbus=yes\n", publish="disable-user-service-publishing=yes\n")),
    Case("nothing is published", avahi(server="enable-dbus=yes\n", publish="disable-publishing=yes\n")),
    Case("a name that it does not know", avahi(server="use-ipv5=yes\n"), starts=False),
    Case("a blank in front of the sign", avahi(server="use-ipv6 = no\n"), starts=False),
    Case("a file of somebody else", avahi(server="allow-interfaces=lo\n"), {"/etc/avahi/avahi-daemon.conf": "0666"}),
    Case("changed since the start", after="printf '[server]\\nallow-interfaces=lo\\n' > /etc/avahi/avahi-daemon.conf"),
    Case("another file on the command line", {"/etc/lab-avahi.conf": "[server]\nallow-interfaces=lo\nenable-dbus=yes\n", **unit("avahi-daemon", "[Service]\nExecStart=\nExecStart=/usr/sbin/avahi-daemon -s -f /etc/lab-avahi.conf\n")}),
]

# Where the packages look for files that are read late: @ is replaced by truth.py.
MARIADB = [
    Case("as it comes"),
    Case("for every network", {"@/90-lab.cnf": "[mariadbd]\nbind-address = 0.0.0.0   # all\n"}),
    Case("an older and a cut name, and capital letters", {"@/90-lab.cnf": "[server]\nBind_Addr='127.0.0.1'\n"}),
    Case("no network at all", {"@/90-lab.cnf": "[mysqld]\nskip-networking\n"}),
    Case("no network, and then the network", {"@/90-lab.cnf": "[mysqld]\nskip_networking=1\nbind-address=127.0.0.1\n[mariadb]\nskip-networking=OFF\nloose-bind-address=0.0.0.0\n"}),
    Case("groups of other programs and versions", {"@/90-lab.cnf": "[mysqld]\nbind-address=127.0.0.1\n[mysqld_safe]\nbind-address=0.0.0.0\n[mariadb-9.9]\nbind-address=0.0.0.0\n[client]\nplugin-load-add=ha_connect\n[mysqldump]\nskip-networking\n"}),
    Case("a plugin from the file", {"@/90-lab.cnf": "[mariadb]\nbind-address=127.0.0.1\nplugin_load_add = query_cache_info;server_audit=server_audit.so\nplugin-load-add = ha_connect\nperformance_schema=ON\n"}),
    Case("a plugin that somebody has installed", {"@/90-lab.cnf": "[mysqld]\nbind-address=127.0.0.1\n"}, after="mariadb -e \"INSTALL SONAME 'server_audit'\"; systemctl restart mariadb; sleep 2", undo="mariadb -e \"UNINSTALL SONAME 'server_audit'\""),
    Case(
        "includes that loop, and one that is not there",
        {"@/90-lab.cnf": "[mysqld]\nbind-address=127.0.0.1\n!include /etc/lab-none.cnf\n!include /etc/lab-maria.cnf\n", "/etc/lab-maria.cnf": "[mysqld]\nperformance-schema\n!include /etc/lab-maria.cnf\n!includedir /etc/lab-maria.d\n", "/etc/lab-maria.d/a.cnf": "[mariadb]\nbind-address=0.0.0.0\n", "/etc/lab-maria.d/b.txt": "[mariadb]\nskip-networking\n"},
    ),
    Case("a file that everybody may write", {"@/90-lab.cnf": "[mysqld]\nbind-address=0.0.0.0\n"}, {"@/90-lab.cnf": "0666"}),
    Case("such a file with nothing that matters", {"@/90-lab.cnf": "[mysqld]\nmax_connections=99\n"}, {"@/90-lab.cnf": "0666"}),
    Case("a password", {"@/90-lab.cnf": f"[mysqld]\nbind-address=127.0.0.1\nwsrep_sst_auth=root:{MARK}sst\n[client]\npassword={MARK}client\n"}),
    Case("options in front of every group", {"@/90-lab.cnf": "bind-address=0.0.0.0\n"}, starts=False),
    Case("a name that it does not know", {"@/90-lab.cnf": "[mysqld]\nbind-adress=127.0.0.1\n"}, starts=False),
    Case("changed since the start", after="printf '[mysqld]\\nbind-address=0.0.0.0\\n' > @/90-lab.cnf"),
    Case("closed in the file, and still open", {"@/90-lab.cnf": "[mysqld]\nbind-address=0.0.0.0\n"}, after="printf '[mysqld]\\nbind-address=127.0.0.1\\n' > @/90-lab.cnf"),
    Case(
        "a link leads to another file since the start",
        {"/etc/lab-a.cnf": "[mysqld]\nbind-address=127.0.0.1\n", "/etc/lab-b.cnf": "[mysqld]\nskip-networking\n"},
        before="ln -sfn /etc/lab-a.cnf @main",
        after="ln -sfn /etc/lab-b.cnf @main",
    ),
    Case("options on the command line", unit("mariadb", "[Service]\nEnvironment=MYSQLD_OPTS=--skip-networking\n") | {"@/90-lab.cnf": "[mysqld]\nbind-address=0.0.0.0\n"}, not_on=("debian-12", "debian-13")),
    Case(
        "another file, and a group for one server",
        unit("mariadb", "[Service]\nExecStart=\nExecStart=@exe --defaults-file=/etc/lab-only.cnf --defaults-group-suffix=.one --user=mysql\n")
        | {"/etc/lab-only.cnf": "[mysqld]\ndatadir=/var/lib/mysql\nsocket=@socket\nbind-address=127.0.0.1\n[mysqld.one]\nbind-address=0.0.0.0\n[mysqld.two]\nskip-networking\n"},
    ),
]

CASES = {"rsyslogd": RSYSLOG, "dnsmasq": DNSMASQ, "avahi-daemon": AVAHI, "mariadbd": MARIADB}
UNITS = {"rsyslogd": "rsyslog", "dnsmasq": "dnsmasq", "avahi-daemon": "avahi-daemon", "mariadbd": "mariadb"}
