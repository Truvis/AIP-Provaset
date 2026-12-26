# Add a machine: one form with four steps. What is done folds up, what comes later is a line. Runs inside of build.py.
ST=['The machine','Let Provaset in','Compare the key','Check and scan']
def wiz(file,step,body,done=(),title='Add a machine',names_=None,acts=''):
    li=''
    for k,t in enumerate(names_ or ST):
        if k<step: li+=f'<li class="done"><div class="wh"><span class="stepn">{i("check")}</span><h2>{t}</h2><span class="q">{done[k] if k<len(done) else ""}</span>{"<a href=add.html>Change</a>" if k==0 else ""}</div></li>'
        elif k==step: li+=f'<li class="now"><div class="wh"><span class="stepn">{k+1}</span><h2>{t}</h2></div><div class="wb">{body}</div></li>'
        else: li+=f'<li><div class="wh"><span class="stepn">{k+1}</span><h2>{t}</h2></div></li>'
    page(file,title,'machines.html',f'{back("machines.html","Machines")}<div class="narrow">{head(title,"",acts)}<ol class="wiz card">{li}</ol></div>')
def more(t,b_): return f'<details class="more"><summary>{i("fold")}{t}</summary><div>{b_}</div></details>'
KINDS=[('linux','Linux','Over SSH','server'),('win','Windows','Over SSH','desktop'),('dev','Network device','Firewall, switch, storage','wall'),('vm','VMware','ESXi or vCenter','layers')]
form1=f'''<form method="post" action="add-linux-access.html" class="form"><fieldset class="kinds"><legend class="sr">Kind</legend>{''.join(f'<label class="kind"><input type="radio" name="kind" value="{k}"{" checked" if k=="linux" else ""}>{i(ic)}<b>{t}</b><small>{s}</small></label>' for k,t,s,ic in KINDS)}</fieldset>
<div class="two-f">{fld('aa','Address',inp('aa','',ph='10.20.0.73'))}{fld('an','Name',inp('an','',ph='shop-03'))}</div><div class="if-dev">{fld('am','Maker',sel('am',['Fortinet','Palo Alto Networks','Cisco','Juniper','Check Point','Synology','MikroTik','Another one']))}</div><div class="two-f">{fld('ao','Owner',sel('ao',['Nobody','Platform','Web','Data','Office IT','Network'],'Web'))}{fld('ap','Port',inp('ap','',ph='The usual one'))}</div><div class="next">{btn('Next','right',main=True)}</div></form>'''
wiz('add.html',0,form1,acts=btn('Add from a list','list','add-list.html'))
wiz('add-error.html',0,form1.replace(fld('aa','Address',inp('aa','',ph='10.20.0.73')),fld('aa','Address',inp('aa','10.99.0.4'),err='Not in a network that Provaset may scan')),acts=btn('Add from a list','list','add-list.html'))
KEY='restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0sampleKeyOfTheDrawing provaset'
LIN=f"""sudo useradd --no-create-home --home-dir /home/provaset --shell /bin/sh --key PASS_MAX_DAYS=-1 provaset
sudo usermod --password '*' provaset
sudo install -d -m 755 -o root -g root /home/provaset /home/provaset/.ssh
echo '{KEY}' | sudo tee /home/provaset/.ssh/authorized_keys
sudo chmod 644 /home/provaset/.ssh/authorized_keys"""
go=lambda href,t='I did it, go on',b2='':f'<form method="post" action="{href}" class="next">{btn(t,"right",main=True)}{b2}</form>'
wiz('add-linux-access.html',1,f'<p>Run this on shop-03. The account can only read, and has no password.</p>{cmd(LIN)}'+more('Red Hat, Rocky or Alma','<p>One line more:</p>'+cmd('sudo restorecon -R /home/provaset'))+more('Alpine',cmd("adduser -D -H -h /home/provaset -s /bin/sh provaset\necho 'provaset:*' | chpasswd -e"))+more('Use a login that is there',fld('al','Login',sel('al',['provaset-linux']))+fld('au','User on the machine',inp('au','provaset')))+go('add-linux-key.html'),['Linux, shop-03, 10.20.0.73'])
FP='SHA256:q7Vb2mXe9Kd1uPzR4fTn6sWy8cJa0LgH5oEi3BtNvMk'
def fp(s): return '<span class="fp mono">'+' '.join([s[:7]]+[s[7:][k:k+4] for k in range(0,len(s)-7,4)])+'</span>'
PRINT='for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -f "$f"; done'
wiz('add-linux-key.html',2,f'<p>Somebody answers at 10.20.0.73 with this key:</p>{fp(FP)}<p>Show the key on shop-03 itself, and paste the line here.</p>{cmd(PRINT)}<form method="post" action="add-linux-check.html" class="form">{fld("kl","Line from shop-03",inp("kl",ph="256 SHA256:"))}<div class="next">{btn("Compare","right",main=True)}{btn("I compared it myself")}</div></form>',['Linux, shop-03, 10.20.0.73','provaset'])
wiz('add-linux-key-differs.html',2,f'{result("alert","These are two different keys","Do not go on before you know why.")}<table class="kv2"><tr><th>Answers at 10.20.0.73</th><td>{fp(FP)}</td></tr><tr><th>Shown on shop-03</th><td>{fp("SHA256:Zk4Pb9Wd6HxU2jNq5aGc7rTe1yQm8vSo3iLf0nKhBwX")}</td></tr></table><form method="post" action="add-linux-check.html" class="next">{btn("Compare again","again","add-linux-key.html",main=True)}{btn("Change the address",href="add.html")}</form>',['Linux, shop-03, 10.20.0.73','provaset'])
def reads(rows): return '<ul class="reads">'+''.join(f'<li class="{c}">{i({"d":"check","q":"c-q","n":"scans","":"clock"}[c])}<b>{a}</b><span class="q">{b_}</span></li>' for a,b_,c in rows)+'</ul>'
DL=['Linux, shop-03, 10.20.0.73','provaset','The same on both sides']
wiz('add-linux-checking.html',3,reads([('Login','provaset','d'),('Software','412 packages','d'),('What runs','','n'),('Settings','','')])+f'<div class="next"><button class="btn main" type="button" disabled>{i("scans")}Start the first scan</button></div>',DL)
wiz('add-linux-check.html',3,reads([('Login','provaset','d'),('Software','412 packages','d'),('What runs','61 programs, 5 ports','d'),('Settings','All','d')])+go('firstscan.html','Start the first scan'),DL)
wiz('add-linux-check-part.html',3,reads([('Login','provaset','d'),('Software','412 packages','d'),('What runs','61 programs, 5 ports','d'),('Settings','<code>/etc/ssh/sshd_config</code> could not be opened','q')])+f'<div class="let"><b>Let the scanner read it</b>{cmd("sudo setfacl -m u:provaset:r /etc/ssh/sshd_config")}</div>'+go('firstscan.html','Start the first scan',btn('Check again','again')),DL)
wiz('add-linux-refused.html',3,result('alert','The login was refused','10.20.0.73 does not take the key of provaset')+f'<p>This puts the key on the machine again:</p>{cmd(chr(10).join(LIN.split(chr(10))[2:]))}'+more('It still does not work','<p>The machine writes down why:</p>'+cmd('sudo journalctl -u ssh -u sshd -n 20 --no-pager'))+f'<form method="post" action="add-linux-check.html" class="next">{btn("Check again","again",main=True)}{btn("Use another login",href="add-linux-access.html")}</form>',DL)
wiz('add-linux-silent.html',2,result('alert','Nobody answers at 10.20.0.73','Port 22, tried for 10 seconds')+f'<p>Is it on, and does a firewall let 10.20.0.2 through? This shows on shop-03 whether sshd waits:</p>{cmd("sudo ss -lntp | grep sshd")}<form method="post" action="add-linux-key.html" class="next">{btn("Try again","again",main=True)}{btn("Change the address",href="add.html")}</form>',['Linux, shop-03, 10.20.0.73','provaset'])
WINP="""(Get-FileHash C:\\ProvasetSetup\\Prepare-ProvasetTarget.ps1).Hash -eq 'THE HASH STANDS HERE'
Unblock-File C:\\ProvasetSetup\\Prepare-ProvasetTarget.ps1
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\\ProvasetSetup\\Prepare-ProvasetTarget.ps1 -Key 'ssh-ed25519 AAAA...' -From 10.20.0.2"""
wiz('add-windows-access.html',1,f'<ol class="todo"><li><b>Save this file in C:\\ProvasetSetup on pc-21</b><p>{btn("Prepare-ProvasetTarget.ps1","download",say="Download starts",small=True)}</p></li><li><b>Open PowerShell as administrator and paste the lines one by one</b>{cmd(WINP)}</li><li><b>Read the list, and type yes</b></li></ol>'+more('Take it back later',cmd("powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\\ProvasetSetup\\Prepare-ProvasetTarget.ps1 -Undo"))+go('add-windows-key.html'),['Windows, pc-21, 10.20.4.21'])
wiz('add-windows-key.html',2,f'<p>Somebody answers at 10.20.4.21 with this key:</p>{fp(FP)}<p>The script has printed a line that begins with ED25519. Paste it here.</p><form method="post" action="add-linux-check.html" class="form">{fld("kl","Line from pc-21",inp("kl",ph="ED25519  SHA256:"))}<div class="next">{btn("Compare","right",main=True)}{btn("I compared it myself")}</div></form>',['Windows, pc-21, 10.20.4.21','provaset'])
FORT="""config system snmp sysinfo
  set status enable
end
config system snmp user
  edit provaset
    set queries enable
    set security-level auth-priv
    set auth-proto sha256
    set auth-pwd THE-FIRST-SECRET-STANDS-HERE
    set priv-proto aes
    set priv-pwd THE-SECOND-SECRET-STANDS-HERE
  next
end"""
wiz('add-device-access.html',1,f'<p>Run this on fw-02. The user can only read.</p>{cmd(FORT)}'+more('Use a user that is there',fld('su','User',inp('su'))+fld('s1','Secret for the check',inp('s1','','password'))+fld('s2','Secret for the encryption',inp('s2','','password')))+go('add-device-key.html'),['Network device, fw-02, 10.20.0.3'],names_=[ST[0],ST[1],'Compare the name',ST[3]])
wiz('add-device-key.html',2,f'<p>The device at 10.20.0.3 gives this name:</p><span class="fp mono">8000 3a8c 0400 1b2c 5e7f</span><p>Show the name on fw-02 itself, and paste it here.</p>{cmd("get system snmp sysinfo | grep engine-id")}<form method="post" action="add-linux-check.html" class="form">{fld("kl","Name from fw-02",inp("kl"))}<div class="next">{btn("Compare","right",main=True)}{btn("I compared it myself")}</div></form>',['Network device, fw-02, 10.20.0.3','provaset'],names_=[ST[0],ST[1],'Compare the name',ST[3]])
wiz('add-vmware-access.html',1,f'<ol class="todo"><li><b>In the Host Client open Manage, Security and users, Users</b><p>Add the user provaset with a password of its own.</p></li><li><b>Open Host, Actions, Permissions</b><p>Give provaset the role Read-only.</p></li></ol><form method="post" action="add-vmware-key.html" class="form"><div class="two-f">{fld("vu","User",inp("vu","provaset"))}{fld("vp","Password",inp("vp","","password"))}</div><div class="next">{btn("Next","right",main=True)}</div></form>',['VMware, vm-host-02, 10.20.0.94'],names_=[ST[0],ST[1],'Compare the certificate',ST[3]])
wiz('add-vmware-key.html',2,f'<p>The host at 10.20.0.94 shows this certificate:</p><span class="fp mono">4F:1C 9A:77 E2:0B 53:D8 6E:21 B4:90 C7:3F 18:AA</span><p>Show it on the host itself, over SSH or at its screen, and paste the line here.</p>{cmd("openssl x509 -noout -fingerprint -sha256 -in /etc/vmware/ssl/rui.crt")}<form method="post" action="add-linux-check.html" class="form">{fld("kl","Line from vm-host-02",inp("kl",ph="sha256 Fingerprint="))}<div class="next">{btn("Compare","right",main=True)}{btn("I compared it myself")}</div></form>',['VMware, vm-host-02, 10.20.0.94','provaset'],names_=[ST[0],ST[1],'Compare the certificate',ST[3]])
page('add-list.html','Add from a list','machines.html',panel_page('Add from a list',f'''<p>One line for each machine: name, address, owner, tags.</p>{btn('Empty file','download',say='Download starts',small=True)}{fld('lf','File',inp('lf','','file',x='accept=".csv"'))}{fld('lt','Or paste it','<textarea id="lt" name="lt" rows="5" class="mono" placeholder="shop-03,10.20.0.73,Web,shop"></textarea>')}{fld('ll','Login',sel('ll',['provaset-linux','svc-provaset','api-firewall']))}''',btn('Next','right',main=True)+btn('Cancel',href='add.html'),'add.html','Add a machine','add-list-check.html'))
LS=[('shop-03','10.20.0.73','Web','ok',''),('shop-04','10.20.0.74','Web','ok',''),('web-01','10.20.0.11','Web','no','Is there already'),('print-01','10.99.0.4','Office IT','no','Not in a network that Provaset may scan')]
page('add-list-check.html','Add 2 machines','machines.html',back('add-list.html','Add from a list')+head('Add 2 machines','4 lines, 2 are left out',f'<form method="post" action="machines.html">{btn("Add 2 machines","plus",main=True)}</form>')+f'<section class="card">{table(["x","w150","w150","w320"],["Machine","Address","Owner",""],[f"""<tr><td class="wide"><b>{a}</b></td><td class="mono">{b_}</td><td>{c}</td><td class="right">{f"<span class=why2>{i(chr(97)+chr(108)+chr(101)+chr(114)+chr(116))}{w}</span>" if s=="no" else "New"}</td></tr>""" for a,b_,c,s,w in LS])}</section>')
