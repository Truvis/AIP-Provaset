import subprocess, sys, signal, time, os
out=sys.argv[1]; marker=sys.argv[2]; sig=getattr(signal,sys.argv[3])
p=subprocess.Popen([sys.executable,'/home/user/vscan/lab/e2e.py','--dry-run','--out',out],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
for line in p.stderr:
    if marker in line: break
time.sleep(float(sys.argv[4])); t=time.monotonic(); p.send_signal(sig); rest=p.stderr.read(); code=p.wait()
print(marker,sys.argv[3],'exit',code,round(time.monotonic()-t,1),'s |',rest.strip().splitlines()[-1])
print(' left:',subprocess.run("docker ps -aq | wc -l; docker network ls -q --filter label=vscan.lab.run | wc -l; ls %s /tmp | grep -cE 'rootfs|vscan-lab'"%out,shell=True,capture_output=True,text=True).stdout.split())
