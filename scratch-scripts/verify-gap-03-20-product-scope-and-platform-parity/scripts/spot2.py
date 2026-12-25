import json, re, sys, collections
d = json.load(open(sys.argv[1]))
vs = d["vulnerabilities"]
for e in vs:
    v,p=e["vendorProject"],e["product"]
    if (v=="Microsoft" and re.search("Exchange",p) and e["dateAdded"].startswith("2026")) or "Internet Key Exchange" in p:
        print(e["cveID"], e["dateAdded"], v, "|", p)
    if v=="Atlassian" and e["dateAdded"].startswith("2026"): print(e["cveID"], e["dateAdded"], v, "|", p)
# class sums
import importlib.util
spec = importlib.util.spec_from_file_location("c", sys.argv[2]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
tot=collections.Counter(); y=collections.Counter()
by=collections.defaultdict(list)
for e in vs:
    c=m.classify(e["vendorProject"], e["product"]); tot[c]+=1; by[c].append(e)
    if e["dateAdded"].startswith("2026"): y[c]+=1
r1=["os","client_app","network_appliance"]
print("round1", sum(tot[c] for c in r1), sum(y[c] for c in r1), round(100*sum(tot[c] for c in r1)/len(vs),1), round(100*sum(y[c] for c in r1)/sum(y.values()),1))
print("unreach", sum(tot[c] for c in ["mobile","apple_multi_os","saas_cloud"]), round(100*sum(tot[c] for c in ["mobile","apple_multi_os","saas_cloud"])/len(vs),1))
print("unclassified", tot["unclassified"])
# apple multi-os products
print(collections.Counter(e["product"] for e in by["apple_multi_os"]).most_common())
print(collections.Counter(e["product"] for e in by["mobile"] if e["vendorProject"]=="Apple").most_common())
print("saas", collections.Counter((e["vendorProject"],e["product"]) for e in by["saas_cloud"]).most_common())
print("ai", collections.Counter((e["vendorProject"],e["product"]) for e in by["ai_ml_stack"]).most_common())
print("db", collections.Counter((e["vendorProject"],e["product"]) for e in by["database"]).most_common())
print("hyp", collections.Counter((e["vendorProject"],e["product"]) for e in by["hypervisor"]).most_common())
print("ad", collections.Counter((e["vendorProject"],e["product"]) for e in by["ad_identity"]).most_common())
print("container", collections.Counter((e["vendorProject"],e["product"]) for e in by["container_devops"]).most_common())
# enterprise bucket: distro package style entries
pk = [e for e in by["enterprise_app"] if e["vendorProject"] in ("Exim","Sudo","GNU","Samba","ISC","ProFTPD","OpenBSD","PHP","PHP Group") or (e["vendorProject"]=="Apache" and e["product"] in ("HTTP Server",))]
print("distro-pkg style in enterprise", len(pk))
# network_appliance VMware/Broadcom leftover
print("net vmware", collections.Counter((e["vendorProject"],e["product"]) for e in by["network_appliance"] if e["vendorProject"] in ("VMware","Broadcom","Hewlett Packard Enterprise (HPE)")).most_common())
print("os others", collections.Counter((e["vendorProject"],e["product"]) for e in by["os"] if e["product"] not in ("Windows","Kernel","Win32k")).most_common(40))
