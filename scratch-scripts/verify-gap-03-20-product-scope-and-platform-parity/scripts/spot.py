import json, re, sys, collections
d = json.load(open(sys.argv[1]))
vs = d["vulnerabilities"]
def cnt(pred):
    a = [e for e in vs if pred(e)]
    return len(a), sum(1 for e in a if e["dateAdded"].startswith("2026")), a
def show(name, pred, list_=False):
    n, n26, a = cnt(pred)
    print(f"{name}: {n} ({n26})")
    if list_:
        c = collections.Counter((e["vendorProject"], e["product"]) for e in a)
        for k, v in c.most_common(): print("    ", v, k)
V = lambda e: e["vendorProject"]; P = lambda e: e["product"]
show("Exchange (MS product ~ Exchange)", lambda e: V(e)=="Microsoft" and re.search("Exchange", P(e)), True)
show("SharePoint", lambda e: V(e)=="Microsoft" and re.search("SharePoint", P(e)), True)
show("SAP vendor", lambda e: V(e)=="SAP", True)
show("WebLogic/Fusion", lambda e: V(e)=="Oracle" and re.search("WebLogic|Weblogic|Fusion Middleware", P(e)), True)
show("Tomcat", lambda e: re.search("Tomcat", P(e)), True)
show("ColdFusion", lambda e: re.search("ColdFusion", P(e)), True)
show("Zimbra", lambda e: re.search("Zimbra", P(e)) or V(e) in ("Synacor","Zimbra"), True)
show("Confluence/Jira", lambda e: V(e)=="Atlassian", True)
show("NetScaler/Citrix ADC", lambda e: V(e)=="Citrix", True)
show("vCenter", lambda e: re.search("vCenter", P(e)), True)
show("ESXi", lambda e: re.search("ESX", P(e)), True)
show("Oracle Java", lambda e: V(e)=="Oracle" and re.search("Java|JRE|JDK", P(e)), True)
show("Log4j", lambda e: re.search("Log4j", P(e), re.I), True)
show("SQL Server", lambda e: re.search("SQL Server", P(e)), True)
show("MongoDB vendor", lambda e: re.search("mongo", V(e)+P(e), re.I), True)
show("Oracle Database", lambda e: V(e)=="Oracle" and re.search("Database", P(e)), True)
show("PostgreSQL", lambda e: re.search("postgres", V(e)+P(e), re.I), True)
show("MySQL/MariaDB", lambda e: re.search("mysql|mariadb", V(e)+P(e), re.I), True)
show("Kubernetes", lambda e: re.search("kubernetes|k8s|kubelet", V(e)+P(e)+e["vulnerabilityName"]+e["shortDescription"], re.I), True)
show("Hyper-V product", lambda e: re.search("Hyper-V", P(e)), True)
show("Hyper-V in name/desc", lambda e: re.search("Hyper-V", P(e)+e["vulnerabilityName"]+e["shortDescription"]), True)
show("Trivy", lambda e: re.search("trivy|Aqua", V(e)+P(e), re.I), True)
for e in vs:
    if re.search("trivy", V(e)+P(e), re.I): print(e["cveID"], e["dateAdded"], e["vulnerabilityName"], e.get("cwes"))
for vend in ["D-Link","Zyxel","QNAP","NETGEAR","ServiceNow"]:
    show("vendor "+vend, lambda e, vend=vend: V(e)==vend)
show("vendor startswith D-Link", lambda e: V(e).startswith("D-Link"))
show("vendor startswith QNAP", lambda e: V(e).startswith("QNAP"))
show("oracle all", lambda e: V(e)=="Oracle", True)
