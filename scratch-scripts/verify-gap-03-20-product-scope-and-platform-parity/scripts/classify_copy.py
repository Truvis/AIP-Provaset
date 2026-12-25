#!/usr/bin/env python3
"""Classify CISA KEV entries into scanner target classes by vendorProject/product.

Rule based, first match wins. Approximate: KEV vendor/product are free text.
Usage: python3 -I classify_kev.py kev.json [--dump]
"""
import json, re, sys, collections

RULES = [
    # (class, vendor regex, product regex)  -- first match wins
    # ---- cloud control plane / SaaS / hosted
    ("saas_cloud", r"^Microsoft$", r"Azure API Management|Partner Center|Power Pages"),
    ("saas_cloud", r"^ServiceNow$|^Optimizely$|^Twilio$", r"."),
    ("saas_cloud", r"^SAP$", r"Commerce Cloud"),
    # ---- AD / identity
    ("ad_identity", r"^Microsoft$", r"Active Directory|Netlogon|Kerberos"),
    ("ad_identity", r"^ForgeRock$|^Ping Identity$", r"."),
    ("ad_identity", r"^Micro Focus$", r"Access Manager"),
    ("ad_identity", r"^VMware$", r"Workspace ONE Access"),
    # ---- hypervisors and virtualisation management
    ("client_app", r"^Cisco$", r"AnyConnect"),
    ("client_app", r"^Fortra$", r"Cobalt Strike"),
    ("hypervisor", r"^VMware$|^Broadcom$", r"ESX|vCenter|Cloud Foundation|Workstation|Multiple Products|Aria Operations|vRealize|VMware Tools|^Tools$"),
    ("hypervisor", r"^Microsoft$", r"Hyper-V"),
    ("hypervisor", r"^Oracle$", r"VirtualBox"),
    ("hypervisor", r"^Vates$", r"."),
    ("hypervisor", r"^Cisco$", r"HyperFlex"),
    ("hypervisor", r"^Dell$", r"RecoverPoint for Virtual"),
    ("hypervisor", r"^SolarWinds$", r"Virtualization Manager"),
    # ---- databases and data stores
    ("database", r"^Microsoft$", r"SQL Server"),
    ("database", r"^MongoDB$", r"MongoDB and"),
    ("database", r"^Redis$|^MinIO$|^Claris$", r"."),
    ("database", r"^Apache$", r"CouchDB|Kylin|HugeGraph|Solr|Spark|Flink"),
    ("database", r"^Elastic$", r"Elasticsearch"),
    ("database", r"^IBM$", r"InfoSphere"),
    # ---- containers / k8s / CI-CD / dev tooling
    ("container_devops", r"^Docker$|^Argo Project$|^Aquasecurity$|^tj-actions$|^reviewdog$|^Jenkins$|^GitLab$|^JetBrains$|^JFrog$|^Sonatype$|^Gitea$|^Gogs$|^Git$|^Nx$|^Perforce$|^SaltStack$", r"."),
    ("container_devops", r"^Atlassian$", r"Bitbucket"),
    # ---- AI / ML serving stacks (new 2025-2026 class)
    ("ai_ml_stack", r"^BerriAI$|^Langflow$|^GPUStack$|^MLflow$|^Ray-Project$|^Marimo$|^Project MONAI$|^n8n$|^Kestra$", r"."),
    ("ai_ml_stack", r"^IBM$", r"Langflow"),
    ("ai_ml_stack", r"^F5$", r"AI Guardrails"),
    # ---- OT / ICS
    ("ot_ics", r"^Rockwell$|^Siemens$|^Schneider Electric$|^Unitronics$|^OpenPLC$|^Danfoss$|^Delta Electronics$|^InduSoft$|^Trihedral$|^KNX Association$|^Lantronix$|^SolarView$|^Sunhillo$|^Smartbedded$|^Sierra Wireless$|^Nice$|^Dassault", r"."),
    # ---- mobile
    ("mobile", r"^Android$|^Samsung$|^Qualcomm$|^Arm$|^MediaTek$|^Code Aurora$|^SIMalliance$|^Meta Platforms$|^TeleMessage$", r"^(?!MagicINFO).*"),
    ("mobile", r"^Google$", r"Pixel|Chrome for Android"),
    ("mobile", r"^Apple$", r"^iOS$|^iOS and iPadOS$|^iOS, iPadOS, and watchOS$"),
    ("apple_multi_os", r"^Apple$", r"Multiple Products|iOS, iPadOS, and macOS|iOS and macOS|iOS, macOS, watchOS"),
    # ---- Java runtime and bundled libraries / frameworks
    ("java_libs", r"^Oracle$", r"^Java|JRockit"),
    ("java_libs", r"^Apache$", r"Log4j|Struts|Shiro|Axis"),
    ("java_libs", r"^VMware$|^VMware Tanzu$", r"Spring"),
    ("java_libs", r"^XStream$|^JQuery$|^Laravel$|^Rails$|^Yiiframework$|^ThinkPHP$|^PHPUnit$|^PEAR$|^Kludex$|^Vite$|^Vercel$|^Meta$|^TanStack$|^Prettier$|^Npm package$|^React Native Community$|^Primetek$|^ZK Framework$|^Telerik$|^Idunno$|^Ajax.NET Professional$|^ADOdb$|^Spreadsheet::ParseExcel$|^Erlang$|^Embedthis$|^Treck TCP/IP stack$|^OpenSSL$|^FreeType$|^ImageMagick$|^Artifex$|^WebRTC$|^WebKitGTK$|^ChakraCore$|^IETF$|^Perl$", r"."),
    ("java_libs", r"^Red Hat$", r"RichFaces|Seam"),
    ("java_libs", r"^Progress$", r"Telerik UI|ASP.NET AJAX"),
    ("java_libs", r"^Adobe$", r"BlazeDS"),
    ("java_libs", r"^Google$", r"^Brotli$|^Dawn$|^Skia$"),
    ("java_libs", r"^PHP$", r"PHPMailer"),
    ("java_libs", r"^OSGeo$", r"JAI-EXT"),
    ("java_libs", r"^Microsoft$", r"^\.NET|XML Core Services|MSCOMCTL"),
    # ---- enterprise apps and middleware
    ("enterprise_app", r"^Microsoft$", r"Exchange|SharePoint|Configuration Manager|Skype for Business|Internet Information Services|Open Management Infrastructure|Forefront"),
    ("enterprise_app", r"^SAP$|^Synacor$|^Zoho$|^Atlassian$|^SolarWinds$|^Progress$|^Veeam$|^Veritas$|^Commvault$|^Acronis$|^Arcserve$|^NAKIVO$|^Ahsay$|^Kaseya$|^N-able$|^ConnectWise$|^SimpleHelp$|^BeyondTrust$|^Trend Micro$|^Mitel$|^SysAid$|^Nagios$|^Zabbix$|^Paessler$|^ScienceLogic$|^Splunk$|^Wazuh$|^Qlik$|^Metabase$|^Grafana|^TIBCO$|^Hitachi Vantara$|^PaperCut$|^Fortra$|^Cleo$|^CrushFTP$|^Accellion$|^Gladinet$|^Wing FTP Server$|^Soliton|^North Grid$|^Quantum$|^Quest$|^Motex$|^SKYSEA$|^Netwrix$|^PTC$|^Trimble$|^NextGen Healthcare$|^Liferay$|^Sitecore$|^Kentico$|^SmarterTools$|^MDaemon$|^Exim$|^Qualitia$|^Srimax$|^TrueConf$|^Sangoma$|^SignalWire$|^Ignite Realtime$|^Symantec$|^McAfee$|^TeamT5$|^Libraesva$|^Openwave|^Omnissa$|^Rejetto$|^Plex$|^Advantive$|^BQE$|^Acclaim Systems$|^Checkbox$|^Novi Survey$|^Vanderbilt University$|^WSO2$|^Teclib$|^Zammad GmbH$|^EyesOfNetwork$|^rConfig$|^Cacti$|^Looking Glass$|^Justice AV Solutions$|^ProjectSend$|^ownCloud$|^ONLYOFFICE$|^Collabora$|^Unraid$|^Webmin$|^WebPros$|^CWP$|^CyberPersons$|^LiteSpeed$|^Yealink$|^ZKTeco$|^Strapi$|^XWiki$|^SugarCRM$|^EG Secure Solutions$|^PlaySMS$|^UnrealIRCd$|^Samba$|^ISC$|^ProFTPD$|^OpenBSD$|^Nostromo$|^Sudo$|^GNU$|^HP|^Hewlett Packard \(HP\)$|^Micro Focus$|^Elastic$|^MongoDB$|^Pi-hole$|^Adminer$|^phpMyAdmin$", r"."),
    ("enterprise_app", r"^Oracle$", r"WebLogic|Fusion Middleware|E-Business|Agile|HTTP Server|PeopleSoft|ADF Faces|BI Publisher|Intelligence Enterprise|Multiple Products"),
    ("enterprise_app", r"^Apache$", r"."),
    ("enterprise_app", r"^Adobe$", r"ColdFusion|Experience Manager"),
    ("enterprise_app", r"^IBM$", r"."),
    ("enterprise_app", r"^Red Hat$", r"JBoss"),
    ("enterprise_app", r"^Ivanti$", r"Endpoint Manager|MobileIron|Sentry|Cloud Services Appliance"),
    ("enterprise_app", r"^Citrix$", r"Session Recording|Content Collaboration|ShareFile|StoreFront|XenMobile"),
    ("enterprise_app", r"^Fortinet$", r"FortiClient EMS"),
    ("enterprise_app", r"^Cisco$", r"Unified Communications|BroadWorks|Smart Licensing|Identity Services Engine|Access Control System|Data Center Network Manager"),
    ("enterprise_app", r"^Samsung$", r"MagicINFO"),
    ("enterprise_app", r"^Hewlett Packard Enterprise \(HPE\)$", r"OneView"),
    ("enterprise_app", r"^PHP$|^PHP Group$", r"."),
    ("enterprise_app", r"^OSGeo$", r"GeoServer"),
    # ---- web apps / CMS
    ("webapp_cms", r"^WordPress$|^Drupal$|^Joomla!$|^Joomlack$|^JoomShaper$|^Widget Factory$|^iCagenda$|^Balbooa$|^Roundcube$|^Craft CMS$|^vBulletin$|^October CMS$|^Fuel CMS$|^dotCMS$|^DotNetNuke|^TYPO3$|^Six Apart$|^Mirasvit$", r"."),
    ("webapp_cms", r"^Adobe$", r"Commerce|Magento"),
    # ---- firmware / SOHO / IoT / cameras / NAS / printers / BMC
    ("firmware_iot", r"^D-Link|^NETGEAR$|^TP-Link$|^Tenda$|^Netis$|^ASUS$|^DD-WRT$|^Dasan$|^DrayTek$|^MikroTik$|^Ubiquiti$|^Realtek$|^Arcadyan$|^FXC$|^Edimax$|^Hikvision$|^Dahua$|^Reolink$|^Amcrest$|^GeoVision$|^NUUO$|^TVT$|^Digiever$|^PTZOptics$|^QNAP|^Synology$|^TerraMaster$|^LG$|^AMI$|^GIGABYTE$|^Intel$|^Crestron$|^Audinate$|^Grandstream$|^Sumavision$|^IGEL$|^Alcatel$|^Ruckus Wireless$", r"."),
    ("firmware_iot", r"^Zyxel$", r"DSL CPE|Network-Attached|EMG2926|P660HN|GS1900"),
    ("firmware_iot", r"^Cisco$", r"Small Business|RV Series|RV320|VPN Routers|IP Phones"),
    ("firmware_iot", r"^Mitel$", r"SIP Phones"),
    ("firmware_iot", r"^Dell$", r"dbutil"),
    # ---- network and security appliances (researched in round 1)
    ("network_appliance", r"^Cisco$|^Fortinet$|^Palo Alto Networks$|^Citrix$|^Ivanti$|^Pulse Secure$|^SonicWall$|^F5$|^Juniper$|^Sophos$|^Zyxel$|^WatchGuard$|^Check Point$|^Array Networks$|^Barracuda Networks$|^Arista$|^Aviatrix$|^Versa$|^FatPipe$|^Hewlett Packard Enterprise \(HPE\)$|^Broadcom$|^VMware$", r"."),
    # ---- desktop / client apps and browsers (researched in round 1)
    ("client_app", r"^Google$|^Mozilla$|^RARLAB$|^7-Zip$|^Notepad\+\+$|^Kingsoft$|^TeamViewer$|^Daemon$|^Fortra$", r"."),
    ("client_app", r"^Adobe$", r"Flash|Acrobat|Reader"),
    ("client_app", r"^Microsoft$", r"Internet Explorer|Office|Word|Excel|PowerPoint|Outlook|Publisher|Project|Edge|Silverlight|MSHTML|Visual Basic|WordPad|Defender|Malware Protection"),
    ("client_app", r"^Citrix$", r"Workspace Application"),
    ("client_app", r"^Cisco$", r"AnyConnect"),
    # ---- general purpose OS (researched in round 1)
    ("os", r"^Microsoft$|^Linux$", r"."),
    ("os", r"^Apple$", r"macOS|OS X"),
    ("os", r"^Oracle$", r"Solaris"),
    ("os", r"^Red Hat$", r"."),
]

def classify(v, p):
    for cls, vr, pr in RULES:
        if re.search(vr, v) and re.search(pr, p):
            return cls
    return "unclassified"

def main():
    d = json.load(open(sys.argv[1]))
    dump = "--dump" in sys.argv
    vs = d["vulnerabilities"]
    tot = collections.Counter(); y26 = collections.Counter(); rans = collections.Counter()
    ex = collections.defaultdict(collections.Counter)
    for e in vs:
        c = classify(e["vendorProject"], e["product"])
        tot[c] += 1
        if e["dateAdded"].startswith("2026"): y26[c] += 1
        if e.get("knownRansomwareCampaignUse") == "Known": rans[c] += 1
        ex[c][(e["vendorProject"], e["product"])] += 1
    n = len(vs); n26 = sum(y26.values())
    print(f"catalog {d['catalogVersion']} total {n} added_2026 {n26}")
    print("class\tall\tall_pct\t2026\t2026_pct\transomware")
    for c, k in tot.most_common():
        print(f"{c}\t{k}\t{100*k/n:.1f}\t{y26[c]}\t{100*y26[c]/n26:.1f}\t{rans[c]}")
    if dump:
        for c in ex:
            print("==", c)
            for (v, p), k in ex[c].most_common(400):
                print(f"   {k}\t{v}\t{p}")

if __name__ == "__main__":
    main()
