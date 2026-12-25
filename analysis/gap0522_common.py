import gzip, json, re, math
def load2026(path):
    with gzip.open(path, 'rt') as f:
        for line in f:
            yield json.loads(line)
WP_CNAS = {'Patchstack', 'Wordfence', 'WPScan'}
OSS_CNAS = {'GitHub_M', 'VulnCheck', 'apache', 'mozilla', 'PSF', 'Go', 'curl', 'openssl', 'snyk', 'hackerone', '@huntr_ai', 'huntr', 'JFROG', 'eclipse', 'OpenText'} - {'OpenText'}
OSS_CNAS |= {'CPANSec', 'EEF', 'PostgreSQL', 'kubernetes', 'jenkins', 'Checkmarx', 'drupal', 'TYPO3', 'php', 'DSF', 'NLnet Labs', 'isc', 'openvpn', 'OpenSSL', 'Mattermost', 'GNU', 'fedora', 'canonical', 'debian', 'GitLab', 'ASF', 'OpenAnolis', 'OpenHarmony', 'Xen', 'VideoLAN', 'tianocore', 'libreoffice', 'Document Fdn.', 'zephyr', 'KDE', 'GNOME', 'TDF', 'Anolis', 'openEuler', 'NodeJS', 'HashiCorp', 'Joomla', 'Moodle', 'OpenStack', 'Odoo', 'Wireshark', 'OTRS', 'mongodb', 'redis', 'elastic', 'grafana', 'CERTVDE'} - {'CERTVDE'}
IOT_RE = re.compile(r'\b(firmware|router|routers|camera|nvr|dvr|plc|scada|hmi|modem|gateway device|access point|chipset|snapdragon|mediatek|unisoc|exynos|baseband|bios|uefi|bmc|printer|iot|embedded|d-link|tp-link|tenda|totolink|netgear|zyxel|hikvision|dahua|ruijie|draytek|wavlink|linksys|trendnet|asus rt-|utt |h3c|comfast|lb-link|edimax|belkin|ubiquiti|mikrotik|qnap|synology|siemens|schneider|rockwell|mitsubishi electric|omron|abb|moxa|advantech|delta electronics|honeywell|phoenix contact|wago|beckhoff)\b', re.I)
PHP_RE = re.compile(r'(sourcecodester|code-projects|projectworlds|phpgurukul|itsourcecode|campcodes|1000 projects|1000projects|kashipara|anisha|codeastro|fabian ros|carmelogarcia|mayurik|oretnom23|tutorials-website|janobe|razormist)', re.I)
def category(rec):
    cna = rec['cna'] or ''
    aff = rec['affected']
    vp = ' '.join((str(a.get('vendor') or '') + ' ' + str(a.get('product') or '')) for a in aff[:5])
    text = (vp + ' ' + (rec.get('desc') or '')[:600])
    low = text.lower()
    if cna in WP_CNAS or 'wordpress' in low or 'wp-content' in low:
        return 'wordpress'
    if cna == 'Linux' or (vp.lower().strip().startswith('linux linux') and 'kernel' in low):
        return 'linux_kernel'
    if cna == 'VulDB' and (PHP_RE.search(text) or re.search(r'management system|\.php\b', low)):
        return 'small_php'
    if PHP_RE.search(vp):
        return 'small_php'
    if IOT_RE.search(vp) or (cna in ('VulDB', 'twcert', 'icscert', 'CERTVDE', 'siemens', 'schneider', 'Rockwell', 'ABB', 'Moxa', 'Hitachi Energy', 'qualcomm', 'MediaTek', 'Unisoc', 'Nozomi', 'Dragos', 'Honeywell', 'Mitsubishi', 'SICK AG', 'Axis', 'Zyxel', 'DLINK', 'TPLink', 'ASUS', 'NETGEAR', 'QNAP', 'synology', 'hikvision', 'dahua', 'Samsung Mobile', 'google_android', 'Bosch') and IOT_RE.search(low)) or cna in ('icscert', 'qualcomm', 'MediaTek', 'Unisoc', 'siemens', 'schneider', 'Rockwell', 'ABB', 'Moxa', 'Hitachi Energy', 'Mitsubishi', 'SICK AG', 'Zyxel', 'DLINK', 'TPLink', 'QNAP', 'hikvision', 'dahua', 'Honeywell', 'CERTVDE'):
        return 'iot_fw_ics'
    if cna in OSS_CNAS:
        return 'oss'
    if cna == 'mitre':
        return 'mitre'
    if cna == 'VulDB':
        return 'other_cna'
    return None  # decide commercial vs other by vendor-CNA heuristics in caller
def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))

COMMERCIAL = set('''microsoft Chrome oracle ibm redhat apple adobe dell cisco JetBrains hpe google_android nvidia vmware Google_Devices HCL AMZN ProgressSoftware sap Tanium SamsungMobile fortinet intel juniper Hitachi WatchGuard huawei suse DEVOLUTIONS Arista f5 palo_alto AMD Zohocorp Foxit brocade autodesk lenovo hp Docker SolarWinds ivanti Acronis Checkmk Google NetScaler Sonatype GoogleCloud sonicwall jci ASUS GitHub_P zte Okta N-able OpenText Qt trendmicro Fortra NI Absolute Octopus Kong atlassian EDB 3DS Nokia Esri Meta Commvault Zabbix Arm Zoom ERIC checkpoint SNOWFLAKE Altium ca Perforce PaperCut Centreon Canva Acer SN Microchip Neo4j blackberry cloudflare Canon Pega netapp symantec Supermicro AMI Zscaler Insyde flexera Delinea NEC Citrix Kaspersky ESET tenable dotCMS WSO2 OX samsung.tv_appliance TV PandoraFMS Temporal imaginationtech Silabs ASUSTOR1 RTI GEN Vivo Eaton airbus bosch THA-PSIRT LY-Corporation POSIT YokogawaGroup Deltaww TXOne Axis Nozomi GitLab mongodb elastic HashiCorp Mattermost'''.split())
OSS_EXTRA = set('''Gitea Symfony openjs wikimedia-foundation XWiki freebsd XEN glibc OpenVPN Pydantic Mautic pretix illumos GRAFANA wolfSSL ConcreteCMS postiz rami.io OpenNMS Vaadin harborist rt-labs HeroDevs canonical Joomla drupal TYPO3 zephyr PostgreSQL jenkins eclipse CPANSec EEF'''.split())
def category_full(rec):
    k = category(rec)
    cna = rec['cna'] or ''
    if k == 'oss' and cna in COMMERCIAL: return 'commercial_vendor'
    if k is not None:
        if k == 'other_cna' and cna == 'VulDB': return 'vuldb_other'
        return k
    if cna in OSS_EXTRA: return 'oss'
    if cna in COMMERCIAL: return 'commercial_vendor'
    return 'other_cna'
