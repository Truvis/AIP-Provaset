import json,sys
d=sys.argv[1]
for cik,name in (('0001660280','Tenable'),('0001107843','Qualys'),('0001560327','Rapid7')):
    j=json.load(open(f'{d}/cf_{cik}.json'))
    print('==',name,j['entityName'],j['cik'])
    g=j['facts']['us-gaap']
    for tag in ('Revenues','RevenueFromContractWithCustomerExcludingAssessedTax','ResearchAndDevelopmentExpense'):
        if tag not in g: print('  no',tag); continue
        for unit,rows in g[tag]['units'].items():
            for r in rows:
                if r.get('form') in ('10-K','10-Q') and r.get('end','')>='2020-12-31' and r.get('start'):
                    s,e=r['start'],r['end']
                    # annual FY2020, FY2025 and 9-month 2026
                    if (s.endswith('-01-01') and e in ('2020-12-31','2025-12-31','2026-09-30','2024-12-31')):
                        print('  ',tag,s,e,r['val'],r['form'],r.get('fy'),r.get('fp'),r.get('filed'),r.get('accn'),r.get('frame'))
