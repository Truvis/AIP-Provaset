import json,sys
for c,name in [('0001660280','Tenable'),('0001107843','Qualys'),('0001560327','Rapid7')]:
    d=json.load(open(f'sec/cf_{c}.json'))
    g=d['facts']['us-gaap']
    print('=====',name)
    for t in ['RevenueFromContractWithCustomerExcludingAssessedTax','ResearchAndDevelopmentExpense','ContractWithCustomerLiabilityCurrent']:
        if t not in g: print(' missing',t); continue
        for u,vals in g[t]['units'].items():
            fy={}
            for x in vals:
                if x.get('form')=='10-K' and 'start' in x and x['start'][5:]=='01-01' and x['end'][5:]=='12-31':
                    fy[x['end'][:4]]=(x['val'],x['accn'],x['filed'])
            print(' ',t,[(y,fy[y][0]) for y in sorted(fy)][-6:])
            if fy: print('    accn of latest',fy[max(fy)])
            q=sorted(set((x['start'],x['end'],x['val'],x['form'],x['filed']) for x in vals if x.get('form')=='10-Q' and 'start' in x),key=lambda r:(r[1],r[0]))
            print('    10Q',q[-3:])
    s=json.load(open(f'sec/sub_{c}.json'))
    r=s['filings']['recent']
    n=0
    for i,f in enumerate(r['form']):
        if f in ('10-K','10-Q') and n<4:
            n+=1
            acc=r['accessionNumber'][i].replace('-','')
            print('  ',f,r['filingDate'][i],r['reportDate'][i],f"https://www.sec.gov/Archives/edgar/data/{int(c)}/{acc}/{r['primaryDocument'][i]}")
