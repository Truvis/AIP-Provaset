import json,sys
tags=['Revenues','RevenueFromContractWithCustomerExcludingAssessedTaxTax','ResearchAndDevelopmentExpense','SellingAndMarketingExpense','GeneralAndAdministrativeExpense','GrossProfit','CostOfRevenue','OperatingIncomeLoss','NetIncomeLoss','ShareBasedCompensation','AllocatedShareBasedCompensationExpense']
for c,name in [('0001660280','Tenable'),('0001107843','Qualys'),('0001560327','Rapid7')]:
    d=json.load(open(f'sec/cf_{c}.json'))
    print('=====',name,d.get('entityName'))
    dei=d['facts'].get('dei',{})
    for k in dei:
        if 'Employee' in k: 
            for u,v in dei[k]['units'].items():
                print(' DEI',k,[(x['end'],x['val'],x['form']) for x in v][-5:])
    g=d['facts']['us-gaap']
    for t in tags:
        if t not in g: continue
        for u,vals in g[t]['units'].items():
            # full-year 10-K values
            fy={}
            for x in vals:
                if x.get('form')=='10-K' and x.get('fp')=='FY' and 'start' in x:
                    s,e=x['start'],x['end']
                    if s[5:]=='01-01' and e[5:]=='12-31':
                        fy[e[:4]]=(x['val'],x['accn'],x['filed'])
            out=[(y,fy[y][0]) for y in sorted(fy)][-6:]
            print(' ',t,out)
            # latest quarterly
            q=[(x['start'],x['end'],x['val'],x['form'],x['filed']) for x in vals if x.get('form')=='10-Q' and 'start' in x]
            q=sorted(set(q),key=lambda r:(r[1],r[0]))
            print('    latest10Q',q[-3:])
    for k in g:
        if 'Employee' in k and 'Number' in k: print('  gaap',k)
