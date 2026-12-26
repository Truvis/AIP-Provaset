import form,jsonschema,json
V=jsonschema.Draft202012Validator(form.SCHEMA); H={"kind":"applies","schema_version":"1.0","distro":"debian","release":"13","made":"2026-12-26T22:00:00Z"}
bad=0
for l in [H]+form.C+form.FLAWS:
    e=[x.message for y in V.iter_errors(l) for x in ([y]+list(y.context))]
    if e: bad+=1; print(l.get('condition') or l.get('ids'),e[:6])
print('bad',bad); K={c['condition']:c for c in form.C}
for f in form.FLAWS:
    a,c=form.answer(f['all'],K,form.READ); print(f['ids'],form.WORD[a],'|',c['condition'])
