"""Makes the fonts of the PDF reports from the variable fonts of the google/fonts
repository. It needs fonttools. Run: python make.py <directory with the variable
fonts> <output directory>. The results are committed, see README.md."""
import sys, os
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools import subset
src, dst = sys.argv[1], sys.argv[2]
os.makedirs(dst, exist_ok=True)

def feats(f, tag):
    out = {}
    if 'GSUB' not in f: return out
    g = f['GSUB'].table
    for fr in g.FeatureList.FeatureRecord:
        if fr.FeatureTag == tag:
            for li in fr.Feature.LookupListIndex:
                for st in g.LookupList.Lookup[li].SubTable:
                    st = getattr(st, 'ExtSubTable', st)
                    if hasattr(st, 'mapping'): out.update(st.mapping)
    return out

def freeze(f, tag):
    m = feats(f, tag)
    n = 0
    for t in f['cmap'].tables:
        for k, v in list(t.cmap.items()):
            if v in m:
                t.cmap[k] = m[v]; n += 1
    return n

def rename(f, family, style):
    ps = family.replace(' ', '') + '-' + style.replace(' ', '')
    for rec in list(f['name'].names):
        if rec.nameID in (1, 16): rec.string = family
        elif rec.nameID in (2, 17): rec.string = style
        elif rec.nameID == 4: rec.string = family + ' ' + style
        elif rec.nameID == 6: rec.string = ps
        elif rec.nameID == 3: rec.string = ps
        elif rec.nameID == 25: f['name'].names.remove(rec)

def make(infile, axes, family, style, outfile, unicodes=None, freezes=(), keep=('kern', 'mark', 'mkmk')):
    f = TTFont(os.path.join(src, infile))
    f = instancer.instantiateVariableFont(f, axes, inplace=False)
    for t in freezes: print('   freeze', t, freeze(f, t))
    rename(f, family, style)
    o = subset.Options()
    o.layout_features = list(keep); o.name_IDs = ['*']; o.notdef_outline = True; o.glyph_names = False; o.hinting = False; o.legacy_kern = True; o.recalc_bounds = True
    s = subset.Subsetter(o)
    s.populate(unicodes=unicodes or list(f.getBestCmap()))
    s.subset(f)
    p = os.path.join(dst, outfile)
    f.save(p)
    print(outfile, os.path.getsize(p), len(f.getBestCmap()))

I = 'instrumentsans_InstrumentSans.ttf'
f = TTFont(os.path.join(src, I)); print(sorted({x.FeatureTag for x in f['GSUB'].table.FeatureList.FeatureRecord}), 'tnum' , len(feats(f,'tnum')), [a.axisTag for a in f['fvar'].axes])
M = 'splinesansmono_SplineSansMono.ttf'
f = TTFont(os.path.join(src, M)); print(sorted({x.FeatureTag for x in f['GSUB'].table.FeatureList.FeatureRecord}), 'zero', feats(f,'zero'))
for w, n in ((400,'Regular'),(500,'Medium'),(600,'SemiBold')):
    make(I, {'wght': w, 'wdth': 100}, 'Instrument Sans', n, f'InstrumentSans-{n}.ttf')
    make(I, {'wght': w, 'wdth': 100}, 'Instrument Sans Tabular', n, f'InstrumentSansTabular-{n}.ttf', freezes=('tnum',))
for w, n in ((400,'Regular'),(600,'SemiBold')):
    make(M, {'wght': w}, 'Spline Sans Mono', n, f'SplineSansMono-{n}.ttf', freezes=('zero',))
R = lambda *r: [c for a, b in r for c in range(a, b + 1)]
wide = R((0x20,0x24F),(0x250,0x2FF),(0x300,0x36F),(0x370,0x3FF),(0x400,0x52F),(0x1E00,0x1FFF),(0x2000,0x206F),(0x2070,0x20CF),(0x2100,0x218F),(0x2190,0x21FF),(0x2200,0x22FF),(0x2300,0x23FF),(0x25A0,0x25FF),(0x2C60,0x2C7F),(0xA720,0xA7FF),(0xFB00,0xFB06),(0xFFFD,0xFFFD))
for w, n in ((400,'Regular'),(600,'SemiBold')):
    make('notosans_NotoSans.ttf', {'wght': w, 'wdth': 100}, 'Noto Sans', n, f'NotoSans-{n}.ttf', unicodes=wide)
make('notosansarabic_NotoSansArabic.ttf', {'wght': 400, 'wdth': 100}, 'Noto Sans Arabic', 'Regular', 'NotoSansArabic-Regular.ttf', keep=('kern','mark','mkmk','curs'))
make('notosanshebrew_NotoSansHebrew.ttf', {'wght': 400, 'wdth': 100}, 'Noto Sans Hebrew', 'Regular', 'NotoSansHebrew-Regular.ttf')
