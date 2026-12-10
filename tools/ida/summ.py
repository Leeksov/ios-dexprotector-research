import json,collections,re,sys
st=json.load(open(sys.argv[1]))
full=0; part=0; err=collections.Counter(); reasons=collections.Counter(); tr=0; mat=0; ign=0; ok=0; cond=0
ex=collections.defaultdict(list)
for k,rs in st.items():
    r0=rs[0]
    if 'err' in r0 or 'exc' in r0: err[(r0.get('err') or r0.get('exc'))[:40]]+=1; continue
    if rs[-1].get('full'): full+=1
    else: part+=1
    for r in rs:
        tr+=r.get('tramp',0); mat+=r.get('mat',0); ign+=r.get('ignored',0); ok+=r.get('ok',0); cond+=r.get('cond',0)
        for a,b in r.get('fails',[]):
            kk=re.sub(r'[0-9a-f]{4,}','X',b.split()[0]); reasons[kk]+=1; ex[kk].append((k,a,b))
print("full",full,"part",part,"edges ok",ok,"cond",cond,"tramp",tr,"mat",mat,"ignored",ign); print(err); print(reasons.most_common())
for k in list(ex)[:20]: print(k, ex[k][:3])
