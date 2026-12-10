import bisect
class Sym:
    def __init__(s, emu):
        s.emu=emu; s.mt={}
    def __call__(s, a):
        m=s.emu.find_module_by_address(a)
        if not m: return hex(a)
        if m.name not in s.mt:
            t=sorted((y.address,y.name) for y in m.symbols if m.base<=y.address<m.base+m.size)
            s.mt[m.name]=(t,[x[0] for x in t])
        t,k=s.mt[m.name]
        i=bisect.bisect_right(k,a)-1
        if i<0: return "%s+%#x"%(m.name,a-m.base)
        return "%s!%s+%#x"%(m.name,t[i][1],a-t[i][0])
def resolve_dbg(emu, S, txt, raw=False):
    mn,off=txt.split('!'); off=int(off,16)
    m=emu.find_module(mn)
    a=off-(m.macho_info.image_base if m.is_macho else 0)+m.base
    return a if raw else S(a)
