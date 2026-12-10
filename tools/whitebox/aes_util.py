SB=[0]*256
p=q=1
while True:
    p=p^((p<<1)&0xff)^(0x1b if p&0x80 else 0)
    q^=q<<1;q^=q<<2;q^=q<<4;q&=0xff
    if q&0x80:q^=0x09
    x=q^((q<<1|q>>7)&0xff)^((q<<2|q>>6)&0xff)^((q<<3|q>>5)&0xff)^((q<<4|q>>4)&0xff)
    SB[p]=x^0x63
    if p==1:break
SB[0]=0x63
ISB=[0]*256
for i,v in enumerate(SB): ISB[v]=i
def gm(a,b):
    r=0
    while b:
        if b&1:r^=a
        a=((a<<1)^0x11b) if a&0x80 else a<<1
        b>>=1
    return r
def mixcol(s,M):
    o=bytearray(16)
    for c in range(4):
        for r in range(4):
            v=0
            for k in range(4): v^=gm(M[r][k],s[4*c+k])
            o[4*c+r]=v
    return bytes(o)
MC=[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
IMC=[[14,11,13,9],[9,14,11,13],[13,9,14,11],[11,13,9,14]]
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def shiftrows(s): return bytes(s[(i+4*(i%4))%16] for i in range(16))
def invshiftrows(s): return bytes(s[(i-4*(i%4))%16] for i in range(16))
def expand(key):
    Nk=len(key)//4; Nr=Nk+6; w=[list(key[4*i:4*i+4]) for i in range(Nk)]
    rc=1
    for i in range(Nk,4*(Nr+1)):
        t=list(w[i-1])
        if i%Nk==0:
            t=t[1:]+t[:1]; t=[SB[b] for b in t]; t[0]^=rc; rc=gm(rc,2)
        elif Nk>6 and i%Nk==4: t=[SB[b] for b in t]
        w.append([a^b for a,b in zip(w[i-Nk],t)])
    return [bytes(sum(w[4*r:4*r+4],[])) for r in range(Nr+1)]
