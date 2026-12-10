import os,collections,itertools
from harness import *
from aes_util import *
mu=make(); IV=T[:16]
def run(x): return xor(wb1(mu,x),IV)
def fault_run(x,addr,d):
    tb=T[addr:addr+1024]; new=bytearray(1024)
    for i in range(256): new[4*i:4*i+4]=tb[4*(i^d):4*(i^d)+4]
    mu.mem_write(TB+addr,bytes(new)); o=run(x); mu.mem_write(TB+addr,tb); return o
def collect(rnd,n=3):
    out=[]
    for j in range(16):
        for t in range(n):
            x=os.urandom(16); d=os.urandom(1)[0] or 1
            out.append((run(x),fault_run(x,0x44000+rnd*0x4000+j*0x400,d)))
    return out
def solve(pairs,transform=lambda b:b):
    key=[None]*16
    # group by diff positions
    for c in range(4):
        pos=[(4*c+5*r)%16 for r in range(4)]   # InvShiftRows diagonal of column c
        votes=collections.Counter(); used=0
        for a,b in pairs:
            a=transform(a); b=transform(b)
            dpos=[i for i in range(16) if a[i]!=b[i]]
            if sorted(dpos)!=sorted(pos): continue
            used+=1
            cands=set()
            for j in range(4):
                for e in range(1,256):
                    per=[]
                    for r in range(4):
                        t=gm(IMC[r][j],e); P=pos[r]
                        per.append([k for k in range(256) if SB[a[P]^k]^SB[b[P]^k]==t])
                    if all(per):
                        for tup in itertools.product(*per): cands.add(tup)
            for tt in cands: votes[tt]+=1
        best=votes.most_common(2); print('col',c,'used',used,best)
        for r in range(4): key[pos[r]]=best[0][0][r]
    return bytes(key)
if __name__=='__main__':
    pairs=collect(12)
    print(collections.Counter(tuple(i for i in range(16) if a[i]!=b[i]) for a,b in pairs))
    K0=solve(pairs); print('K0',K0.hex())
