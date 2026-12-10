from Crypto.Cipher import AES
import json as _json, os as _os
# key and input matrix from wb_extract.py output (default: the committed keys of build 20261106-202612031342)
_KEYS = _os.environ.get("DP_WB_KEYS", _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "..", "data", "maps", "wb_keys.json"))
_W = _json.load(open(_KEYS))
K = bytes.fromhex(_W["aes256_key"])
COLS = [int(c, 16) for c in _W["input_encoding_M_columns"]]
def matvec(cols,x):
    xi=int.from_bytes(x,'big'); o=0
    for i in range(128):
        if xi>>(127-i)&1: o^=cols[i]
    return o.to_bytes(16,'big')
def inv_cols(cols):
    # rows of M: M[r][c] = bit (127-r) of cols[c]
    n=128
    rows=[sum(((cols[c]>>(127-r))&1)<<(127-c) for c in range(n)) for r in range(n)]
    aug=[(rows[r],1<<(127-r)) for r in range(n)]
    for c in range(n):
        bit=1<<(127-c)
        p=next(i for i in range(c,n) if aug[i][0]&bit)
        aug[c],aug[p]=aug[p],aug[c]
        for i in range(n):
            if i!=c and aug[i][0]&bit: aug[i]=(aug[i][0]^aug[c][0],aug[i][1]^aug[c][1])
    inv_rows=[aug[r][1] for r in range(n)]
    return [sum(((inv_rows[r]>>(127-c))&1)<<(127-r) for r in range(n)) for c in range(n)]
ICOLS=inv_cols(COLS)
A=AES.new(K,AES.MODE_ECB)
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def Dp(x): return A.decrypt(matvec(COLS,x))      # white-box core
def Ep(y): return matvec(ICOLS,A.encrypt(y))     # its inverse
def wrap(P,iv=b'\xa6'*8,E=Ep):
    n=len(P)//8; R=[P[8*i:8*i+8] for i in range(n)]; a=iv
    for j in range(6):
        for i in range(n):
            B=E(a+R[i]); t=n*j+i+1
            a=xor(B[:8],t.to_bytes(8,'big')); R[i]=B[8:]
    return a+b''.join(R)
def unwrap(C,D=Dp):
    n=len(C)//8-1; a=C[:8]; R=[C[8+8*i:16+8*i] for i in range(n)]
    for j in range(5,-1,-1):
        for i in range(n-1,-1,-1):
            t=n*j+i+1; B=D(xor(a,t.to_bytes(8,'big'))+R[i]); a=B[:8]; R[i]=B[8:]
    return a,b''.join(R)
def kwp_wrap(P,E=Ep):
    m=len(P); iv=bytes.fromhex('a65959a6')+m.to_bytes(4,'big')
    P=P+b'\0'*((-m)%8)
    if len(P)==8: return E(iv+P)
    return wrap(P,iv,E)
def kwp_unwrap(C,D=Dp):
    if len(C)==16:
        B=D(C); a,R=B[:8],B[8:]
    else: a,R=unwrap(C,D)
    assert a[:4]==bytes.fromhex('a65959a6'),a.hex()
    m=int.from_bytes(a[4:],'big'); assert len(R)-8<m<=len(R) and R[m:]==b'\0'*(len(R)-m)
    return R[:m]
