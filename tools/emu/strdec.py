"""Reference model of dp_string_decrypt (ARX keystream keyed by the 8-word table inside the real pool).

The table is read from the decrypted pool (content1.bin, DP_DECRYPTED or data/decrypted) at
data["string_keytab"] of the build file matched to DP_BIN."""
import os,struct,sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dpenv, dpbuild
M=0xffffffff
_BI=dpbuild.for_binary(dpenv.BIN) if os.path.exists(dpenv.BIN) else dpbuild.load()
_POOL=open(os.path.join(os.environ.get('DP_DECRYPTED', dpenv.data('decrypted')), 'content1.bin'),'rb').read()
T=struct.unpack_from('<8I',_POOL,_BI.data('string_keytab')-_BI.vsection('__content2')[1])
def block(x,y):  # x=v51 (a1[0]), y=v50 (a1[1])
    c=0
    while True:
        v17,v18=x,y
        v72=(v18+c+v17+(((v17<<6)^(v17>>8))&M)+T[c&6])&M
        c1=c|1
        v74=(v17+c1+v72+(((v72<<6)^(v72>>8))&M)+T[c1&7])&M
        done=c>=62
        c+=2; y,x=v72,v74
        if done: break
    return v72,v74
def dec(blob,n):
    x,y=struct.unpack('<II',blob[:8]); data=blob[8:]
    out=bytearray()
    for i in range(n):
        if i%8==0:
            v72,v74=block(x,y); ks=struct.pack('<II',v74,v72); y,x=v72,v74
        out.append(data[i]^ks[i%8])
    return bytes(out)
if __name__=='__main__':
    b=bytes.fromhex("6d626244746968696e4142746f6364637872456c6b63746f70717941654774616c746342637842796c617077614876717349634545426477766d757448744668")
    print(dec(b,32).hex())
