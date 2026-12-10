import sys,struct,json
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dpenv
from lite_emu import Emu
from unicorn import *
from unicorn.arm64_const import *
NAMES={33:'access',338:'stat64',339:'fstat64',340:'lstat64',347:'getfsstat64',202:'__sysctl',274:'sysctlbyname',5:'open',6:'close',3:'read',190:'lstat',188:'stat',463:'openat',220:'getattrlist',344:'getdirentries64',  157:'statfs',345:'statfs64',346:'fstatfs64',169:'csops',427:'?',  26:'ptrace',20:'getpid',58:'readlink',196:'getdirentries', 39:'getppid', 469:'fstatat64', 473:'readlinkat',  92:'fcntl',  4:'write'}
PRE=b'/private/preboot'
def statfs(mnton,mntfrom=b'/dev/disk1s6',fstype=b'apfs'):
    b=bytearray(2168)
    struct.pack_into('<IiQQQQQ',b,0,4096,4096,1000,500,500,100,50)
    struct.pack_into('<III',b,60,0x1a,0x4800001,1)
    b[72:72+len(fstype)]=fstype; b[88:88+len(mnton)]=mnton; b[1112:1112+len(mntfrom)]=mntfrom
    return bytes(b)
class SE(Emu):
    def __init__(s,policy=None):
        super().__init__(patched=True)
        pool = os.path.join(os.environ.get('DP_DECRYPTED', dpenv.data('decrypted')), 'content1.bin')   # real string pool
        s.uc.mem_write(s.bi.vsection('__content2')[1], open(pool,'rb').read()); s.log=[]; s.policy=policy or {}
        s.uc.hook_add(UC_HOOK_INTR,s.intr)
        s.uc.hook_add(UC_HOOK_MEM_UNMAPPED,s.unm)
    def unm(s,uc,acc,addr,size,val,ud):
        s.log.append(('UNMAPPED',hex(addr),hex(uc.reg_read(UC_ARM64_REG_PC)))); return False
    def intr(s,uc,intno,ud):
        pc=uc.reg_read(UC_ARM64_REG_PC); x16=uc.reg_read(UC_ARM64_REG_X16)
        if intno!=2:
            s.log.append(('EXC',intno,hex(pc))); uc.emu_stop(); return
        a=[s.r(i) for i in range(6)]
        info=''
        n=NAMES.get(x16,'?')
        ret=0
        def cs(p):
            try: return s.cstr(p,512)
            except: return b'?'
        if x16 in (33,338,340,188,190,5,58,469):
            info=cs(a[0] if x16!=469 else a[1])
        if x16==347:
            mounts=getattr(s,'mounts',None) or [statfs(b'/'),statfs(b'/System/Cryptexes/OS',b'/private/preboot/0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF/cryptex1/current/os.dmg'),statfs(b'/private/var',b'/dev/disk1s2')]
            if a[0]==0: ret=len(mounts)
            else:
                n_=min(a[1]//2168,len(mounts))
                for i in range(n_): uc.mem_write(a[0]+i*2168,mounts[i])
                ret=n_
        if x16 in (338,340):
            uc.mem_write(a[1],b'\0'*144); uc.mem_write(a[1]+4,struct.pack('<HH',getattr(s,'st_mode',0o40755),getattr(s,'st_nlink',0)))
        if x16==274:
            info=cs(a[0])
        if x16==202:
            try: info=str(struct.unpack('<%di'%a[1],bytes(uc.mem_read(a[0],4*a[1]))))
            except: pass
        pol=s.policy.get(x16)
        if pol is not None:
            r=pol(s,a,info) if callable(pol) else pol
            if r is not None: ret=r
        err = ret is not None and ret<0
        s.log.append((hex(pc),x16,n,[hex(v) for v in a],info, ret))
        uc.reg_write(UC_ARM64_REG_X0,(-ret if err else ret)&0xffffffffffffffff)
        nz=uc.reg_read(UC_ARM64_REG_NZCV)
        nz = (nz | (1<<29)) if err else (nz & ~(1<<29))
        uc.reg_write(UC_ARM64_REG_NZCV,nz)
def run(fn,policy=None,args=(),maxi=3000000,mounts=None,st_mode=None):
    e=SE(policy)
    if mounts: e.mounts=mounts
    if st_mode is not None: e.st_mode=st_mode
    try:
        r=e.call(fn,list(args),maxi)
    except UcError as ex:
        r='ERR %s pc=%x'%(ex,e.uc.reg_read(UC_ARM64_REG_PC))
    return e,r
if __name__=='__main__':
    fn=int(sys.argv[1],16)
    e,r=run(fn)
    for l in e.log: print(l)
    print('ret',r)
    print([c for c in e.calls if isinstance(c[1],str)][:40])
