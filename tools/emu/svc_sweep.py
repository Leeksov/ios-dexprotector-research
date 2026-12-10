# SVC sweep: run each SVC-containing function in unicorn (svc_emu) with either the current IDB
# __text (deobfuscated) or the ORIGINAL file __text, log x16 + args at every SVC.
import sys, os, json, struct
D=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D); sys.path.insert(0, os.path.dirname(D))
import dpenv
import svc_emu
from unicorn.arm64_const import *
BIN=dpenv.BIN
mode=sys.argv[1]
TEXT=(open(BIN,'rb').read()[0x8000:1682844] if mode=='orig' else bytes(__import__('lite_emu').Emu(patched=True).uc.mem_read(0x8000,1682844-0x8000)))
FUNCS={0x848c4:'dp_bootstrap_lazy_init',0x9c4f8:'osversion_is_pre_ios14',0x9d46c:'devmode_raw',0x9e200:'jb_paths_a',0xa17d4:'jb_paths_b',
 0xff168:'vm_preboot',0x100e00:'vphone_hw',0x101714:'apticket',0x101ac8:'bundle_owner',0x1067c8:'name2oid',0x106ccc:'jb_preboot',0x13e398:'sysctl_osver'}
res={}
for fn,nm in FUNCS.items():
    def p202(se,a,info):
        mib=struct.unpack('<%di'%min(a[1],6),bytes(se.uc.mem_read(a[0],4*min(a[1],6))))
        if mib[:2]==(1,65) and a[2]:
            se.uc.mem_write(a[2],b'20E247\0'); se.uc.mem_write(a[3],struct.pack('<Q',7))
        return 0
    def p169(se,a,info):
        if a[2]: se.uc.mem_write(a[2],struct.pack('<I',0x00000301))   # CS_VALID|CS_HARD|CS_KILL|CS_ENFORCEMENT|... no CS_DEBUGGED
        return 0
    e=svc_emu.SE({202:p202,169:p169}); e.uc.mem_write(0x8000,TEXT)
    # forced stubs: dp_isPlatformVersionAtLeast -> 1 ; _NSGetExecutablePath fills a path
    from unicorn import UC_HOOK_CODE
    def force(uc,addr,size,ud):
        if addr==0x8008:
            uc.reg_write(UC_ARM64_REG_X0,1); uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_LR))
    e.uc.hook_add(UC_HOOK_CODE,force,begin=0x8008,end=0x8008)
    e.uc.mem_write(0x1bcef8,b'\0'*4)   # g_bootstrap_done = 0 (BSS; IDB dump shows 0xFF)
    def stlxr(uc,addr,size,ud): uc.reg_write(UC_ARM64_REG_X10,1)   # real-HW exclusive-monitor result
    e.uc.hook_add(UC_HOOK_CODE,stlxr,begin=0x8af14,end=0x8af14)
    def nsg(uc,addr,size,ud):
        if e.names.get(addr)=='_NSGetExecutablePath':
            p=b'/private/var/containers/Bundle/Application/2305AA14-F491-40E0-BF02-88BDBABF51AE/Revolut.app/Revolut\0'
            uc.mem_write(e.r(0),p)
    def rp(uc,addr,size,ud):
        if e.names.get(addr)=='realpath$DARWIN_EXTSN':
            src=e.cstr(e.r(0)); dst=e.r(1); uc.mem_write(dst,src+b'\0'); uc.reg_write(UC_ARM64_REG_X0,dst)
        if e.names.get(addr)=='dirname':
            import os.path as op; d=op.dirname(e.cstr(e.r(0))); m=e.malloc(len(d)+1); uc.mem_write(m,d+b'\0'); uc.reg_write(UC_ARM64_REG_X0,m)
    e.uc.hook_add(UC_HOOK_CODE,nsg,begin=0x50000000,end=0x5000ffff); e.uc.hook_add(UC_HOOK_CODE,rp,begin=0x50000000,end=0x5000ffff)
    # generic args: x0/x1 -> scratch buffers holding a sysctl-ish name, sizes
    e.uc.mem_write(0x60f00000,b'security.mac.amfi.developer_mode_status\0'); e.uc.mem_write(0x60f01000,b'\0'*0x1000)
    e.uc.mem_write(0x60f02000,struct.pack('<Q',0x200))
    args=[0x60f00000,0x60f01000,0x60f02000,0x200]
    try: r=e.call(fn,args,20000000)
    except Exception as ex: r='ERR %s pc=%x'%(ex,e.uc.reg_read(UC_ARM64_REG_PC))
    hits=[]
    for l in e.log:
        if isinstance(l[0],str) and l[0].startswith('0x'):
            hits.append({'svc':hex(int(l[0],16)-4),'x16':l[1],'name':l[2],'args':l[3][:4],'info':l[4].decode('latin1') if isinstance(l[4],bytes) else l[4]})
        else: hits.append({'other':str(l)})
    res[nm]={'ret':str(r),'hits':hits}
json.dump(res,open(dpenv.work('svc_sweep_%s.json'%mode),'w'),indent=1)
