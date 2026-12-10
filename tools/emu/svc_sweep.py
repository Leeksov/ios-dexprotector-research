# SVC sweep: run each SVC-containing function in unicorn (svc_emu) with either the current IDB
# __text (deobfuscated, analysed build only) or the ORIGINAL file __text, log x16 + args at every SVC.
# usage: svc_sweep.py orig|idb      (addresses from the build file matched to DP_BIN)
import sys, os, json, struct
D=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D); sys.path.insert(0, os.path.dirname(D))
import dpenv, dpbuild
import svc_emu
from unicorn.arm64_const import *
BIN=dpenv.BIN
BI=dpbuild.for_binary(BIN)
mode=sys.argv[1]
TA,TS=BI.text
TEXT=(open(BIN,'rb').read()[TA:TA+TS] if mode=='orig' else bytes(__import__('lite_emu').Emu(patched=True).uc.mem_read(TA,TS)))
LABELS={'dp_bootstrap_lazy_init':'dp_bootstrap_lazy_init','rasp_svc_osversion_is_pre_ios14':'osversion_is_pre_ios14',
 'rasp_check_devmode_raw_syscall':'devmode_raw','rasp_check_jb_paths_svc_access_a':'jb_paths_a','rasp_check_jb_paths_svc_access_b':'jb_paths_b',
 'rasp_check_vm_preboot_layout_raw':'vm_preboot','rasp_check_vphone_hw_sysctl_raw':'vphone_hw','rasp_check_apticket_factorydata':'apticket',
 'rasp_check_bundle_owner_root':'bundle_owner','rasp_svc_sysctl_name2oid':'name2oid','rasp_check_jb_preboot_layout_raw':'jb_preboot',
 'rasp_svc_sysctl_kern_osversion':'sysctl_osver'}
FUNCS={BI.sym(n):l for n,l in LABELS.items() if BI.has_sym(n)}
VER_AT_LEAST=BI.sym('dp_isPlatformVersionAtLeast'); PROBE=BI.sym('excl_monitor_probe')
STATUS=UC_ARM64_REG_X0+BI.val('excl_status_reg')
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
    e=svc_emu.SE({202:p202,169:p169}); e.uc.mem_write(TA,TEXT)
    # forced stubs: dp_isPlatformVersionAtLeast -> 1 ; _NSGetExecutablePath fills a path
    from unicorn import UC_HOOK_CODE
    def force(uc,addr,size,ud):
        if addr==VER_AT_LEAST:
            uc.reg_write(UC_ARM64_REG_X0,1); uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_LR))
    e.uc.hook_add(UC_HOOK_CODE,force,begin=VER_AT_LEAST,end=VER_AT_LEAST)
    e.uc.mem_write(BI.data('g_bootstrap_done'),b'\0'*4)   # g_bootstrap_done = 0 (BSS; IDB dump shows 0xFF)
    def stlxr(uc,addr,size,ud): uc.reg_write(STATUS,1)   # real-HW exclusive-monitor result
    e.uc.hook_add(UC_HOOK_CODE,stlxr,begin=PROBE,end=PROBE)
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
