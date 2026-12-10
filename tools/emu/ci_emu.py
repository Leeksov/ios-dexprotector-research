import sys,struct
from svc_emu import *
class CI(SE):
    def __init__(s,fname=b'/usr/lib/system/libsystem_c.dylib',scbase=0x180000000,ti_ret=0,dl_ret=1):
        super().__init__(); s.fname=fname; s.scbase=scbase; s.ti_ret=ti_ret; s.dl_ret=dl_ret
        s.strp=s.malloc(256); s.uc.mem_write(s.strp,fname+b'\0')
        s.aii=s.malloc(512); s.uc.mem_write(s.aii,b'\0'*512); s.uc.mem_write(s.aii+176,struct.pack('<Q',scbase))
    def hk(s,uc,addr,size,ud):
        n=s.names.get(addr,'?')
        x=[s.r(i) for i in range(4)]
        if n=='dladdr':
            s.log.append(('dladdr',hex(x[0]),hex(uc.reg_read(UC_ARM64_REG_LR))))
            uc.mem_write(x[1],struct.pack('<QQQQ',s.strp,0x100000,0,0)); uc.reg_write(UC_ARM64_REG_X0,s.dl_ret); return
        if n=='task_info':
            s.log.append(('task_info',[hex(v) for v in x]))
            uc.mem_write(x[2],struct.pack('<QQi',s.aii,512,1)); uc.reg_write(UC_ARM64_REG_X0,s.ti_ret); return
        return super().hk(uc,addr,size,ud)
def go(**kw):
    e=CI(**kw)
    try: r=e.call(e.bi.sym('rasp_check_code_integrity'),[],30000000)
    except UcError as ex: r='ERR %s pc=%x'%(ex,e.uc.reg_read(UC_ARM64_REG_PC))
    return e,r
if __name__=='__main__':
    for kw in [{}, {'fname':b'/usr/lib/libfoo.dylib'}, {'scbase':0x0}, {'scbase':0x200000000}, {'ti_ret':5},{'dl_ret':0}]:
        e,r=go(**kw); print(kw,'ret',r,e.log[:6], [c for c in e.calls if isinstance(c[1],str)][:5])
