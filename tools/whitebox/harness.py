import struct
from unicorn import *
from unicorn.arm64_const import *
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dpenv
BIN=dpenv.BIN
TAB=dpenv.data("decrypted","content9_l1.bin")
D=open(BIN,'rb').read(); T=open(TAB,'rb').read()
HEAP=0x50000000;STACK=0x70000000;END=0x42000000;TB=0x60000000
def make():
    mu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    mu.mem_map(0,0x1c0000); mu.mem_write(0,D[:0x1c0000])
    mu.mem_map(0xbc0000,0x160000); mu.mem_write(0xbc0000,D[0x1c0000:0x320000])
    mu.mem_map(0x1c0000,0xa00000)  # rest of DATA (zero/common)
    mu.mem_map(HEAP,0x400000);mu.mem_map(STACK,0x100000);mu.mem_map(END,0x1000)
    mu.mem_map(TB,(len(T)+0xfff)&~0xfff); mu.mem_write(TB,T)
    mu.mem_write(0x1BCF10,struct.pack('<Q',TB))
    return mu
def call(mu,fn,args,count=200_000_000):
    mu.reg_write(UC_ARM64_REG_SP,STACK+0xF0000);mu.reg_write(UC_ARM64_REG_LR,END)
    for i,v in enumerate(args): mu.reg_write(UC_ARM64_REG_X0+i,v)
    mu.emu_start(fn,END,count=count)
    return mu.reg_read(UC_ARM64_REG_X0)
INP=HEAP+0x100000; OUT=HEAP+0x200000
def wb1(mu,data,mode=0):
    mu.mem_write(INP,data); mu.mem_write(OUT,b'\0'*len(data))
    call(mu,0xA6DA4,(mode,INP,OUT,len(data)))
    return bytes(mu.mem_read(OUT,len(data)))
OLEN=HEAP+0x300000
def wb2(mu,data,count=200_000_000):
    mu.mem_write(INP,data); mu.mem_write(OUT,b'\0'*64); mu.mem_write(OLEN,b'\0'*8)
    r=call(mu,0xC4848,(INP,len(data),OLEN,OUT,TB),count)
    ol=struct.unpack('<Q',bytes(mu.mem_read(OLEN,8)))[0]
    return r, ol, bytes(mu.mem_read(OUT,max(ol,0) if ol<64 else 64))
HEAPPTR=[HEAP+0x340000]
def install_libc(mu):
    def R(n): return mu.reg_read(UC_ARM64_REG_X0+n)
    def ret(v=None):
        if v is not None: mu.reg_write(UC_ARM64_REG_X0,v)
        mu.reg_write(UC_ARM64_REG_PC,mu.reg_read(UC_ARM64_REG_LR))
    def h(mu,addr,size,u):
        if addr==0x19b318:   # malloc
            n=R(0); p=HEAPPTR[0]; HEAPPTR[0]+=(n+15)&~15; ret(p)
        elif addr==0x19b324: # memcpy
            d,s,n=R(0),R(1),R(2); mu.mem_write(d,bytes(mu.mem_read(s,n))); ret(d)
        elif addr==0x19b1f8: ret()   # free
        elif addr==0x122678: # memzero(p,n)
            if R(1): mu.mem_write(R(0),b'\0'*R(1))
            ret()
    for a in (0x19b318,0x19b324,0x19b1f8,0x122678): mu.hook_add(UC_HOOK_CODE,h,begin=a,end=a)
