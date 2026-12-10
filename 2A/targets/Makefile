CC      = gcc
# 32 位、关栈保护、关 PIE（基址固定，便于教学演示）
# -mpreferred-stack-boundary=2：回到经典 i386 的 4 字节栈对齐 ABI，
#   否则 gcc 会插入 and esp,0xfffffff0 + lea esp,[ecx-0x4]; ret 的序言/尾声，
#   返回地址不再位于 [ebp+4]，payload 构造会偏离课堂上的经典模型。
CFLAGS  = -m32 -mpreferred-stack-boundary=2 -fno-stack-protector -no-pie -fno-builtin -g

all: ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 dlresolve

ret2text: ret2text.c
	$(CC) $(CFLAGS) -z noexecstack -o $@ $<

ret2shellcode: ret2shellcode.c
	$(CC) $(CFLAGS) -z execstack -o $@ $<

# 静态链接，让 int 0x80 等 gadget 出现在二进制自己身上
ret2syscall: ret2syscall.c
	$(CC) $(CFLAGS) -static -z noexecstack -o $@ $<

ret2libc1: ret2libc1.c
	$(CC) $(CFLAGS) -z noexecstack -o $@ $<

ret2libc2: ret2libc2.c
	$(CC) $(CFLAGS) -z noexecstack -o $@ $<

ret2libc3: ret2libc3.c
	$(CC) $(CFLAGS) -z noexecstack -o $@ $<

# 附加题：ret2dlresolve（ctf-wiki 高级 ROP）
dlresolve: dlresolve.c
	$(CC) $(CFLAGS) -z noexecstack -o $@ $<

clean:
	rm -f ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 dlresolve srop

.PHONY: all clean
