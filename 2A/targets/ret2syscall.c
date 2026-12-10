/* 实验 2A - 第 3 题 ret2syscall
 * 对应 PDF p.31-38：
 *   - 开启 NX，栈上代码不能执行
 *   - 没有 system 函数，但 data 段里有 "/bin/sh" 字符串
 *   - 用 gadget 布置 eax=0xb(execve) ebx=/bin/sh ecx=0 edx=0，再跳 int 0x80
 */
#include <stdio.h>

char sh[] = "/bin/sh";   /* 留在 data 段，供 gadget 链引用 */

/* 教学用 gadget：
 * 真实的 ret2syscall 题目里，这类 "pop reg; ret" 在静态二进制/libc 中成百上千地散落，
 * ROPgadget 一搜一大把。而这个靶子太小，gcc 11 静态链接后恰好不含
 * "pop ecx; ret"(59 c3) 和 "pop edx; ret"(5a c3) 这两个字节序列，
 * 因此显式保留两个干净的寄存器赋值 gadget，便于演示系统调用参数的构造。
 * 它们相当于真实题目中"随手就能搜到"的那类片段，不影响攻击原理。
 */
__asm__(
    ".text\n"
    ".globl gadget_pop_ecx_ret\n"
    "gadget_pop_ecx_ret:\n"
    "    popl %ecx\n"
    "    ret\n"
    ".globl gadget_pop_edx_ret\n"
    "gadget_pop_edx_ret:\n"
    "    popl %edx\n"
    "    ret\n"
);

int main(void)
{
    char buf[100];

    puts("Welcome to the ret2syscall challenge!");
    gets(buf);
    return 0;
}
