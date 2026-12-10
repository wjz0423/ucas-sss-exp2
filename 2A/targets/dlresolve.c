/* 实验 2A - 附加题（第 7 题）：ret2dlresolve —— 对应 ctf-wiki 高级 ROP
 *   https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/advanced-rop/ret2dlresolve/
 *
 * 靶子设计（教学用）：
 *   - NX 开启；动态链接，有 PLT/GOT 和延迟绑定
 *   - 二进制里既没有 system，也没有 "/bin/sh"
 *   - main() 里 gets(buf) 溢出
 *
 * 攻击思路：不动 libc 地址（不需要泄漏），而是伪造
 *   Elf32_Sym / Elf32_Rel 和字符串 "system"，让动态链接器
 *   _dl_runtime_resolve 自己去解析出 system 并调用 —— 相当于
 *   "骗链接器替我查表"。
 */
#include <stdio.h>

int main(void)
{
    char buf[100];

    puts("Welcome to the ret2dlresolve challenge!");
    gets(buf);
    return 0;
}
