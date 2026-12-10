/* 实验 2A - 第 6 题 ret2libc3
 * 对应 PDF p.59-71：
 *   - 开启 NX
 *   - secure() 里也没有 system
 *   - 所有段里都没有 "/bin/sh"
 *   - 需要先泄漏 libc 基址（puts(puts@got)），再二次劫持
 */
#include <stdio.h>

int main(void)
{
    char buf[100];

    puts("Welcome to the ret2libc3 challenge!");
    gets(buf);
    return 0;
}
