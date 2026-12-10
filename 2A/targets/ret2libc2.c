/* 实验 2A - 第 5 题 ret2libc2
 * 对应 PDF p.49-58：
 *   - 开启 NX
 *   - secure() 里有 system
 *   - 但所有段里都没有 "/bin/sh" —— 需要用 gets() 自己写进去（写进 .bss 的 buf2）
 */
#include <stdio.h>
#include <stdlib.h>

char buf2[100];   /* .bss 中的可写位置，gets 能把 "/bin/sh" 写到这里 */

void secure(void)
{
    system("echo 'no /bin/sh here'");
}

int main(void)
{
    char buf[100];

    puts("Welcome to the ret2libc2 challenge!");
    gets(buf);
    return 0;
}
