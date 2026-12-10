/* 实验 2A - 第 4 题 ret2libc1
 * 对应 PDF p.39-48：
 *   - 开启 NX
 *   - secure() 里有 system 调用，但参数不是 "/bin/sh"
 *   - rodata 段里存在 "/bin/sh" 字符串
 */
#include <stdio.h>
#include <stdlib.h>

void secure(void)
{
    system("echo 'you are not supposed to be here'");
}

const char sh_str[] = "/bin/sh";   /* 留在 rodata，供 system 当参数用 */

int main(void)
{
    char buf[100];

    if (sh_str[0] == '\0')            /* 保证字符串不被优化掉 */
        printf("%s", sh_str);

    puts("Welcome to the ret2libc1 challenge!");
    gets(buf);
    return 0;
}
