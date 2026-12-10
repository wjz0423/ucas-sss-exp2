/* 实验 2A - 第 1 题 ret2text
 * 对应 PDF p.17-25：
 *   - 只开启 NX
 *   - main() 里 gets(buf) 存在栈溢出
 *   - secure() 里有现成的 system("/bin/sh")，代码段可直接利用
 */
#include <stdio.h>
#include <stdlib.h>

void secure(void)
{
    system("/bin/sh");
}

int main(void)
{
    char buf[100];

    puts("Welcome to the ret2text challenge!");
    gets(buf);
    return 0;
}
