/* 实验 2A - 第 2 题 ret2shellcode
 * 对应 PDF p.26-30：
 *   - 防护几乎为零：编译时关掉 NX（GNU_STACK -> RWE，栈可执行）
 *   - main() 里 gets(buf) 溢出
 *   - main() 的栈帧里还有一块 buf2，strncpy 会把 payload 复制过去
 *     （PDF p.28 的栈布局图里，buf2 就画在 main() 的栈帧内）
 *   - 为了在开启 ASLR 的机器上可复现，先把 buf2 的地址打印出来
 *     （真实题目里这一步对应"信息泄漏"环节）
 */
#include <stdio.h>
#include <string.h>

int main(void)
{
    char buf[100];
    char buf2[100];

    printf("buf2 is at %p\n", (void *)buf2);
    puts("Welcome to the ret2shellcode challenge!");
    gets(buf);
    strncpy(buf2, buf, 100);
    return 0;
}
