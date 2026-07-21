# Dirty Frag root 认证状态恢复可行性研究

日期：2026-07-22

## 结论

技术上可以在提权成功后恢复本仓库造成的页缓存污染，而且恢复不必等到交互式 root shell 退出：一旦子进程已经取得 UID 0，随后恢复 `/usr/bin/su` 或 `/etc/passwd` 的原始视图不会撤销该进程已经建立的凭据。

当前代码已经实现正常退出路径的降低危害措施：污染前保存目标字节和关键元数据；每次 RxRPC 尝试在独立子进程中完成，使其返回时自动释放 `/etc/passwd` 映射；ESP 失败转入 RxRPC 前、RxRPC 重试前以及 root shell 正常退出后，父进程都会对所有可能污染的目标执行页对齐的 `POSIX_FADV_DONTNEED`，随后从新文件视图逐字节验证。验证失败返回状态 `7`，不宣称恢复成功（[`exp.c:1696`](../exp.c#L1696)、[`exp.c:1769`](../exp.c#L1769)、[`exp.c:2050`](../exp.c#L2050)、[`exp.c:2148`](../exp.c#L2148)）。

这项实现只覆盖用户本轮要求的正常 `exit`/`Ctrl+D` 场景，不能满足严格安全要求，原因有四个：

1. 恢复动作发生在 shell 正常退出后，污染仍会持续整个交互会话。
2. PTY 桥接父进程仍是原非特权进程，因此只能使用定向 advice，不能执行需要 root 的全局页缓存回收；真正的 root 身份在 `su`/payload 子进程中。
3. `POSIX_FADV_DONTNEED` 是 advisory 接口；实现以内容验证闭环，但验证失败时仍需要隔离重启或宿主回滚。
4. 进程内退出钩子无法覆盖 `SIGKILL`、崩溃、断连、父进程死亡和污染后尚未建立 root 清理器的窗口。Linux 明确规定 `SIGKILL`/`SIGSTOP` 不能被捕获、阻塞或忽略（[signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html)）。

因此，合理的代码方向是把提权与恢复分成两个明确阶段：漏洞阶段只负责取得 root 启动进程；该进程在显示交互提示前，先切换到不依赖污染目标映像的干净 bootstrap，让父进程释放所有目标映射和文件描述符，再恢复 clean page cache、重新读取并按污染前基线逐字节验证；验证通过后才开放 root shell。shell 退出时只能做二次复核，不能承担首次恢复。

即使完成上述设计，PoC 自身仍无法证明真实服务器上“任何故障下零残留”。如果零风险是硬约束，应只在一次性 VM、可从宿主强制回滚的快照或等价隔离环境中测试。真实服务器上的进程内恢复只能缩短暴露窗口，不能消除窗口。

## 本仓库实际改变了什么

用户所说的“把 root 密码重置为空”只准确描述了认证效果，不是当前实现实际执行的账户管理操作。仓库有两条不同路径。

| 路径 | 污染对象 | 实际机制 | 没有做的事 |
| --- | --- | --- | --- |
| ESP | `/usr/bin/su` 的页缓存 | 把文件开头覆盖为 setuid-root shell ELF；执行后直接 `setgid(0)`、`setuid(0)` 并 `execve("/bin/sh")`，完全绕过 PAM（[`exp.c:37`](../exp.c#L37)、[`exp.c:42`](../exp.c#L42)、[`exp.c:291`](../exp.c#L291)） | 不修改 `/etc/passwd` 或 `/etc/shadow`，也不改变 root 密码 |
| RxRPC | `/etc/passwd` 第一页的页缓存 | 把 root 记录从通常的 `root:x:...` 改成 `root::0:0:GGGGGG:...`，使密码字段为空；在 PAM 栈配置 `pam_unix nullok` 时，本地 `su` 可接受空密码（[`exp.c:1420`](../exp.c#L1420)、[`exp.c:1451`](../exp.c#L1451)、[`assets/write-up.md:389`](../assets/write-up.md#L389)） | 不写 `/etc/shadow`，不删除或替换其中原有 root 密码哈希 |

这一区分决定恢复对象：ESP 要恢复可执行文件页缓存；RxRPC 要恢复 `/etc/passwd` 的**完整原始 root 记录**，不只是补回一个 `x`，因为利用同时覆盖了 UID/GID 分隔位置和 GECOS 字段。两条路径都还需要清除对应文件的污染页。

仓库技术说明称这些 STORE 污染页缓存并持续到回收缓存或重启（[`assets/write-up.md:177`](../assets/write-up.md#L177)）；README 当前也只给出全局 `drop_caches` 或重启这一事后建议（[`README.md:33`](../README.md#L33)）。

## 空口令、锁定与 SSH 不是同一件事

### `/etc/passwd` 与 `/etc/shadow`

Linux 账户字段的官方语义如下：

- `/etc/passwd` 密码字段为 `x` 时，加密密码位于 `/etc/shadow`；该字段为空时，不需要密码即可按该登录名认证，但具体应用仍可拒绝访问（[passwd(5)](https://man7.org/linux/man-pages/man5/passwd.5.html)）。本仓库 RxRPC 路径利用的是这一层。
- `/etc/shadow` 的哈希字段为空也表示不需要密码；字段以 `!` 开头表示密码被锁定，`!` 后仍保留锁定前字段（[shadow(5)](https://man7.org/linux/man-pages/man5/shadow.5.html)）。当前代码没有产生这一状态。
- `passwd --delete` 会真正删除密码并使账户 passwordless；`passwd --lock` 只在现有值前加 `!`，不会禁用 SSH key 等其他认证方式（[passwd(1)](https://man7.org/linux/man-pages/man1/passwd.1.html)）。所以删除、锁定、解锁都不是本漏洞的正确恢复操作。
- `usermod --lock` 同样只是前置 `!`；`usermod --password` 会写本地密码数据库，而且官方警告把哈希放在命令行会暴露给进程列表（[usermod(8)](https://man7.org/linux/man-pages/man8/usermod.8.html)）。`chpasswd` 会更新密码及密码年龄（[chpasswd(8)](https://man7.org/linux/man-pages/man8/chpasswd.8.html)）。这些工具会制造新的持久账户变更，不能用于恢复本仓库仅存在于页缓存中的污染。

特别地，对空字段执行 lock 再 unlock，只会回到空字段，不可能找回未知的原始哈希。即使事前保存了哈希，单独恢复哈希也不等于精确恢复原 shadow 记录及密码年龄字段。

### PAM `nullok`

`pam_unix` 默认拒绝密码字段为空的用户；公开配置参数 `nullok` 覆盖这一默认值并允许空密码（[Linux-PAM `pam_unix(8)` 上游源](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_unix/pam_unix.8.xml)）。因此仓库所述 RxRPC 认证结果依赖目标机器实际 PAM 栈，不是所有发行版上的无条件结论。

现代 Linux-PAM 的公开配置 token 是 `nullok`；源码中的 `UNIX__NONULL` 是内部默认标志，不应把 `nonull` 当成对等的现代公开配置建议（[Linux-PAM `support.h`](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_unix/support.h)）。

### OpenSSH

本地 `su` 可接受空字段，不等于默认 OpenSSH 允许远程空口令 root 登录。OpenSSH 官方默认值是：

- `PasswordAuthentication yes`：允许密码认证（[sshd_config(5)](https://man.openbsd.org/sshd_config#PasswordAuthentication)）；
- `PermitEmptyPasswords no`：即使允许密码认证，默认也拒绝空密码账户（[sshd_config(5)](https://man.openbsd.org/sshd_config#PermitEmptyPasswords)）；
- `PermitRootLogin prohibit-password`：默认禁止 root 的 password 和 keyboard-interactive 登录（[sshd_config(5)](https://man.openbsd.org/sshd_config#PermitRootLogin)）。

这些默认值只说明“空字段不自动等于默认 SSH 远程开放”。发行版覆盖、PAM keyboard-interactive、其他登录服务和本地认证消费者仍可能扩大暴露面，所以该状态依然必须立即恢复。

## 当前生命周期为什么不能可靠清理

### 正常退出的当前恢复动作

主流程在污染前保存基线，并在第一次尝试每个 STORE 路径前把对应目标标为 `needs_restore`。PTY 循环在 root shell 正常退出后返回，父进程随后定向回收所有仍待恢复的目标；只有新视图的内容和元数据都与基线一致才返回成功。ESP 未命中 marker 时会先恢复并验证 `/usr/bin/su`，验证通过才允许 fallback 到 RxRPC；RxRPC 重试也遵循相同顺序。

### marker 不是污染账本

当前 `su_already_patched()` 只检查偏移 `0x78` 的 8 字节 marker，`passwd_already_patched()` 只检查 `root::0:0`（[`exp.c:1696`](../exp.c#L1696)、[`exp.c:1709`](../exp.c#L1709)）。这两个布尔值不能回答“是否尝试写过目标”。

- ESP 以 4 字节块依次覆盖 `/usr/bin/su`（[`exp.c:296`](../exp.c#L296)、[`exp.c:312`](../exp.c#L312)）。在写到 `0x78` 前失败时，文件开头可能已经部分污染，但 marker 为假，主流程会转去尝试 RxRPC。写过 marker 后、完成全部 payload 前失败时，marker 还可能为真而目标 ELF 不完整。
- RxRPC 的 A/B/C 三个 trigger 依次重叠写入（[`exp.c:1425`](../exp.c#L1425)）。任一中途失败都可能留下不符合最终 marker 的部分 root 记录；当前重试逻辑会在这个残留上继续运行（[`exp.c:1924`](../exp.c#L1924)）。

因此恢复状态必须在**第一次尝试 STORE 前**记录目标、计划范围和阶段，所有失败路径都按“可能已污染”处理。不能把“利用成功”“marker 命中”和“发生过污染”合并成一个布尔值。

### shell 退出钩子覆盖不了异常

当前 PTY 父进程显式忽略 `SIGHUP`，但这只影响该信号，既不会执行恢复，也不能抵御不可捕获信号（[`exp.c:1811`](../exp.c#L1811)）。一般 shell `EXIT` trap 也只适合作为正常路径：POSIX 对正常退出有明确定义，而信号异常退出不能提供等价保证（[POSIX `trap`](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_29)）。

断开 SSH、PTY HUP、shell `exec`、父进程崩溃、`SIGKILL`、OOM、PID 1 故障和内核崩溃具有不同生命周期。把唯一恢复动作放在交互 shell 后面，会让任一上述事件跳过或延迟恢复。

## 页缓存恢复的技术边界

### clean 与 dirty 必须先区分

Linux `drop_caches` 只回收 clean cache；dirty objects 不可回收，而且全局回收会丢失缓存收益并降低系统性能（[Linux kernel `drop_caches` 文档](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/vm.html#drop-caches)、[proc_sys_vm(5)](https://man7.org/linux/man-pages/man5/proc_sys_vm.5.html)）。这与本漏洞依赖“绕过正常写路径、直接 STORE 到页缓存而未按正常文件写入持久化”的机制相符，但恢复设计不能把它当成未经验证的永真条件。

官方文档通常建议在 `drop_caches` 前先 `sync`，目的是把普通 dirty page 写回后让其可回收。然而对安全测试应限定为：

1. 只在污染**之前**、停止相关账户/包管理并建立基线后，完成合法 dirty 数据的同步；
2. 污染之后绝不盲目调用 `sync`、`fsync`、`fdatasync` 或 `msync`；
3. 先释放 PoC 持有的所有映射和描述符，再回收 clean page cache；
4. 从新打开/新 fault 的文件视图逐字节验证原始内容；失败则视为仍污染。

理由是 `sync()` 会把所有待处理文件系统修改写到底层文件系统，[sync(2)](https://man7.org/linux/man-pages/man2/sync.2.html)；`fsync()` 会把指定文件的 modified in-core data 写入永久存储，[fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)；`msync()` 的用途就是把共享映射中的变化刷新到文件系统，[msync(2)](https://man7.org/linux/man-pages/man2/msync.2.html)。如果目标因并发写入、内核差异或错误路径已经是 dirty，污染后的同步可能把异常内容从临时页缓存变成磁盘残留。

### 定向回收只能作为尽力而为

`POSIX_FADV_DONTNEED` 只是“尝试”释放指定范围缓存；部分页请求会被忽略，dirty page 可能被写回但不保证，未写回 dirty page 不会释放（[posix_fadvise(2)](https://man7.org/linux/man-pages/man2/posix_fadvise.2.html)）。`MADV_DONTNEED` 对共享映射也可能不立即释放底层页（[madvise(2)](https://man7.org/linux/man-pages/man2/madvise.2.html)）。因此它们可用于非特权失败路径的定向回收尝试，但不能作为“恢复已完成”的证据；必须以新视图逐字节验证为准。

当前主流程通过 `run_rxrpc_corruption()` 在独立子进程内调用原 RxRPC 路径；无论内部从哪个分支返回，子进程 `_exit()` 都会释放其映射和文件描述符。恢复验证发生在子进程退出之后，不再让漏洞函数的局部资源跨越 shell 生命周期。

如果利用在取得 root 前失败，但污染账本显示某个 STORE 已经尝试，非特权父进程只能先释放自身所有映射/描述符，做页对齐的定向回收尝试，再从新视图逐字节验证。验证失败时必须立即终止，不得继续 fallback、开放 shell 或宣称机器安全；应要求管理员在隔离状态下重启，优先由宿主执行快照回滚。单纯重启仍依赖“污染页保持 clean、未被写回”的前提；如果 dirty 状态未知，应使用可信快照或离线镜像恢复，避免以正常同步关机扩大持久化风险。

## 推荐的恢复协议

下面是完整设计约束。当前实现完成了正常退出下的基线、污染账本、定向回收和验证；root bootstrap 与外部故障保险仍未实现。本次没有运行或动态验证它。

### 1. 污染前准备

- 仅在隔离测试环境中运行；冻结会写 `/etc/passwd`、`/etc/shadow` 或 `/usr/bin/su` 的账户管理、配置管理和包管理活动。
- 在任何漏洞 STORE 前记录两个目标的精确内容与元数据基线。`/usr/bin/su` 至少覆盖整个可能写入范围，并记录整文件摘要、owner/mode、setuid、xattr/安全标签；账户文件记录完整原始 root 行及 shadow 状态，但不得把密码哈希写入日志或长期普通文件。
- 在污染前完成合法 dirty 数据同步；从这一刻到恢复验证完成，禁止并发写目标。
- 建立“可能污染目标/范围”账本，状态从第一次 trigger 尝试开始，而不是从 marker 成功开始。

### 2. 提权后先进入 root bootstrap

- 不直接把新 root 进程 `exec` 成交互 shell。先进入最小、固定逻辑的 root bootstrap。
- ESP 路径不能在仍执行被污染 `/usr/bin/su` 映像时回收其页缓存。提权代码应先成功 `execve` 到另一个可信、未污染的 bootstrap 映像；成功的 `execve` 会替换进程映像，原有内存映射不会保留（[execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html)）。当前 payload 已经以 `execve("/bin/sh")` 结束（[`exp.c:70`](../exp.c#L70)），因此把交互提示改为 bootstrap 先行在机制上可实现，但不能在旧映像内先执行 `drop_caches`。
- bootstrap 与原父进程握手，要求父进程释放 RxRPC 的 `MAP_SHARED` 映射、`rfd_ro` 以及所有目标引用；父进程确认后才能继续。
- 在交互提示出现前启动清理。此时恢复账户视图不会撤销已取得 root 的进程凭据，但其他进程尚未获得一段无限期的空口令/恶意 `su` 暴露窗口。

### 3. 回收并验证

- 根据污染账本同时处理 ESP 与 RxRPC 目标，不根据最后选择的“成功路径”推断只需处理一个目标。
- 只回收 clean page cache，避免任何污染后同步。全局 `drop_caches` 与仓库现有机理相符，但影响全机性能；定向 advice 影响较小却不是保证。两者都必须以验证闭环，而不是以系统调用返回值闭环。
- 用新打开、重新 fault 的视图与污染前基线逐字节比较。对 `/usr/bin/su` 还要核对整文件摘要和权限/安全元数据；对 `/etc/passwd` 要核对完整原始 root 行；对 `/etc/shadow` 只验证“未变化”，不能用改密、删密或锁定来制造一个看似安全的新状态。
- marker 消失不足以证明恢复：部分污染可以不覆盖 marker。任一目标内容或元数据不匹配，都判定恢复失败。

### 4. 验证通过后才开放 shell

- 只有两个目标都与基线一致时，root bootstrap 才 `exec` 交互 shell。
- shell 正常退出时再次复核，但不再承担首次恢复。
- 如果清理或验证失败，禁止开放交互 shell；保留隔离，交给宿主快照回滚、可信离线镜像恢复或等价的外部恢复控制面。

这个顺序把暴露窗口从“整个 shell 生命周期”缩短为“漏洞写入到 bootstrap 验证完成”，也使发生在开放 shell 之后的断连和 `SIGKILL` 不再破坏首次恢复；bootstrap 完成前仍存在无法由 PoC 自身消除的异常窗口。

## 独立保险为什么只能是第二道防线

由 system service manager 管理的 transient service/timer 可以脱离当前 shell：`systemd-run` 官方文档说明 transient service 由 service manager 作为父进程管理，`--on-active=` 可建立 monotonic timer（[systemd-run](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html)）。`ExecStopPost=` 还可覆盖服务意外退出和启动失败后的清理（[systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)）。这比 shell trap 更能覆盖断连和 shell `SIGKILL`。

但它不应成为首选恢复路径：

- 它只能在已经取得 root 且成功向 service manager 注册之后建立，不能消除注册前的污染窗口；
- transient 状态通常位于 `/run/systemd/transient`，不能提供跨所有 PID 1 故障、重启和断电的持久保证（[systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html)）；
- “任务已排程”不等于未来恢复动作一定成功；
- 引入持久服务、定时器、秘密备份或 `at` spool 本身扩大系统改动和清理面。

因此，独立 watchdog/定时器最多用于给 root bootstrap 设置短截止时间，作为二次保险；首次恢复仍必须在交互 shell 释放前同步完成。若测试环境允许预先使用管理员控制面，宿主侧超时回滚比 guest 内 transient job 更可信。

## 可实现性判定

| 目标 | 判定 | 原因 |
| --- | --- | --- |
| shell 正常退出后再恢复 | 不应采用 | 暴露持续整个 shell 会话；父进程非 root；异常退出可跳过 |
| root 建立后、交互前立即恢复 | 技术可行，推荐进入设计 | 已建立进程凭据不会因认证文件恢复而撤销；可显著缩短窗口 |
| 只检查当前两个 marker 后恢复 | 不可行 | 部分写入可发生而 marker 未命中，或 marker 命中但 payload 未完成 |
| 用 `passwd`/`usermod`/`chpasswd`“修密码” | 错误 | 当前实现未改 shadow；这些工具会产生新的持久账户状态且未必精确恢复 |
| 仅依赖定向 advice 或 `drop_caches` 返回成功 | 证据不足 | clean/dirty、映射引用和 advisory 语义均要求内容验证 |
| 仅靠 PoC 在真实服务器保证任何故障下零残留 | 不可证明 | 污染到 root cleanup 之间存在不可消除窗口，且有并发、SIGKILL、PID 1/内核故障 |
| 一次性 VM/宿主快照 + 交互前恢复 | 能满足最高可操作安全等级 | guest 内恢复缩短窗口，宿主外部回滚覆盖 guest 失效；正式要求仍应定义验收标准 |

## 实现前必须解决的问题

1. 把“尝试污染”“确认提权”“引用已释放”“恢复验证通过”建模为不同状态，禁止继续使用单一 `patched` 布尔量。
2. 让 RxRPC 映射和文件描述符拥有明确所有者，并在所有返回路径确定性释放；当前函数内局部资源与主流程生命周期不匹配。
3. 为 ESP 和 RxRPC 分别记录污染范围，但恢复决策取二者并集；失败和 fallback 都进入恢复。
4. 设计 root bootstrap 与非 root 父进程的握手、超时和失败闭锁；未收到“引用已释放”确认时不能开放 shell。
5. 明确 clean-page 前提怎样建立和怎样验证；污染后任何可能写回的 API 都要视为危险操作。
6. 把逐字节/摘要/元数据验证定义为唯一完成条件，并用新文件视图验证，不能沿用漏洞进程已有 mapping。
7. 由独立安全审查确认不同发行版的 PAM/NSS、`su` 实现、页缓存回收行为和 systemd 可用性；未验证平台默认拒绝运行，而不是增加兼容分支。

## 调研边界

本报告仅通过静态阅读 `README.md`、`assets/write-up.md`、`exp.c` 及上述官方文档形成。未运行或编译仓库代码，未执行漏洞利用、测试、安装脚本或二进制，未修改任何系统账户、密码、PAM、SSH、页缓存或认证状态，也未对建议方案做动态验证。
