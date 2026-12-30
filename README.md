# AtzmaitKizuna PoC — CloudLinux 9 无特权本地提权（双端协同）

名字取自希伯来语 **עצמאית**（*atzmait*，独立/自主）与日语 **絆**（*kizuna*，羁绊）：
目标端是**独立**的普通进程——不需要任何特权、userns 或 capability；但整条利用链又必须由**攻击端与目标端协同**完成。

一个针对 **CloudLinux 9**（`5.14.0-741.22.1.el9_9.x86_64`）的本地提权链，合并了两个内核修复：

* `a970e67a3d50` — *tcp: restore IPv6 operations when reconnecting a reused dual-stack socket*
* `5fa1d7b4f529` — *tcp: Don't queue skb to listener's backlog*（CVE-2026-157637）

要点：

* **目标端零特权**：普通用户即可，不需要 root、userns、capability 或特殊挂载；只使用普通进程可调用的
  socket、`getsockname`、`shutdown`/`listen`、SysV message queue、pipe、`fcntl` 和 `sched_setaffinity`。
* **攻击端**需要 raw socket 与 `TCP_REPAIR` 权限，因此部署在攻击者控制的宿主机上（root）。
* **KASLR** 由目标端自行运行 **EntryBleed** prefetch 侧信道绕过，或由攻击端在 `attacker.conf` 中直接给出 slide。
* **无硬编码绝对地址**：所有 gadget / symbol 都以相对 `_stext` 的偏移表示，可在构建时覆盖。
* 成功后在目标端拿到真实 root（`uid=euid=0`），并通过控制连接把 root shell 回传到攻击端终端。

---

## Chain at a glance

```
target (普通用户, CPU 0)                        attacker (宿主机 root)
  │                                                │
  ├─ AF_UNIX abstract socket spray ×3000 (kmalloc-96)
  ├─ TCP_REPAIR connect ────── INIT ──────────────►│ SYN flood + TCP_REPAIR → syncookie/ISN
  │◄──────────── OK seq/ack/cookie ────────────────┤
  ├─ 双栈 IPv6 socket 复用后残留 IPv4 icsk_af_ops   │
  ├─ racer: shutdown()+listen() 循环 ─── FLOOD ───►│ 原始 IPv6 ACK（另一 CPU 收包软中断）
  │                                                │  IPv6 路由头/目的选项头 → 伪造 IPv4 options
  ├─ IPv6 skb 走 tcp_v4_do_rcv() → __ip_options_echo() OOB write（H-64 字节）
  ├─ Stage 1: 覆盖相邻 unix_address → getsockname() 越界读，找到下一个空洞
  ├─ Stage 2: msg_msg 定位堆地址（m_list 指针）
  ├─ Stage 3: pipe_buffer 泄露 page 指针 + ops → 校验 KASLR 基址
  └─ Stage 4: 覆盖 pipe_buffer.ops → confirm() → pivot → ROP
       commit_creds(&init_cred) → swapgs_restore_regs… → iret → win()（uid=0）
       win(): dup2(ctl,0/1/2) → /bin/sh -i → 攻击端终端
```

---

## The bug：两个内核竞态

### 1. 复用双栈 socket 后残留 IPv4 操作表（`a970e67a3d50`）

目标端先让 IPv6 socket 连接一个 IPv4-mapped 地址（`::ffff:10.10.0.2`），再以 `AF_UNSPEC` 断开并重新作为
原生 IPv6 listener 使用。此过程中 socket 的 `icsk_af_ops` 仍可能指向 IPv4 操作表。

结果是：一个按 IPv6 解析并完成 IPv6 头部处理的 skb，在 `release_sock()` 排空 backlog 时，被错误的
`tcp_v4_do_rcv()` 当作 IPv4 包处理。

### 2. shutdown/listen 竞态把 skb 排入 listener backlog（`5fa1d7b4f529`）

目标端 racer 线程在 CPU 0 上反复执行：

```text
shutdown(listener, SHUT_RDWR);
listen(listener, 1);
```

跨机收包软中断放在另一个 CPU 上。当 skb 查找旧 listener 与 shutdown/listen 并发时，skb 会进入
listener backlog，并在后续 `listen()` 的 `release_sock()` 中由残留的 `tcp_v4_do_rcv()` 处理。

---

## 类型混淆 → 越界写原语

IPv6 skb 被 IPv4 handler 解释时，`TCP_SKB_CB(skb)->header.h4.opt` 覆盖了原来的 IPv6 `inet6_skb_parm`
布局。攻击端构造 IPv6 路由头和目的选项头，使伪造的 IPv4 options 出现：

```text
optlen = 48
rr     = 48
nhoff  = 48
```

处理 IPv4 source-route echo 时，`__ip_options_echo()` 按路由头中的 `hdrlen` 从 skb 复制数据，长度由
攻击端控制，可达 255 字节。目标端随后分配：

```text
kmalloc(32 + 48) = 80 字节 → kmalloc-96 cache
```

echo 的目标地址是 `dopt + 32`，正常空间只有 64 字节，因此复制 `H` 字节时产生：

```text
H - 64 字节线性堆溢出
```

第一阶段使用 `H=100`（越界 36 字节），第四阶段使用 `H=160`（越界 96 字节）。

---

## 四个阶段

### Stage 1 — 找到并改写相邻 `unix_address`

1. 分配约 3000 个 AF_UNIX abstract socket，形成稳定的 kmalloc-96 区域。
2. 再分配 `fresh=64` 个对象。
3. 分配 `fill=42` 个填充对象。
4. 关闭 fresh 批次最后一个 socket，留下一个 kmalloc-96 空洞。
5. 触发越界路径，使 `ip_options_data` 的 kmalloc-96 分配落入空洞。
6. `H=100` 的 echo 覆盖物理相邻的下一个 `unix_address`。

被覆盖字段包括相邻对象的 `refcnt`、`len` 和 abstract name。目标端随后对每个 AF_UNIX socket 调用
`getsockname()`；被改写对象的 `len` 变成 120，内核把相邻对象的内容一并复制回用户态。由此：

* 相邻对象的 `refcnt` 被改成合法小值，后续 `close()` 才能真正释放它；
* 从越界读取的 name 中取得目标 socket 的索引（`t2idx`），供下一阶段关闭并制造新的空洞。

### Stage 2 — `msg_msg` 定位堆地址

关闭目标 unix socket，腾出 kmalloc-96 槽位。向同一个 SysV message queue 连续发送：

* **A**：48 字节 mtext，`msg_msg` 总大小落在 kmalloc-96。
* **B**：48 字节 mtext，落在 kmalloc-96 空洞。
* **C**：256 字节 mtext，`msg_msg` 总大小落在 kmalloc-512。

再次利用 `getsockname()` 的 120 字节越界读，读取 B 的 `m_list`：

* `m_list.next` 指向 C，得到 C 的内核地址 `caddr`；
* `m_list.prev` 指向 A，用来确认 B 的落点。

### Stage 3 — 用 `pipe_buffer` 覆盖 B，泄露 page 与 ops

接收并释放 A、B 后，分配一个 pipe 并设置：

```text
fcntl(pipe_write_fd, F_SETPIPE_SZ, 8192)
```

此时 `pipe_buffer` 数组为 80 字节，落入 kmalloc-96；写入 1 字节后，B 原来所在的槽位成为有效
`pipe_buffer`。`getsockname()` 越界读得到：

* 合法 page 指针；
* `offset=0`、`len=1`；
* `ops` 指向 `anon_pipe_buf_ops`。

由此同时得到有效内核 page 地址与内核 text 中的 pipe operations 地址，KASLR 基址可被交叉校验。

### Stage 4 — 劫持 `pipe_buffer` 控制流

关闭最初被破坏的 AF_UNIX socket，释放 Stage 1 占用的 kmalloc-96 对象。再次触发越界写，这次使用
`H=160`，覆盖已落在 B 槽位的 `pipe_buffer`：

* `pipe_buffer.len = 1`；
* `pipe_buffer.ops = caddr + 48`，指向 C 的 mtext 中的伪 `pipe_buf_operations`；
* 后续区域放置 ROP 参数。

C 的 mtext 同时充当伪对象和 ROP 数据区：

* 偏移 0：`ops->confirm` 指向内核 pivot gadget；
* 后续 qword：`pop rdi; ret`、`init_cred`、`commit_creds`、`pop rsp; ret`、`swapgs_restore_regs_and_return_to_usermode` 等。

对 pipe 执行 `read()` 时，内核调用 `pipe_buf_confirm()`，进入 `ops->confirm`。pivot gadget 把栈切到
C 的内核堆数据，执行：

```text
commit_creds(&init_cred)
```

最后通过完整 `pt_regs` 帧和 `swapgs`/`iret` 路径返回用户态 `win()`。目标进程此时 `uid/euid` 均为 0。

---

## KASLR：攻击端覆盖与目标端 EntryBleed

```text
目标端 argv[6] slide != 0          -> 使用目标端指定的 slide（source=target）
否则 attacker.conf slide != 0      -> 使用攻击端提供的 slide（source=attacker）
否则                                -> 目标端自行运行 EntryBleed（source=entrybleed votes=N）
```

目标端显式给出的 slide 优先级最高；攻击端 `attacker.conf` 中的 `slide` 仅在目标端参数为 0 时生效。

EntryBleed 原理：

1. 执行一次 `getpid()` 系统调用，使内核 entry text 页进入缓存/TLB。
2. 用 `prefetchnta` 测候选地址的时序。
3. 扫描 `0xffffffff80000000..0xffffffffc0000000`，步长 2 MiB。
4. 每个候选采集 64 个样本取中位数，降低单次中断尖峰影响。
5. 最多 15 轮投票，同一候选达到 4 票后停止。
6. 用 entry page 相对 `_stext` 的固定偏移（`OFF_ENTRY_PAGE`）计算 slide。

目标端日志会明确显示 `source=attacker` 或 `source=entrybleed votes=N`。

---

## Tested on

| Item | Value |
|---|---|
| Hypervisor | QEMU VM |
| Target OS | CloudLinux 9.9 |
| Kernel | `5.14.0-741.22.1.el9_9.x86_64` |
| Arch | x86_64 |
| KASLR | on（EntryBleed 或攻击端提供 slide） |
| SMEP / SMAP | both on |
| PTI | on |
| Target process | 普通用户 `researcher`，uid 1000，无 userns、无 capability |
| Attacker host | Debian 13，root（raw socket + `TCP_REPAIR`） |
| Network | host tap `10.10.0.1` / `fd00:aaaa::1` ↔ VM `10.10.0.2` / `fd00:aaaa::2` |

漏洞逻辑从 4.18 系列即已存在；本仓库中的偏移常量仅针对上述内核版本。

---

## Build

```bash
make            # 静态 musl 构建 → build/target_rs, build/attacker_rs, build/attacker.conf
make check      # 校验：静态链接、体积、sha256、无 AVX/IFUNC、EntryBleed 指令存在
make target     # 只构建目标端
make attacker   # 只构建攻击端
make clean
```

`build/attacker.conf` 必须与 `build/attacker_rs` 放在同一目录（`make` 会自动复制）。

当前构建产物：

| Binary | Size | sha256 |
|---|---|---|
| `build/target_rs` | 541,488 bytes | `18dc8cbcc401e5da206f5884512c2e68614ddc6296c09a2492a021bd571290af` |
| `build/attacker_rs` | 570,192 bytes | `3acfa2ca67c67edc5ff890bd400df2a60c5195e43f03f5fb4044773957f50741` |

两个二进制均为 `x86_64-unknown-linux-musl` 静态链接，`-C strip=symbols`，不含 AVX/IFUNC 分发变体；
目标端包含 `prefetchnta` / `rdtscp`（EntryBleed 用）。

---

## Run

正式拓扑：

```text
宿主机攻击端：10.10.0.1 / fd00:aaaa::1
目标 VM：      10.10.0.2 / fd00:aaaa::2
```

1. 按需修改 `build/attacker.conf`（见下表）。
2. 宿主机（root）启动攻击端：

```bash
cd build
./attacker_rs
```

3. 目标机（普通用户）启动目标端，先连上攻击端的控制端口（默认 60000）：

```bash
./target_rs 10.10.0.1 10.10.0.2 49100 49101 60000 0
```

参数依次为：`<攻击端 IPv4> <目标 IPv4> <victim_port> <client_port> [ctl_port] [slide]`。
`ctl_port` 默认 60000；`slide` 为 0 时使用攻击端配置的 slide（若也为 0 则运行 EntryBleed）。
4. 攻击端打印 `[attacker] target connected. press Enter to start...`，按回车开始。
   攻击端只接受来自 `attacker.conf` 中 `local4`（目标 IPv4）的连接，其余连接会被拒绝。
5. 成功后目标端 `win()` 打印 `WIN uid=0 euid=0`，攻击端自动进入交互转发，终端直接变成目标端的 root shell。
   转发的是裸 socket（非 PTY），用 `exit` 或 Ctrl-D 结束。

跨机网络要点：

* `syn_src` 必须使用目标能经 tap 反向路由的地址，正式配置为 `10.10.0.1`。
* 建立普通 `TCP_REPAIR` 连接期间持续发送 SYN flood，使该连接本身得到真正的 syncookie，而非普通随机 ISN。
* `connect()` 后用 `getsockname()` 取真实本地源端口，重试时端口变化也不会与 cookie 错配。
* raw ACK 同时满足 IPv6 伪首部和伪造 IPv4 伪首部校验和。
* 使用 `ack_us` 限速，避免高密度重复 ACK 引发 reset panic。
* 实验机上把 tap RX RPS 放到 CPU 1，目标 racer 在 CPU 0，保证 shutdown/listen 与收包真正并发。

---

## Offsets（相对 `_stext`，`5.14.0-741.22.1.el9_9.x86_64`）

| Symbol / gadget | Offset | Env override | Notes |
|---|---|---|---|
| `entry_SYSCALL_64` page | `+0x0e00000` | `OFF_ENTRY_PAGE` | EntryBleed：该 2 MiB 槽位的固定偏移 |
| stack pivot (`ops->confirm`) | `+0x09c8ca9` | `OFF_PIVOT` | 伪 `pipe_buf_operations` 的 `confirm` |
| `swapgs_restore_regs_and_return_to_usermode` | `+0x0e010c1` | `OFF_PIVOT2` | 伪 ops 的第二个 qword，KPTI 返回路径 |
| `pop rdi; ret` | `+0x00a0e10` | `OFF_POP_RDI` | |
| `init_cred` | `+0x1e5bae0` | `OFF_INIT_CRED` | 静态 `.data`，refcount-safe |
| `commit_creds` | `+0x0153580` | `OFF_COMMIT_CREDS` | |
| `pop rsp; ret` | `+0x0008408` | `OFF_POP_RSP` | 切回 C 的 mtext 中的 `pt_regs` 帧 |

所有偏移都可在构建时覆盖（空值表示使用 `src/target.rs` 内置默认值）：

```bash
make OFF_COMMIT_CREDS=0xd39d0 OFF_INIT_CRED=0x1a5ba00
```

从自己的 `vmlinux` 推导：

```bash
nm /usr/lib/debug/boot/vmlinux-$(uname -r) | \
  grep -E ' (_stext|commit_creds|init_cred|swapgs_restore_regs_and_return_to_usermode|entry_SYSCALL_64)$'
```

偏移 = 符号地址 − `_stext`。两个 gadget 需按字节模式在 `.text` 中查找。

---

## Configuration（`src/attacker.conf` → `build/attacker.conf`）

| 参数 | 含义 |
|---|---|
| `local4` | 目标 IPv4 |
| `src4` | 攻击端 IPv4 |
| `local6` | 目标 IPv6 |
| `syn_src` | SYN flood 源 IPv4 |
| `ctl_port` | 控制/回传 shell TCP 端口（需与目标端 `[ctl_port]` 参数一致，默认 60000） |
| `victim_port` | 目标 listener 端口 |
| `client_port` | 普通 TCP_REPAIR 连接首选源端口 |
| `nsocks` | 初始 AF_UNIX spray 数量 |
| `fresh` | 空洞前新分配对象数 |
| `fill` | 洞后填充对象数 |
| `stage1_h` | 第一阶段路由头长度，默认 100 |
| `stage1_ms` | 第一阶段 FLOOD 时长 |
| `stage4_h` | 第四阶段路由头长度，默认 160 |
| `stage4_ms` | 第四阶段 FLOOD 时长 |
| `ack_us` | 每个 raw ACK 后的微秒间隔 |
| `slide` | 0 表示目标端 EntryBleed，非零表示直接指定 |

（`syn_n` / `syn_refresh_ms` / `syn_refresh_n` / `syn_mode` 也可在配置中设置。）

---

## Root shell 回传

提权成功后，`win()` 执行：

1. 记录 `WIN uid=0 euid=0`。
2. `setuid(0)`。
3. 把已连接的控制 socket `dup2` 到 fd 0、1、2。
4. 执行 `/bin/sh -i`。

攻击端收到 `WIN` 后停止解析控制协议，启动 stdin → socket、socket → stdout 的双向转发。因此操作攻击端
终端的用户会直接得到目标端 root shell。

---

## Known limitations

* 常量（gadget 与 symbol 相对偏移）针对上述 CloudLinux 9 内核版本，其他内核需用 `OFF_*` 覆盖。
* 第一阶段窄竞态和邻居对象质量具有概率性；未命中或 `BADNEIGH` 时目标端会重新执行（`reexec`）。
  当前配置仍可能出现 reset panic，需要重新启动目标 VM 后再试。
* 跨机需要收包与目标 racer 位于不同 CPU。虚拟化实验机需配置 RPS；真实共享主机通常由网卡 RSS/RPS
  提供并发，但需按目标环境确认。
* 攻击端需要 raw socket 和 `TCP_REPAIR` 权限；目标端只需要普通用户权限。
* root shell 通过裸 socket 转发，没有 PTY：无作业控制/行编辑，`sh -i` 可能打印 tty 警告，
  Ctrl-C 作用于攻击端本地进程而非目标 shell；用 `exit` 或 Ctrl-D 结束会话。
* 攻击端为单会话模式：收到 `WIN` 并进入 shell 转发后，shell 退出时攻击端也退出。

---

## References

* Upstream fix（双栈 socket 操作表）— `a970e67a3d50`，*tcp: restore IPv6 operations when reconnecting a reused dual-stack socket*
* Upstream fix（listener backlog）— `5fa1d7b4f529`，*tcp: Don't queue skb to listener's backlog*（CVE-2026-157637）
* EntryBleed（KPTI 下 KASLR 绕过）— <https://arxiv.org/abs/2112.10095>

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

仅用于安全研究与授权测试。内核利用可能导致目标 panic；跨机利用需要隔离的实验环境。
