# sockmap-redirect-generation-validator

面向流式 sockmap 风格重定向程序热替换的**确定性代次安全状态机与验收器**。
仓库用 Python 标准库复现描述符编号复用、端点重绑、半关闭连接重挂、迟到完成事件、
事务替换/回滚、规则环路和有界内存等事故，并验证“一个连接和一个字节区间在传输
过程中只属于一个重定向代次”这一核心不变量。

本仓库不依赖第三方包，也不修改真实内核 eBPF/sockmap；所有时间均为输入事件携带的
逻辑毫秒。它适合作为事故回归测试、热替换协议参考实现和 SLO 验收报告生成器。真实
生产链路的吞吐、P99 和丢包应把压测/观测数据填入 `examples/slo-measurement.json`，再由
`check-slo` 或 `evaluate_measurement()` 判定。

## 一键验证

要求 Python 3.10+：

```bash
./run_checks.sh
```

该脚本依次执行编译、30 个 `unittest` 测试、完整验收报告和示例 SLO 判定。也可以单独运行：

```bash
python3 -m unittest discover -s tests -v
python3 -m sockmap_redirect_generation demo
python3 -m sockmap_redirect_generation acceptance \
  --output artifacts/acceptance-report.json --packets 1000000
python3 -m sockmap_redirect_generation check-slo \
  --input examples/slo-measurement.json
python3 validate.py
```

最近一次完整结果见 `artifacts/acceptance-report.json` 与 `artifacts/run-checks.log`：

- 30 个单元/场景/CLI/SLO 测试全部通过。
- Canonical 硬化场景 15 项检查全部通过，引擎不变量审计为空。
- 旧实现负对照稳定复现 5 类故障，证明测试不是只验证 happy path。
- 48 个随机混沌 campaign、1392 次写入尝试、240 次陈旧句柄攻击，审计违规为 0。
- 确定性 SLO 模型：切换 `80 ms`、丢包率 `0`、吞吐比 `0.918`、P99 增加 `10.084%`。

## 事故与防护映射

| 题面故障 | 根因 | 本仓库防护 | 拒绝码/证据 |
| --- | --- | --- | --- |
| `fd` 关闭后编号被新 socket 复用，旧程序写入新租户 | 把整数描述符编号当成 socket 身份 | 句柄携带 `(namespace, fd, fd_epoch, socket_id)`；每次复用递增 epoch，写入做 CAS | `STALE_DESCRIPTOR_EPOCH`、`SOCKET_IDENTITY_MISMATCH` |
| 旧程序在移交后继续写 | 没有程序代次栅栏 | 每个规则集和运行时属于单调 `generation_id`；非当前代次的新写入一律拒绝 | `STALE_PROGRAM_GENERATION` |
| 同一字节区间被两个端点接收 | 字节区间没有不可变 owner/账本 | `(connection_id,start,end)` 建立区间声明和交付索引；同区间改路由/换端点直接拒绝 | `BYTE_RANGE_OWNED_ELSEWHERE`、`DUPLICATE_BYTE_INTERVAL` |
| 新程序把半关闭连接重新放回映射 | 允许绕过事务重复挂载状态 | 半关闭连接只能由原子切换事务携带迁移；外部 `reinsert_mapping()` 拒绝 | `HALF_CLOSED_REMOUNT` |
| 旧映射清理的迟到完成事件释放新连接 | 事件只按 `fd` 或 map key 删除 | 完成/清理事件校验 generation、connection、socket、fd epoch；旧代次清理只记录拒绝，不删除当前连接 | `STALE_MAPPING_CLEANUP`、`STALE_COMPLETION_IDENTITY` |
| 替换失败回滚后部分新规则、部分旧规则 | 连接逐项更新且中途失败 | 替换和回滚都是单临界区事务：先预校验和快照，再一次性交换代次、规则集和全部存量连接 | `ReplacementTransaction`、`audit()` |
| 回滚后新代次连接仍保留新规则 | 回滚只改规则指针，不区分切换后新建连接 | 切换前已有连接原子迁入回滚代次；切换后新建连接标记 `FAILED_GENERATION` 并禁止写入 | `FAILED_GENERATION` |
| 重定向形成环路 | 规则图无环检测和跳转上限 | 建表/提交前 DFS 环检测；运行时维护 visited 并限制 16 跳 | `RULE_CYCLE`、`REDIRECT_LOOP` |
| 内存无限增长 | 普通 dict/queue 无容量预算 | 连接映射、待释放描述符、重定向队列、重试记录及账本均为 `BoundedMap/BoundedQueue`，有条目数和估算字节双上限 | `CAPACITY_EXCEEDED`、`memory_report()` |

## 核心身份模型

### 1. 描述符编号不是连接身份

描述符表的活跃键是 `(namespace, fd)`，但真正绑定记录包含：

```text
DescriptorBinding =
  (namespace, fd, fd_epoch, socket_id, owner_generation,
   connection_id, peer_endpoint_id, ref_count, state)
```

关闭旧描述符后，活跃 `(namespace, fd)` 槽位移除，旧绑定进入
`pending_descriptor_releases`，其释放键是三元组 `(namespace, fd, fd_epoch)`。
新 socket 即使拿到相同 `fd=7`，也会得到更大的 `fd_epoch` 和新的 `socket_id`。
因此旧句柄 `(fd=7, epoch=1)` 永远不能解析到新绑定 `(fd=7, epoch=2)`；迟到的
`CLOSE_COMPLETE` 也只能结算旧的 pending 记录。

### 2. 连接身份与 map key 分离

`ConnectionRecord` 使用全局稳定的 `connection_id`，业务 map key 只作为索引。
客户端地址、五元组样式 key、fd 或端点地址复用都不会创建身份等价性。连接状态包括
`ACTIVE`、`HALF_CLOSED`、`CLOSING`、`CLOSED` 和 `FAILED_GENERATION`；半关闭只表示
某个方向不再有数据，不代表可以作为新连接重新挂载。

### 3. 字节区间只属于一个传输代次

每次写入生成不可变 `ByteRangeClaim`：

```text
ByteRangeClaim =
  (range_id, connection_id, start, end, generation_id,
   fd, fd_epoch, socket_id, target_endpoint_id, checksum, state)
```

路由在入队时解析并固定。队列重试复用同一 claim 和目标端点，不会重新选路。交付回执按
`(connection_id,start,end)` 去重；若同一区间已经交付到另一个 endpoint，引擎记录
`DUPLICATE_BYTE_INTERVAL` 不变量违规并拒绝第二次交付。相同 `range_id` 的重试是幂等的。

### 4. 替换和回滚都是完整代次

替换流程为：

1. `begin_replacement()`：分配单调 `generation_id`，创建 `STAGING` 代次和事务；
2. 校验规则图无环、目标端点存在、容量可接纳；
3. `commit_replacement()`：在同一把可重入锁内标记旧代次 `DRAINING`、新代次 `ACTIVE`，
   交换当前规则集，并把切换时已存在的全部连接一次性更新到新代次；
4. 若提交前注入故障，事务进入 `ABORTED`，当前代次和连接状态完全不变。

回滚不是把旧 generation ID 复活，而是提交一个新的单调回滚代次：规则内容恢复为旧
规则快照，代次 ID 继续递增。切换前已存在的连接全部原子迁移到回滚代次；替换后才
创建的连接属于失败代次，被标记为 `FAILED_GENERATION` 并禁止新写入，其已入队区间
仍按原不可变路由完成或明确失败。这样外部观察到的替换/回滚始终是一整代，不会出现
部分连接用新规则、部分连接用旧规则。

旧代次中已经入队的字节区间可以由引擎内部队列和重试机制继续处理；外部旧程序句柄在
移交后不能再发起新写入，也不能通过清理事件删除或关闭当前连接。

## 有界内存

`MemoryLimits` 的默认预算如下，均可在构造 `RedirectEngine(MemoryLimits(...))` 时调整：

| 状态 | 默认条目上限 | 默认估算字节上限 | 策略 |
| --- | ---: | ---: | --- |
| `connection_mappings` 连接映射 | 100,000 | 64 MiB | 超限 fail-closed |
| `connection_map_index` map key 索引 | 100,000 | 64 MiB | 超限 fail-closed |
| `pending_descriptor_releases` 待释放描述符 | 10,000 | 16 MiB | 超限 fail-closed |
| `redirect_queue` 重定向队列 | 100,000 条 | 64 MiB | 超限拒绝新写入 |
| `retry_records` 重试记录 | 10,000 | 16 MiB | 活跃重试表，完成即删除 |
| `byte_ranges` / `byte_interval_index` | 200,000 | 32 MiB | 超限 fail-closed |
| `delivered_ranges` 已交付区间索引 | 200,000 | 32 MiB | LRU 缓存，有淘汰计数 |
| `generations` / `transactions` | 256 | 8 MiB | 超限 fail-closed |
| `findings` 审计发现 | 10,000 | 4 MiB | LRU ring |

`engine.memory_report()` 返回每个 store 的条目数、容量、估算字节、拒绝数和淘汰数。
字节估算递归统计字符串、字节串、dataclass、dict、list/tuple/set/deque，因此预算是
真实可执行的近似内存上限，而不是只限制字典长度。

## SLO 门禁

`SloThresholds` 严格对应题面：

- 切换时延 `switch_ms <= 1000`；
- 切换期间丢包率 `loss_rate < 0.0001`，即 `< 0.01%`；
- 硬化路径吞吐 `hardened_rps / baseline_rps >= 0.75`；
- P99 延迟增幅 `(hardened_p99 - baseline_p99) / baseline_p99 <= 0.15`。

内置 `deterministic_slo_measurement()` 使用固定种子的延迟分布和容量开销模型生成报告；
Canonical 时间线中的替换事务从 `t=100` 到 `t=180`，逻辑切换耗时 `80 ms`。该数值用于
语义验收和回归门禁，不等同于真实内核或网络压测。生产验收应提供真实的切换时间、
消息计数、丢包、RPS 和 P99，例如：

```json
{
  "switch_ms": 120.5,
  "total_messages": 1000000,
  "lost_messages": 30,
  "baseline_throughput_rps": 120000,
  "hardened_throughput_rps": 96000,
  "baseline_p99_ms": 1.8,
  "hardened_p99_ms": 2.05
}
```

然后运行：

```bash
python3 -m sockmap_redirect_generation check-slo --input real-slo.json
```

## 编程接口

```python
from sockmap_redirect_generation import (
    EndpointRef,
    HandleRef,
    MemoryLimits,
    RedirectEngine,
    Rule,
    Ruleset,
    WriteRequest,
)

engine = RedirectEngine(MemoryLimits(connection_mappings=10_000))
engine.register_endpoint(0, EndpointRef("be-a", "tenant-a", "10.0.0.1:9000"))
engine.bootstrap(0, Ruleset("ruleset-g0", 0, [
    Rule("r-a", "ingress-a", "be-a"),
], created_at=0))

connection = engine.open_connection(
    10, connection_id="conn-1", tenant_id="tenant-a",
    ingress_endpoint_id="ingress-a", client_address="10.0.0.2:40000",
)
binding = engine.bind_descriptor(
    20, fd=7, socket_id="sock-1", peer_endpoint_id="be-a",
    tenant_id="tenant-a", connection_id="conn-1",
)
decision = engine.submit_write(WriteRequest(
    at=30,
    handle=HandleRef(
        "sockmap-redirect", 0, "runtime-g0",
        binding.fd, binding.fd_epoch, binding.socket_id,
    ),
    data=b"stream bytes",
    offset=0,
))
assert decision.accepted
assert engine.process_queue(31)["delivered"] == 1
assert engine.audit() == []
```

完整事故入口：

```python
from sockmap_redirect_generation.scenario import run_canonical_incident, run_acceptance

incident = run_canonical_incident()
assert incident["passed"]
report = run_acceptance("artifacts/my-report.json", packets=100_000)
assert report["status"] == "PASS"
```

## 目录结构

- `sockmap_redirect_generation/errors.py`：稳定错误码和异常类型。
- `sockmap_redirect_generation/bounded.py`：`BoundedMap`、`BoundedQueue`、`MemoryLimits`、内存估算。
- `sockmap_redirect_generation/models.py`：端点、规则、代次、连接、描述符、区间票据、事件、SLO 模型。
- `sockmap_redirect_generation/rules.py`：规则图环检测和无环路由解析。
- `sockmap_redirect_generation/engine.py`：代次事务、描述符 CAS、字节账本、队列/重试、迟到事件和审计。
- `sockmap_redirect_generation/legacy.py`：故意保留旧缺陷的负向对照实现。
- `sockmap_redirect_generation/metrics.py`：百分位、确定性 SLO 模型和外部 JSON 判定。
- `sockmap_redirect_generation/scenario.py`：Canonical 事故、混沌 campaign 和验收报告。
- `sockmap_redirect_generation/cli.py` / `__main__.py`：`demo`、`acceptance`、`chaos`、`check-slo`。
- `tests/`：有界存储、描述符复用、代次事务、字节所有权、内存上限、场景/CLI、SLO 测试。
- `examples/slo-measurement.json`：SLO 输入示例。
- `artifacts/acceptance-report.json`：最近一次机器可读验收报告。

## 映射到真实系统

1. 为每个重定向程序代次分配持久化单调 fence token，所有句柄、map 更新和完成事件携带该 token。
2. 描述符封装必须同时保存内核 socket/inode 身份和 `fd generation`；`close` 后允许 fd 号复用，但旧句柄 CAS 失败。
3. sockmap/连接表使用稳定 connection ID 或 socket object 指针作为主键，fd/五元组只作索引和查找提示。
4. 字节区间分配不可变 owner/range ID；重传使用同一 range，切换后的新区间使用新代次，已在途区间按原路由 drain。
5. 热替换采用 prepare/commit 事务：新 map 和规则全部预检成功后一次性切换根指针；回滚提交新的恢复代次，而不是复活旧 fence。
6. 清理、FIN/RST、write completion 必须携带身份四元组并做 CAS；旧事件只能结算自己的 pending release。
7. 规则加载前做图环检测，数据面路由维护 visited/hop 上限。
8. 对 map、待释放 socket、队列、重试表设置条目和字节水位，超限采用背压/明确失败，并暴露 `memory_report` 等价指标。
9. 用真实流量和故障注入测量切换时延、丢包、吞吐和 P99，再用 `SloThresholds` 做发布门禁。

## 边界

本仓库是离线语义验证器，不替代真实 eBPF/sockmap、内核 TCP 状态机、进程热加载机制、
网络压测或持久化共识。它通过可执行事故序列证明状态机规则和回归测试；涉及真实内核
行为时，需要在 Linux 环境中补充 socket/fd 复用、`SO_REUSEADDR`、BPF map 更新、
`bpf_redirect`/`sk_msg`、TCP 半关闭和真实性能基准测试。
