# 密径

密径为密码库迁移演练提供离线执行证据。它读取已获授权的自建程序产生的标记和对应 ELF 文件，按探针发生时的映射判定实际执行路径。报告按业务阶段区分通过、违反约定和证据不足，可回查原始记录，也可比较使用同一覆盖规则的两次演练。

## 运行

锁定 Node.js 22.23.4 和 npm 10.9.9。生产工具只使用 Node.js 标准库。原生演练使用 Linux x86-64、GCC 12.2.0、OpenSSL 3.0.22 和 binutils 2.40。两种提供方执行的是 SHA-256 和 SHA-512，分别用作旧路径与候选路径的演练标记。

    npm test
    npm run build
    npm run acceptance
    node src/cli.js --help

assemble 将执行标记、对应 ELF 与覆盖规则组装为可移动目录。输出目录由命令新建，父目录须已存在。analyze 复核材料并归档报告。show 读取报告和摘要。compare 按报告中的角色与阶段说明变化。explain 携带原始材料复核归档并查询指定的事件序号，最多同时查看连续 128 条记录。

## 接口

执行标记清单包含 schema（固定为 1）、run、markers、images、policy。markers 是同目录内的标记文件相对路径，每个 images 元素有 alias、role、path。alias 用于连接运行记录，role 用于覆盖规则，例如候选密码库，同一角色可有多个不同构建。所有相对路径使用斜杠且需位于清单目录内。

标记文件为 UTF-8 制表符文本，第一行为 CIPHER-MARKERS 和版本 1，最后一行为 COMPLETE 和事件数。事件先列名称、单调纳秒时钟、进程号，然后列以下字段。地址、偏移和时钟以无前缀的小写十六进制文本表示，进程号、线程号和丢失数量用十进制。

| 事件 | 自定义字段 |
| --- | --- |
| OPEN | 进程角色 |
| EXIT | 无 |
| MAP | 映射编号、起址、终址、文件偏移、执行件别名，匿名映射用 - |
| UNMAP | 映射编号 |
| RESET | 现有可执行映射的完整快照，每五列一组 |
| ENTER | 线程号、业务阶段、阶段实例 |
| LEAVE | 线程号、阶段实例 |
| PROBE | 线程号、探针地址 |
| LOSS | 丢失范围 maps、probes 或 both，以及丢失数量 |

另可直接提交规范化材料。manifest.json 的字段为 schema、trace、artifacts、policy。artifacts 元素包含 ELF 的 identity（内部 GNU build ID）、role、path 和 sha256。trace 是 NDJSON，首行为 kind=header、version=1、run、machine=x86_64、clock=monotonic-ns、pageSize=4096。文件以包含 kind=seal、events、sha256 的末行封存，其中摘要覆盖其前所有原始字节和换行。中间事件有 kind、seq、ns、pid，序号从 1 连续递增，时钟非递减。事件名称和额外字段如下。

| kind | 额外字段 |
| --- | --- |
| process-open / process-close | process / 无 |
| map / unmap | map 对象 / id |
| map-reset | maps 数组 |
| phase-enter / phase-leave | tid、phase、episode / tid、episode |
| probe | tid、pc |
| loss | scope、lost |

map 的字段按编号、范围、文件偏移、构建身份分别为 id、start、end、offset、image。起址包含、终址排除。image 缺失时使用 null。映射按 4 KiB 对齐。进程编号须先关闭才能在同一采集中复用。每个线程同一时刻运行一个业务阶段，阶段实例在一个进程实例中唯一。出现 maps 或 both 丢失后，映射状态需要 RESET 才能恢复可信。丢失发生时打开的受审计阶段保留证据缺口。封存记录可以验证材料字节完整性，来源信任由接收方另行核验。

policy 包含规则 id 和 stages 阶段列表。每项按 process、phase 确定生效范围。episodes 是最低完整阶段次数，minimum 是每次阶段中预期路径的最低命中数。required、forbidden、context 分别列出预期、受限、背景路径，每条包含 role 和 symbol。一个探针即使落在多个同类符号的公共地址，也只计一次命中。不同规则类别的重叠符号无法单独证明某个路径。受限路径的确证可以支持违规结论，其他缺口会保留在同一结论中。采集达到约定覆盖前，缺失证据保持待核。范围外探针单独计数。

报告保留各类探针计数、每个阶段实例每类至多 20 条定位证据，以及该阶段观察到的符号集合。归档编号在归档目录中唯一，重复提交同一报告返回已有摘要，提交其他内容需要新演练编号。归档目录所在文件系统需支持同目录硬链接及普通文件同步。compare 要求规则摘要和采集架构一致，对证据不足的变化保留待核状态。explain 要求报告与重读出的采集、执行件和规则完全一致，可查看样本证据之外的记录。

输入为单机单时钟。ELF 解析支持带 GNU build ID 的小端 x86-64 ELF64，使用可执行程序段和本地符号表，不装载待分析的文件。采集文件上限 16 MiB 和 75,000 条事件，执行件单文件上限 32 MiB，单次演练执行件总计上限 96 MiB。归属结论仅涵盖输入中实际记录的阶段和探针。

## 双路采集（schema 2）

发布演练把探针与装载事件分给两个采集器，二者各自按本机单调时钟密封报告，没有共享时钟。跨采集器只能依靠周期性同步观测和已知误差范围。库在原地址卸载后立即重装时，同一条探针记录在允许的时钟误差内可能落在换装前，也可能落在换装后。

执行标记清单 `schema` 取 2，字段为 schema、run、collectors、sync、images、policy。`collectors.maps` 与 `collectors.probes` 各含 collector（采集器标识）和 markers（该路标记文件相对路径）。两路标记沿用制表符文本，首行为 `CIPHER-MARKERS 2 <采集器> <maps|probes>`。装载流持有 OPEN/EXIT、MAP/UNMAP/RESET；探针流持有 ENTER/LEAVE/PROBE/LOSS，进程生命周期以装载流为权威。`sync` 指向同步标记，首行为 `CIPHER-SYNC 1`，每行 `SYNC <探针时钟> <装载时钟> <误差>`，末行 `COMPLETE <观测数>`，时钟均为小写十六进制。

组装产物 `manifest.json`（schema 2）含两路独立密封的 `maps.ndjson`、`probes.ndjson` 和同步流 `sync.ndjson`，以及共享的 artifacts 与 policy。每个 NDJSON 各自带表头与封存摘要，可独立验证字节完整性。

### 时钟归属

每条同步观测给出同一物理时刻两路读数 p、m 与单侧读数误差 epsilon，时差 Δ=m−p 的可行区间为 `[m−p−2ε, m−p+2ε]`。多条观测取区间交集；交集为空说明这些关系无法对应同一次真实运行，整批同步证据标记 `held` 等待复核，不静默挑选解释，也不回写已归档演练。探针 p 经时差区间展开为装载时钟上的可行窗口后，对照装载流记录的映射生效区间判定：

- 窗口完全落在单个映射窗内：构建身份确定，照常进入策略判定。
- 窗口横跨同一虚拟页换装两侧：标记 `clock-uncertain`，公开窗口与两侧候选构建及原因，不任选其一。
- 同步缺失或整批 held：标记 `sync-unresolved`，与执行件本身无符号的 `symbol-unavailable` 明确区分。
- 换装间隔之外、窗口不跨边界的探针始终可独立确定归属，即使其他探针未决也仍可用于阶段判断。

对时钟未决探针，若每一种可行时间解释都给出同一策略类别（例如两侧候选都属背景路径），该业务结论视为稳健，继续支持阶段判断；只有可能改变结论的归属才留待确认。后续更紧的同步观测可以收紧、解决原来无法判断的范围，但作为新演练编号归档；与已知时钟关系冲突的观测不能改写一次已归档演练，相同编号提交不同内容会被拒绝。

报告 `synchronization` 记录使用的观测、时差区间、支撑序号与冲突说明；`pendingClockProbes`、`robustClockProbes` 分别统计挂起与稳健探针。explain 回查时随探针给出当时同步状态与可行时钟窗口，复核人可重建证据如何影响阶段结论。compare 要求规则摘要、采集架构与采集器集合一致，架构不兼容或证据不足的变化保留待核。同一采集器内的原始先后关系始终可信。

