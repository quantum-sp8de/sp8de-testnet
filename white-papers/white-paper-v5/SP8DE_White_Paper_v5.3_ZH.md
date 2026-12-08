# SP8DE：点对点光子熵、后量子密钥棘轮与策略门控执行系统

*基于 Antelope Spring 1.0.3 Savanna 的物理随机性、多族密钥生命周期、无桥结算与无庄家验证*

**文档编号：** `SP8DE-WP-v5.3-ZH` · 架构白皮书（中文版）
**网络基线：** `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` · 公共 Savanna 测试网（`*.testnet.sp8de.com`）· Apache-2.0 开源
**配套规范：** [旗舰工程白皮书（`SP8DE_White_Paper_Human.md`）](SP8DE_White_Paper_Human.md) · [第二卷：技术黄皮书（`SP8DE_Technical_Yellow_Paper_v5.md`）](SP8DE_Technical_Yellow_Paper_v5.md) · [第三卷：自主智能体与模式（`SP8DE_Bots_and_Agents_Paper_v5.3.md`）](SP8DE_Bots_and_Agents_Paper_v5.3.md) · [第四卷：18 合约安全审计档案（`SP8DE_Smart_Contract_Audit_Dossier_v2.2.md`）](SP8DE_Smart_Contract_Audit_Dossier_v2.2.md) · [英文原版（`SP8DE_White_Paper_v5.3.md`）](SP8DE_White_Paper_v5.3.md)

---

## 摘要

![图版 1 —— 确定性的钟表机械会断裂；遵循玻恩规则的光子分束器不会。](assets/plate_v53_01_born_prism_carbon.webp)

密码学密钥无非是一个秘密的随机数，而每一个签名随机数、格误差向量、一次性哈希叶、证书根与盲化状态转移，都完全继承了生成它的那份随机性的熵与生命周期。现有数字基础设施正是在这个根源上失效：软件伪随机生成器扩展的是确定性状态，它能通过统计测试套件，却对种子持有者完全可预测；依赖单条经典曲线或单一格假设的长期密钥，使今天被录制的流量暴露于事后量子恢复或单栽培失效；而被授予原始私钥的自主软件智能体或跨链桥，会把一次内存泄露变成不可逆的损失。

我们提出 **SP8DE**，一个运行在 **Antelope Spring `1.0.3` Savanna** 之上的点对点执行层（`0.5 s` 出块、`1.0 s` 双链 `BLS12-381` 终局性，通过质押 `SPAX` 计算资源与 `QRC` **预付、不可转让的效用信用**（并采用**稳定的效用定价**）实现 `$0` 边际单动作手续费）。封装式 `QCicada` 光学散粒噪声模块为 **La Fortuna**（`qrandom.para`）馈入不可中止的多源熵；`SP8DE_QRATCHET_V1` 与 `spade.cert` 以 `1.0 s` 吊销能力持续为多族后量子密钥环（`P-256`、`ML-DSA-65/87`、纯 `SHA-256` 的 `WOTS+`、`ML-KEM-1024`/`X-Wing`）重新播种；`spade.guard`、`spade.l1g` 与 `spade.htlc` 在无托管桥的前提下共同签署原生 Ethereum 与 Bitcoin 金库；而无庄家的真实资金博弈（*Paradice*）则让整条熵与 `@spade.play` 密钥隔离栈持续接受公开验证。

| 协议层 | 参考实现 | 强制执行的密码学不变量 |
| :--- | :--- | :--- |
| **共识与终局性** | Antelope Spring `1.0.3` Savanna（`0.5 s` 出块，双链 `BLS12-381` QC `C-04`） | `1.0 s` 不可逆终局性；通过质押 `SPAX` 计算资源实现 `$0` 边际单动作手续费 |
| **光子熵与 *La Fortuna*** | `QCicada` OTP P-256 硅片 + 四道 C++20 `libsp8de_nist` + `qrandom.para` | `< 8,000 bps` 自动隔离；`G-UNLINK` 厂商隐私；`0` 模偏差（$L_M = \lfloor 2^{32}/M \rfloor \cdot M$） |
| **后量子密钥棘轮** | `cpp/libsp8de_pqc`（`ML-KEM-768/1024`、`X-Wing`、`ML-DSA-65/87`、`WOTS+`）+ `spade.cert`（`63,710 B`） | `2..5` 多族槽位（`>= 2` 个族）、`k >= 2` 的 QRNG `SHAKE-256` 棘轮（`5` 个动作 / `300 s`）、`wots_next_index` 烧毁、`1.0 s` `emergfreeze` |
| **企业 PKI 与公证** | `spade_cert.wasm`（`regcorpca`、`pubcertbatch`、`quarantine`、`notarize`、`slashca`） | 每个 `32 B` Merkle 根承载 $2^{32}$ 张证书；`SP8DE_SPACETIME_STAMP_V1`；`100%` 受害者优先 CA 罚没 |
| **多链策略防火墙** | `spade.guard`（`48,548 B`）、`Sp8deQuantumSmartAccount.sol`、`spade.l1g`、`spade.htlc` | 零桥托管；`1.0 s` `pauseagent`；`30 天` EVM 与 `4,320` 区块 BTC 冷逃生；`0 bps` 互换 |
| **激励与治理** | `SPAX`（`8,888,888,888.0000` 上限，`spade.migr`）+ `QRC`（*Quantum Randomness Credits*）+ `spade.gov` | 零增发 `1:1` 迁移；`40/30/20/10` 信用瀑布；`15/21` `eosio.msig`（`>= 48h`）+ `72h` 投票锁 |
| **实时对抗证明** | `paradice.app`、`spade.roul`、`spade.arcade`、`spade.bj21` + `74,968 B` WASM 与 `< 2 ms` Zig JNI | 恒定时间 `Ristretto255` 发牌；`< 15 ms` `@spade.play` 隔离；`128 位`四分之一凯利偿付能力 |
| **验证与审计门禁** | `13` 个 C++17 WASM32 + `5` 个 Solidity Prague EVM 合约（`500,000+` 轮模糊测试） | `0` 条浮点指令、`0` 个 WASI 导入；外部审计门禁 **`C-07：OPEN —— 尚未完成`** |

---

## 1. 引言：密钥即随机性

![图版 2 —— 三种破裂的信任模型被收敛为单一的 1.0 s Savanna 核心与三密钥托管。](assets/plate_v53_02_savanna_core_carbon.webp)

### 1.1 当代密码学系统的根源缺陷

公钥密码学用数学陷门取代了可信信使，却把秘密材料的生成与保管留在了脆弱的假设之上。每一个数字签名、密钥封装、零知识盲化因子与门限份额，都归结为"挑选一个不可预测的整数，并阻止未授权方读取或复用"。今天，三类结构性失效正汇聚于这一单一起源：

1. **确定性软件熵与单密钥预言机：** 操作系统的伪随机数生成器（`PRNG`）是确定性状态机。就基础密码学而言，`AES-256-CTR(key, counter)` 与 `ChaCha20` 能以均匀的 p 值通过 NIST SP 800-90B 与 SP 800-22 的每一项统计测试，同时对任何持有那 `32 字节`种子的人保持 `100%` 可预测。把本地 `PRNG` 换成单运营方的可验证随机函数（`ECVRF`），只能证明与某个静态公钥的一致性；在内存中持有秘密密钥的运营方，可以在排序之前预先计算结果，或隐瞒不利的回调。
2. **静态密钥在先采集后解密（`HNDL`）与单栽培风险下的暴露：** 长期身份、企业 X.509 证书与锚定于静态经典曲线（`secp256k1`、`NIST P-256`、`X25519`）的金库密钥，使今天被录制的密文与公钥暴露于 Shor 算法下的事后恢复。反过来，把整个协议迁移到单一后量子模块格族（仅 `ML-DSA` 或仅 `ML-KEM`）会制造单假设栽培：一旦出现结构性的格归约突破，所有参与者会同时被攻陷。密钥不能继续作为持有数年的静态单族秘密；它们必须变成短生命周期、多族法定人数的密钥，并由新鲜物理熵持续重新播种。
3. **自主软件与全托管桥中的原始私钥：** 自动化智能体与机器人越来越多地在多条区块链上执行交易。把原始私钥（`WIF`、`PEM` 或 BIP-39 助记词）交给一个自主进程 —— 或把用户资产集中进全托管跨链桥合约 —— 意味着一次提示注入、一次内存泄露或一次协调者被攻陷，就会耗尽全部余额。

我们需要的是一种点对点密码学执行系统：熵源自跨独立运营者的、经证明的物理量子过程；密钥每隔几个动作就在数学上正交的后量子族之间向前棘轮演进；外部一层资产在零密钥可见性的策略证明下原生结算，而非依赖托管桥；并且真实价值的对抗性应用持续在公开环境中检验每一条不变量。

### 1.2 无手续费竞拍的亚秒级共识（`Savanna`、`C-04`）

持续流式提交 `256` 字硬件熵批次、每 `5` 个动作轮换后量子密钥环、在 `1.0 s` 内全球传播证书吊销、以及执行顺序化的多方发牌协议，都无法运行在 `12 秒` 的手续费竞拍链上 —— 在那里每个零知识证明要花几十美元，还需要人工确认 wallet。SP8DE 运行在专用的 **Antelope Spring `1.0.3` Savanna** 一层网络上：

- **`0.5 s` 出块与 `1.0 s` 双链 `BLS12-381` 终局性（`C-04`）：** 验证者终结者在 RFC 9380 持有性证明（`"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"`）下注册 `48 字节`的 $\mathbb{G}_1$ 公钥，并在 $\mathbb{G}_2$ 中签署 `0.5 s` 区块摘要（`"EOSIO_SAVANNA_QC_V1"`）。一旦 $\ge \lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$ 的质押权重聚合为 $\sigma_{\text{agg}} \in \mathbb{G}_2$，区块 $B_h$ 就在 $B_{h+2}$（`1.0 s`）达成确定性不可逆性，这是通过双链法定人数证书（`QC_1`、`QC_2`）在原生 `finality_data_t` 上强制显式父链关联 **`parent_block_id == qc1_block_id`** 实现的（经 `cpp/libsp8de_bls` 在 `6.7 ms` 内验证）。
- **通过可回收质押计算资源实现 `$0` 边际手续费（`SPAX`）：** 参与者质押 `SPAX` 以预留确定性的 `RAM`、`CPU` 与 `NET` 配额。带宽持续再生，而不是在每次证明或棘轮步骤燃烧波动的手续费；资本在解押时可 `100%` 收回。

### 1.3 三密钥无损托管（`G-CUSTODY`）

把同一把私钥同时用于冷恢复与高频执行，必然导致要么运营瘫痪、要么密钥被盗。SP8DE 强制执行**零密钥可见性**（`SecretFirewall` 在写入日志或送入提示之前拦截 `5H/5J/5K` WIF、`PVT_R1_`/`PVT_K1_`、`PW5`、PEM 头、原始 64 位十六进制秘密与 BIP-39 助记词），并把每个账户划分为三个彼此隔离的权限：

1. **冷 `@owner` 恢复权限：** 离线 **Greymass Anchor**、Ledger，或双射式 24 词量子 BIP-39 金库（`RIPEMD-160` 校验和门禁 + 强制 3 词验证问答，或在账户创建前导出 `AES-256-GCM` 的 `.enc.json` 备份），独占 `eosio::updateauth` 恢复权限与 `30 天`外部一层逃生权限。
2. **热持久化 `@active` 与能力受限的 `@spade.play`：** 模式 `0600` 的主机飞地密钥（`127.0.0.1:7852`，`O_CREAT | O_EXCL` 持久化检查）用于节点运维，并配合硬件支撑的 `AndroidKeyStore` / StrongBox `PUB_R1_` 会话密钥（`authsession` 绑定到 `player@spade.play`，`TTL <= 7,200 s`，`< 15 ms` 静默签名，**零** `eosio.token::transfer` 或提现权限）。
3. **不可导出的 `QCicada` OTP 硅片（`entropy_liveness_only`）：** USB 模块内出厂熔断的 NIST P-256 硬件标量，仅被接线用于签署 `0x51` 原始量子帧，**零**账户或代币支出权限。硬件记录以仅追加方式绑定到 12 字符的 Antelope 账户名，而非静态密钥，从而支持 `1.0 s` 的 `updateauth` 密钥轮换，且不会抹除设备审计历史。

---

## 2. 物理光子熵与 *La Fortuna*（`qrandom.para`）

![图版 3 —— QCicada 硅片剖面：四道 NIST 门与五路独立流被混合为一次 La Fortuna 抽取。](assets/plate_v53_03_photonic_fortuna_carbon.webp)

![图 1 —— 光子熵与 La Fortuna 选择管线](assets/fig_v23_02_la_fortuna_engine.svg)

### 2.1 五步物理到链上选择管线

SP8DE 中的每一个密钥棘轮种子、门限信标、牌序置换与整数抽取，都源自 **La Fortuna**（`qrandom.para`）。其端到端执行遵循五个无需信任任何单一运营者的步骤：

1. **彼此独立的光学散粒噪声流：** 运营者接入物理 `QCicada` USB 模块，其连续波发射器与光电二极管对遵循玻恩规则（$P(i) = |\langle \phi_i | \psi \rangle|^2$）的离散光子到达进行采样。内部 OTP 封装的芯片在硅片内为原始帧签名，链上健康门会自动隔离任何退化设备。
2. **按消费方的 Sovereign 池策略（`EntropyPoolMode 0..3`）：** 公开合约从各自质押 `>= 100,000.0000 SPAX` 的有债券公共生成者抽取（**模式 0**）。私有部署可绑定自己的 `:7852` 棒（**模式 1**）、一个加盐的 $k$-of-$m$ 圈子（**模式 2**，即使对硅片厂商也隐藏零售序列号），或把公共池与私人圈子做 XOR（**模式 3**），从而只要有一个诚实来源就能保证不可预测性。
3. **五流混合与不可中止的备份份额：** 在一个 `0.5 s` 区块内，**La Fortuna** 跨不同流组合五路未被消费的量子读数 —— 或在 `< 2 ms` 内重建某个沉默生成者预先承诺的 Feldman 份额，使任何运营者都无法中止不利结果。
4. **上下文域绑定：** 混合后的量子摘要会与当前区块号、区块前缀、调用者账户、微秒时间戳以及显式 ASCII 域标签（`"SP8DE_QRATCHET_V1"`、`"SP8DE_ROULETTE_V1"`、`"SP8DE_SPIN_REJ_V1"`、`"SP8DE_DECK_V1"`）一起哈希，从而防止跨牌桌或跨纪元重放。
5. **精确拒绝截断（`零模偏差`）：** 由于 $2^{32} = 4,294,967,296$ 不能被任意模数 $M$ 整除，朴素的 `u % M` 归约会过度加权低余数。**La Fortuna** 丢弃 $\ge L_M = \lfloor 2^{32}/M \rfloor \cdot M$ 的值（$M = 37$ 的轮盘取 `4,294,967,289`；$M = 10^6$ 的 Spin 取 `4,294,000,000`），并通过确定性 `SHA256-CTR` 重新抽取，使每个结果拥有完全相同的概率。

### 2.2 硅片注册（`reggenhw2`）、四道 NIST 筛查与 Sovereign 池（`G-UNLINK`）

由于统计测试验证的是输出分布而非物理来源，`qrandom.para` 在链上强制执行四项控制：

- **零机密硬件注册（`reggenhw2`）与 `24h` 冷却（`C-02`）：** 注册一个公共生成者会锁定 **`100,000.0000 SPAX`**，并验证：(i) 一份 `72 B` 小端 `<HBBI` 硬件证书（`hw_major >= 1`），其 `138 B` 域原像为 `"SP8DE_HBBI_CERT_V2"`，或一份 `100 B` 的出厂 `Batch-A` Merkle 叶（`"SP8DE_HWBATCH_LEAF_V1:"`）；(ii) 一帧实时的棒内签名 `32 B` `0x51` 量子帧，永久记入 `usedqc51` 以防重放；(iii) 一份 `142 B` 的 DevReg 凭证（`"SP8DE_ENCLAVE_VOUCHER_V1"`）；(iv) 一份 `183 B` 的主机飞地绑定（`"SP8DE_QRNG_ENCLAVE_BIND_V1"`）。主机飞地通过 `rekeygen`（`101 B` 的 `"SP8DE_REKEYGEN_V1"`）轮换时，在 `genkeyrots` 中强制执行 `24 小时`（`86,400 s`，`MIN_REKEYGEN_COOLDOWN_SEC`）的强制冷却。
- **四道内联健康自动机（`libsp8de_nist`，C++20 提速 `63.6×`）：** 每一次 `256` 字的 `submitbatch`（`"SP8DE_QCICADA_SUBMISSION_V1"`）都会检查规范的低-$S$ `SIG_R1_` 签名、严格单调的 `seq_num` + `16,384` 摘要环形缓冲 + $2^{20}$ 位 Bloom 过滤器、内联 NIST SP 800-90B（`RCT`、`APT`，最小熵 $H_\infty \ge 0.75\text{ bits/bit}$），以及滑动 15 项 SP 800-22 窗口。任何低于 `< 8,000 bps` 的生成者会立即进入隔离（`quality_eff_bps = 0`）；恢复服务需连续 `3` 个纪元达到 `>= 9,000 bps`，并以 `7,056,000` 字（约 7 天）的本地磁盘储备作为后盾，零 `/dev/urandom` 回退。
- **字节精确的 *La Fortuna* 抽取、Feldman VSS 信标与拒绝采样：** 单区块即时抽取（`qrandom.para::draw5`）弹出五个未被消费的 `uint16` 字 $r_0 \dots r_4$，把它们的 `SHA-256` 摘要按模 $2^{256}$ 累加为 $H_{\text{quantum}}$，并哈希 `56 字节`原像：

$$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big)$$

  高价值信标（`committicket` $\to$ `drawbeacon`，域 `"SP8DE_QRNG_BEACON_V2"`）预先承诺 Ristretto255 标量 $C_0 = a_0 \cdot G$（`146 B` 的 `"SP8DE_TICKET_HW_V3"`），并附带 `ChaCha20-Poly1305` 加密的 $(t, n)$ Feldman VSS 份额；若任何设备在 `reveal_deadline` 之前停滞，$t$ 个守护者调用 `recovticket`，在 $\mathbb{Z}_\ell$ 中通过拉格朗日插值（`< 2 ms`）重建精确的 $a_0$，并罚没违约方的债券。下游映射强制执行 $L_M = \lfloor 2^{32}/M \rfloor \cdot M$。
- **四种 Sovereign 池模式（`EntropyPoolMode = 0..3`）与厂商不可关联性（`G-UNLINK`）：** 消费方选择 `模式 0`（`PUBLIC_REPUTATION_POOL`，`>= 100,000 SPAX`，`>= 9,500 bps`）、`模式 1`（`OWN_DEVICES_ONLY`，`1..16` 个可复用的 `:7852` 飞地，`0` 额外牌桌债券）、`模式 2`（`FRIENDS_AND_FAMILY_QUORUM`，`82 B` 加盐承诺 $C_i = \operatorname{SHA256}(\texttt{"SP8DE\_POOL\_DEV\_V1"} \parallel \text{salt}_{T,32\text{B}} \parallel PK_{\text{enclave},33\text{B}})$，使即便硅片厂商也无法在 `G-UNLINK` 下把出厂序列号关联到私人牌桌），或 `模式 3`（`HYBRID_PUBLIC_XOR_FRIENDS`，`84 B` 的 `"SP8DE_HYBRID_POOL_V1"`，混合 `32 B` 公共抽取与 `32 B` 私人圈子抽取）。

### 2.3 物理 USB 窃听与硅片开盖的边界

如果对手物理探测某台 `QCicada` USB 设备以提取其硬件标量 $d_{\text{hw}}$，或被动截取 USB `D+`/`D-` 线路上的原始随机数（`RN`）：

- **有界的开盖爆破半径：** $d_{\text{hw}}$ 被熔断在不可导出的 OTP 硅片中（`CKA_EXTRACTABLE = False`），且没有读出操作码。即便在破坏性的实验室开盖场景下，`entropy_liveness_only` 也确保 $d_{\text{hw}}$ 持有零 `@owner`、`@active` 或 `transfer` 权限，且无法预测过去或未来的光学散粒噪声（$d_{\text{hw}}$ 是认证密钥，不是 PRNG 种子）。
- **跨协议路径的窃听隔离：**

| 攻击向量 | 本地 USB 窃听能看到 `RN` 吗？ | 净安全影响 | 强制执行的密码学边界 |
| :--- | :--- | :--- | :--- |
| **1. 公开抽取（`draw5` / `drawbeacon`）** | 能（`1` 支棒） | 只要 $\ge 1$ 支对等棒未被篡改，优势即为 **`0` 比特** | 混合 `5` 个生成者（`draw5`）或 $k \ge t$ 个信标（`模式 0..3`）；一支诚实的远程棒即可保持 `256 位`输出的均匀性。 |
| **2. 选择性拔线 / 中止** | 能 | **不可中止且会被罚没** | `C_0 = a_0 * G` + Feldman VSS 份额在下注绑定前锁定（`G-TICKET`）；`recovticket` 在 `< 2 ms` 内重建 $a_0$ 并罚没 `100,000.0000 SPAX`。 |
| **3. 六挂锁 Mental Poker（`paradice.app`）** | 能（`1` 个座位） | 对诚实座位 **`0` 比特泄漏** | 顺序化的 52 张牌 `Ristretto255` 再加密（`SPZK_SHUF_V2`）在 $n - 1$ 个共谋者面前隐藏牌堆顺序与已弃牌暗牌（`G-BLUFF`）。 |
| **4. 主机挑拣批次** | 能（主机 root） | **有界；主网上线前闭合（`C-02`、`C-03`）** | 多流混合阻断单主机偏差；`C-02`（逐批 `0x51` 签名）与 `C-03`（$\ge 3$ 个地理运营者）闭合主机帧替换。 |
| **5. 本地密钥 / 棘轮播种** | 能（USB 总线） | 在操作系统内核未被攻陷时 **`0` 比特泄漏** | `HKDF-SHA256` BIP-39 与 `SHAKE-256` `SP8DE_QRATCHET_V1` 会把 `QCicada` 字节与主机 OS CSPRNG / 飞地状态以及 $k \ge 2$ 路流混合。 |

---

## 3. 后量子多族密钥棘轮（`SP8DE_QRATCHET_V1`）与 `spade.cert` PKI

![图版 4 —— SP8DE_QRATCHET_V1：由三个独立密钥族构成的滚动环；其中一个被隔离的节点以红色显示。](assets/plate_v53_04_pqc_ratchet_carbon.webp)

![图 2 —— 后量子密钥棘轮与 spade.cert 企业 PKI、ML-KEM-1024/X-Wing 与时空公证](assets/fig_v23_06_spade_cert_enterprise_pki.svg)

### 3.1 消除密码学单栽培（`cpp/libsp8de_pqc`）

一旦底层困难假设崩塌，静态密钥对就会暴露其全部历史签名与密钥交换。从椭圆曲线转向单一格原语，只是把 Shor 算法风险换成了格单栽培风险。SP8DE 实现了一个零依赖、独立式的洁净室 C++20 后量子库（`cpp/libsp8de_pqc`，`ASan+UBSan` 已验证），横跨三个数学上彼此独立的困难族：

1. **模块格与混合密钥封装：** **NIST FIPS 203 `ML-KEM-768`**（`ek=1,184 B, ct=1,088 B`，Enc+Dec `0.341 ms`）、CNSA 2.0 第 5 级的 **`ML-KEM-1024`**（`ek=1,568 B, ct=1,568 B`，Enc+Dec `0.489 ms`），以及 **`X-Wing` 混合 KEM**（`X25519 + ML-KEM-768`，`pk=1,216 B, ct=1,120 B`，带标签 `\.//^\` 的 `SHA3-256` 组合器，`3.935 ms`），确保只要 X25519 或 Module-LWE 之一仍然困难，`HNDL` 机密性就成立。
2. **模块格签名：** **NIST FIPS 204 `ML-DSA-65`**（第 3 级：`pk=1,952 B, sig=3,309 B`，验证 `0.351 ms`）与 **`ML-DSA-87`**（CNSA 2.0 第 5 级：`pk=2,592 B, sig=4,627 B`，验证 `0.574 ms`），绑定到显式域上下文 `ctx = "spade.cert:v1"`。
3. **零格、零曲线哈希签名（`WOTS+`）：** 纯 `SHA-256` 的 Winternitz 一次性签名（`w = 16, n = 32, len = 67`，`pk=32 B, sig=2,144 B`，验证 `0.333 ms`），其安全性仅依赖 `SHA-256` 的原像与第二原像抗性 —— 即便椭圆曲线与代数格同时崩塌也能存活。

### 3.2 持续的光子密钥环棘轮（`SP8DE_QRATCHET_V1`）

独立的 Antelope WASM32 合约 **`spade.cert`**（`63,710 B`、`12` 个 action、`6` 张表、`0` 个 WASI 导入、`0` 个浮点数）用滚动的 **`2..5` 槽多族环**取代静态账户与 CA 密钥：

- **单一 `32 B` 根背后的多族法定人数：** 每个环把 $n \in [2, 5]$ 个活跃密钥槽、阈值 $k \in [2, n]$（第 3 级为 **`2-of-3` 标准账户**；CNSA 2.0 第 5 级为 **`3-of-5` 企业金库**）承诺进单一的 `32 字节`有序对 Merkle 根（`62 B` 的 `"SP8DE_QRING_SLOT_V1"` 叶，`83 B` 的 `"SP8DE_QRING_NODE_V1"` 内部节点）。链上验证（`verifyring`、`rotatering`）要求有效签名横跨 **`>= 2` 个彼此不同的密码学族**（`P-256` 硅片 + `ML-DSA-65/87` 格 + `SHA-256` `WOTS+`）。
- **光子前向与后攻陷棘轮：** 每 **`5` 个动作或 `300 s`**（可配置为 `1..1,000` 个动作 / `60..86,400 s`），`rotatering` 会把先前的链上密钥 $CK_e$ 与 $Q_{\text{mix}} = \bigoplus_{i=1}^{m} q_i$（$m \ge 2$ 路独立 `QCicada` 份额）通过 FIPS 202 `SHAKE-256` 混合，并为 `133 B` 的 `"SP8DE_QRING_ROTATE_V1"` 迁移摘要签名：

$$CK_{e+1} \parallel \text{seed}_0 \parallel \dots \parallel \text{seed}_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \operatorname{LE64}(e+1)\Big)$$

  只要至少有一路参与的 `QCicada` 流贡献了新鲜的光子熵，攻陷纪元 $e$ 就不会给出关于纪元 $e + 1$ 的任何信息。
- **单调一次性叶烧毁与 `1.0 s` 冻结：** `spade.cert` 在链上严格单调地递增 `wots_next_index`，使任何 `WOTS+` 叶都不可能签署两次；而 **`emergfreeze`** 会在单个 **`1.0 s`** Savanna 终局性窗口内全局中止任何被攻陷的环。

### 3.3 可罚没的企业 PKI、`1.0 s` 吊销与时空公证（`spade.cert`）

传统 X.509 证书颁发机构要忍受数小时的 OCSP/CRL 软失败窗口，并在错误签发证书时承担 `$0` 密码学责任。`spade.cert` 把企业根 CA（`regcorpca`）绑定到可罚没的 **`>= 100,000.0000 SPAX`** 债券，为每个 `32 B` 深度 32 的 Merkle 根（`pubcertbatch`）发布最多 $2^{32} \approx 4.29 \times 10^9$ 张 IoT、mTLS、EV 或 passkey 叶，绑定飞地/智能体工作负载（`bindworkload`），在 `1.0 s` 内全球吊销被攻陷的叶（`quarantine`），在 `[t_beacon, t_finality]` 内为构建制品公证（`notarize` 中的 `SP8DE_SPACETIME_STAMP_V1`），并强制执行 **`100%` 受害者优先赔偿**（`slashca`：先支付 `min(bond, victim_loss)`，超额部分在 `128 位`内按 `50%` 国库 / `30%` 销毁 / `20%` 举报者分配）—— 结算严格使用质押的 `SPAX` 与 `QRC` **预付、不可转让的效用信用**，通过严格 CSP 的 `/pqc` 与 `/cert` 控制台以及 `sp8de` CLI `v2.3.0` 完成。

---

## 4. 零密钥可见性策略与无桥多链结算（`spade.guard`、`spade.l1g`、`spade.htlc`）

![图版 5 —— spade.guard 防火墙：恶意输入止步于隔离板，策略批准的通道在没有桥的情况下继续。](assets/plate_v53_05_multichain_firewall_carbon.webp)

![图 3 —— 三密钥托管、Savanna 1.0s BLS 终局性与无桥多链结算通道](assets/fig_v23_04_savanna_multichain_custody.svg)

### 4.1 链上策略防火墙（`spade.guard`）与零字符串智能体线缆

跨链桥之所以失效，是因为它们把用户资本集中进托管式包装代币合约；自主 AI 钱包之所以失效，是因为智能体进程能够读取签名密钥。SP8DE 持有**零全托管桥 TVL**，并赋予智能体**零私钥可见性**：

- **确定性支出宪法（`agentguard.wasm`，`48,548 B`）：** `spade.guard` 强制执行逐笔与滚动 `24h` 支出上限、有序对 SHA-256 目标白名单、对 `setApprovalForAll`（`0xa22cb465`）与无上限 `Permit2`（`0x87517c45`）的无条件选择器禁令，以及即时的 **`1.0 s` `pauseagent` 熔断**。智能体通过本地回环提交无签名意图；只有当本地 `sp8de-hw-daemon` 与 `spade.guard` 双方都验证策略合规之后，才会发生签名。
- **零字符串二进制线缆（`CanonicalGameState`）：** 自主机器人摄取的是 `LE32(len) || proto3 || LE32(CRC32C)` 帧，其中包含 **`35` 个数值/枚举/`bytes32` 字段与 `0` 个字符串字段**，从而在执行状态中消除文本型提示注入。

### 4.2 原生 Ethereum Prague（`EIP-2537` + `EIP-7951`）、Bitcoin Taproot（`MuSig2` + `FROST`）与 `0 bps` 原子互换

SP8DE 并不铸造包装式 IOUs，而是由其 `1.0 s` Savanna 法定人数共同签署那些仍然原生留在各自一层链上的主权账户：

- **Ethereum Prague `ERC-4337 v0.7`（`Sp8deQuantumSmartAccount.sol`）：** 每个外部意图都同时验证经由 `EIP-7951`（`0x0100`）的硬件飞地 `P-256` 签名，以及经由 `EIP-2537`（`0x000b..0x0011`，闭包 `C-04` 强制 `parent_block_id == qc1_block_id`）的 `288 字节` Savanna `BLS12-381` 法定人数证书：

$$e(\text{PK}_{\text{agg}},\; H_{\mathbb{G}_2}(m)) \cdot e(-G_1,\; \sigma_{\text{agg}}) = 1_{\mathbb{G}_T}$$

  无条件的 **`30 天`一层冷逃生通道**（`LIVENESS_ESCAPE_DELAY`）确保即便 SP8DE 永久停机，人类所有者的冷密钥也能收回 `100%` 的原生 ETH/ERC-20 余额。
- **Bitcoin 与 Litecoin Taproot（`spade.l1g`，`81,678 B`）：** 原生 `BIP-341` `P2TR`（`bc1p...` / `ltc1p...`）金库，把双 nonce 的 `BIP-327` `MuSig2`（$\nu = 2$，可击败并发 `ROS` 伪造）与有债券的 `RFC 9591` `FROST` 守护者（`>= 50,000.0000 SPAX` 债券，`35 天` / `3,024,000 s` 解绑冷却，严格长于 **`4,320` 区块 BTC / `17,280` 区块 LTC 的 `OP_CSV` 脚本路径冷逃生**）配对，并提供纯 C++17 的 `BIP-340` 欺诈证明罚没（`slashguard`）。
- **`0 bps` 跨链原子互换（`spade.htlc`，`60,107 B`）：** 点对点的 `SPAX` ↔ BTC/LTC/ETH 结算，通过 SHA-256 哈希锁（`claimhtlc`）或 `33 字节` Schnorr 适配器点（`claimadaptor` 中的 $t \cdot G = T$）执行，具有不可变的 **`PROTOCOL_FEE_BPS = 0`** 与 `>= 3,600 s` 的跨链到期差。

---

## 5. 激励对齐、质押计算资源与治理（`SPAX`、`QRC`、`spade.gov`）

![图版 7 —— 左侧为固定供应的网络土地，右侧为 40 / 30 / 20 / 10 瀑布；30 % 通道在基金会下方回流。](assets/plate_v53_07_token_manifold_carbon.webp)

![图 4 —— 无预言机的 SPAX 与 QRC 双代币架构](assets/fig_v23_05_dual_token_flywheel.svg)

### 5.1 固定资本供应（`SPAX`）与零增发迁移（`spade.migr`）

只有当不当行为会摧毁债券资本、而诚实在线能赚取非通胀性的需求费用时，物理硬件运营者与门限守护者才会保持诚实。SP8DE 用恰好两种原生资产把资本抵押与熵消费分离（既消除 `$SPX` 股指代码冲突，又不引入第三种代币）：

- **固定的 `8,888,888,888.0000 SPAX` 上限（`spade.migr`，`33,919 B`）：** 最多 `7,888,888,888.0000 SPAX` 预置于 `spade.migr` 之内（**零** `eosio.token::issue` 权限），供 2018 年 Ethereum ERC-20 `SPX` 持有者（`0x05aAaA829Afa407D83315cDED1d45EB16025910c`，快照 `#26387083`；`1,000,000,000.0000 SPAX` 生态/基金会储备不计入快照）按 Keccak-256 Merkle 证明 `1:1` 领取：

$$\text{Claimed}_{\text{SPAX}} + \text{Balance}(\texttt{spade.migr}) = S_{\text{snapshot}} \le 7,888,888,888.0000\text{ SPAX}$$

- **可回收计算资源与可罚没保证沉池：** 质押 `SPAX` 可分配 `RAM/CPU/NET` 带宽，并为跨 `qrandom.para`（每个生成者 `100,000.0000 SPAX`）、`spade.cert`（每个企业 CA `>= 100,000.0000 SPAX`）、`spade.l1g`（每个 `FROST` 守护者 `>= 50,000.0000 SPAX`）、`spade.gov`（`50,000.0000 SPAX` 提案人门槛）以及隔离的四分之一凯利流动性金库的可罚没债券提供担保。

### 5.2 无预言机效用信用（`QRC`）、`40/30/20/10` 结算与受害者优先罚没

为在不依赖外部美元价格预言机（`oracle_mode = INTERNAL_SCHEDULE`）的前提下把应用成本与市场波动隔离，`quant.random` 与 `qrandom.para` 严格以 **`QRC`**（*Quantum Randomness Credits*）为抽取定价，为账户绑定的**预付、不可转让效用信用**背书，并提供**稳定的效用定价**（每次量子抽取 `5.0000 QRC` 基准，`0` 个信用转让 action，原子化的 `buycred` 按使用销毁 `C-05`）。每个纪元以精确的 `128 位`算术分配所收取的费用：
- **`40%`（`4,000 bps`）活跃 `QCicada` 生成者** —— 按 $\text{accepted}_i \times \text{quality\_eff\_bps}_i$ 比例；
- **`30%`（`3,000 bps`）Savanna 验证者** —— 按已终局化的出块量比例；
- **`20%`（`2,000 bps`）永久供应销毁** —— `10%` 即时销毁 + `10%` 机制 C 销毁；
- **`10%`（`1,000 bps`）净协议运营**（`spade.treas`，吸收整数舍入尘埃，使总和守恒精确成立）。

每当任何有债券的生成者、CA、守护者或牌桌座位犯下可证明的过错，SP8DE 就强制执行 **`100%` 受害者优先赔偿**：经核实的对手方损失 $\min(B_{\text{bond}}, L_{\text{victim}})$ **首先**支付给受损用户，只有剩余的超额部分才按 `50%` 头奖/国库 · `30%` 销毁 · `20%` 挑战者赏金分配。

### 5.3 双轨链上治理（`eosio.msig` 与 `spade.gov`）

1. **时间锁定的出块者执行（`eosio.msig`）：** 前 21 名 Savanna 出块者通过 `eosio::voteproducer` 选举，仅在 **`15/21` 批准 + `>= 48 小时`（`172,800 s`）主网时间锁**（测试网为 `900 s`）下执行升级，从而在代码变更生效之前给用户一个无条件的退出窗口。
2. **质押锁定公投（`spade.gov`，`54,074 B`）：** 投票权重为 `govstakes` + 未被隔离的 `qrandom.para::generators` `SPAX` 债券 + `govproxies` 之和。标准提案需要 **`5%`（`500 bps`）法定人数与 `60%`（`6,000 bps`）的 `YES/(YES+NO)`**；宪制性提案需要 **`10%`（`1,000 bps`）法定人数与 `66.67%`（`6,667 bps`）`YES`**，并把质押锁定至 `voting_ends_at` 之后再加 **`72 小时`（`259,200 s`）防投票跳转冷却**（`G-GOV`）。选票通过 **Greymass Anchor** 或 Ledger 中的 `EEP-7 v2`（`esr://`）二维码链接进行带外签名。

---

## 6. 实时对抗证明：无庄家 Mental Poker 与 *Paradice* 套件（`paradice.app`、`spade.roul`、`spade.arcade`、`spade.bj21`）

![图版 6 —— 六挂锁 Mental Poker：五把锁在摊牌时开启，第六把保持锁定，使弃掉的牌保持私密。](assets/plate_v53_06_six_padlock_carbon.webp)

![图 5 —— Paradice 智能合约套件与隔离的四分之一凯利金库](assets/fig_v23_03_paradice_contract_suite.svg)

### 6.1 为什么真实资金隐藏信息博弈能证明整套栈

在被动的企业登记系统中，一处细微的 PRNG 相关性、时序泄露或会话密钥权限缺陷，可能多年不被发现。而在公开的真实资金牌室里，互不信任的陌生人每一秒都在为"预测下一次抽取、拖住不利的揭示、读取已弃的牌、或伪造会话签名"悬赏真实金钱。把 **Paradice** 部署在合法的 12 字符 Antelope Base32 账户上（`paradice.app`、`spade.roul`、`spade.arcade`、`spade.bj21`），就让 *La Fortuna*、`libsp8de_nist`、`1.0 s` Savanna 终局性与 `@spade.play` 密钥隔离持续接受实时的对抗性验证。

### 6.2 恒定时间六挂锁 `Ristretto255` Mental Poker（`paradice.app`）

中心化扑克服务器把牌堆置换以明文保存在 RAM 中，使内部超级用户漏洞成为可能。遵循 Shamir-Rivest-Adleman Mental Poker，`paradice.app`（`910,596 B`）在素数阶 **RFC 9496 `Ristretto255`** 上实现无庄家发牌（$\ell = 2^{252} + 27742317777372353535851937790883648493$，消除 Curve25519 余因子 8 的泄漏）：

1. **顺序化上锁与洗牌（`submshuffle`）：** 入座玩家（$2 \le n \le 6$）在聚合密钥 $PK_{\text{shuf}} = \sum_j PK_{j,0}$ 下依次对全部 `52` 个 ElGamal 密文做置换与再加密，并附上 `18,318 B` 的 `SPZK_SHUF_V2` NIZK 洗牌证明。只要有一名诚实玩家，就能在 $n - 1$ 个共谋同伴面前使置换保持均匀。
2. **按槽重新加密（`rekeyslots`，`C-01`）与永久诈唬保密（`G-BLUFF`）：** `rekeyslots` 通过 `5,024 B` 的批量 Chaum-Pedersen 证明（`SP8DE_REKEY_V2`）把每张牌 $s \in [0, 51]$ 迁移到独立的槽密钥 $PK_{j,s} = x_{j,s}G$。同伴为目标暗牌槽发布 `96 B` 的 `SP8DE_DLEQ_V2` 解密份额（`submdecshare`）；当玩家弃牌时，其暗牌标量 $(x_{j,h_0}, x_{j,h_1})$ 永不被广播，并在 RAM 中清零，从而在 `DDH` 下使已弃的诈唬永久不可解密。
3. **为什么临时 `Ristretto255` 与后量子密钥环共存：** 无庄家发牌需要*可交换*的 ElGamal（$E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$），而格与哈希方案不具备该性质。由于手牌密钥在底池结算与清零前仅存活 `~60 s`，事后的 `HNDL` 攻击无法改变已结算的手牌；与此同时，`ristretto255_dleq.hpp` 强制执行恒定时间的 4 位掩码表标量乘法（`point_scalarmult_ct`）、无需可信设置的 `SP8DE_EVAL_V2`（`1..7462`）环摊牌、失效即拒绝的 ABI v3 浏览器验证（`74,968 B` 的 `paradice_verifier_full.wasm`），以及 **娱乐场 APK `v2.2`**（`Proof Lab`）内 **`< 2 ms`** 的原生 Zig JNI 验证。

### 6.3 模块化即时游戏、`< 15 ms` `@spade.play` 与四分之一凯利金库

- **`spade.roul`（`68,930 B`）：** 单零 `0..36` 欧式与法式 *La Partage* 轮盘（`"SP8DE_ROULETTE_V1"`，在等额投注的 `0` 上返还 `50%`，庄家优势 **`1.35%`**），采用精确截断 $L_{37} = 4,294,967,289$。
- **`spade.arcade`（`101,826 B`）：** 由 `16` 个原始条件化 `QCicada` 比特驱动的 `8/12/16` 行 Plinko（`99.00%` RTP），以及不可中止的 Feldman VSS Crash（`99.00%` RTP 的 `128 位`逆 CDF，配合 `recovcrash` / `expireround` 活性恢复）。
- **`spade.bj21`（`114,193 B`）：** 已承诺的 `312` 张牌 6 副牌 Blackjack，在发牌前锁定 `344 字节`的 $H_{\text{shoe}} = \text{SHA256}(\text{shoe\_312b} \parallel \text{salt\_32b})$（`insurebj`、`expirehand`），并在切牌点揭示 `shoe_312b + salt_32b`。
- **零弹窗 `@spade.play` 与隔离的四分之一凯利偿付能力：** 一次 `esr://` 买入即可把硬件 `PUB_R1_` 密钥绑定到 `player@spade.play`（`< 15 ms` 签名，`0` 弹窗，`0` 转账权限）。在任何熵抽取之前，隔离金库（`dice.lp`、`spin.lp`、`rake.lp`、`odds.amm`）会以 `128 位`预锁定 `100%` 的最坏情形负债（`kelly_bps = 2500`）：

$$\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot \text{kelly\_bps}}{10000} \right\rfloor$$

  开放徽章 AI **机器人金库**另加 `>= 15%` 创建者首损债券（$C_{\text{first}}$）、`80/20` 高水位分成，以及负 EV 的防抛售投注上限。

---

## 7. 计算、安全边界、技术谱系（`2017–2026`）与主网上线前门禁（`C-07：OPEN`）

![图版 8 —— 从古代骰子到原生 Savanna 链：2017–2026 谱系。](assets/plate_v53_08_lineage_monument_carbon.webp)

![图 6 —— SP8DE 架构谱系（2017–2026）](assets/fig_v23_01_sp8de_lineage.svg)

### 7.1 对抗性概率边界

我们在不依赖可信协调者的前提下，为攻击者操纵结果、伪造棘轮密钥环或破坏金库偿付能力的概率给出上界：

1. **多源熵不可预测性与零模偏差：** 假设对手控制或窃听了 *La Fortuna* 中 $k$ 路 `QCicada` 硬件流里的 $c$ 路（`draw5` 中 `k = 5`，或在 `drawbeacon`、`模式 2–3` 与 `SP8DE_QRATCHET_V1` 中 $k \ge t$）。只要 $c \le k - 1$，就至少有一个诚实的光学生成者贡献新鲜的最小熵 $H_\infty \ge 0.75\text{ bits/bit}$。把在 `256` 位条件化池上运行的 `SHA-256` / `SHAKE-256` 建模为被查询 $q$ 次的随机预言机，并把被接受的 `32 位`票号映射为 $U \in [0, L_M - 1]$，其中 $L_M = \lfloor 2^{32}/M \rfloor \cdot M$：

$$\operatorname{Adv}^{\text{predict}}_{\mathcal{A}}(c \le k - 1) \le \frac{q}{2^{256}}, \qquad \Delta_{\text{mod}}(M) = \max_{x, y \in [0, M-1]} \left|\Pr[Y = x] - \Pr[Y = y]\right| = 0$$

   每个余数 $x \in \{0, \dots, M-1\}$ 都获得完全相同的整数票数 $\lfloor 2^{32}/M \rfloor$，使模偏差一致降为零。
2. **多族密钥环伪造与前向保密边界（`SP8DE_QRATCHET_V1`）：** 令 $\varepsilon_{\text{ecc}}$、$\varepsilon_{\text{lat}}$、$\varepsilon_{\text{hash}}$ 分别表示攻击者在单个纪元（`<= 5` 个动作或 `<= 300 s`）内针对 `NIST P-256`、`ML-DSA-65/87` 与一次性 `SHA-256` `WOTS+` 的伪造概率。由于 `verifyring` 强制签名横跨至少两个彼此不同的族 $F_1 \ne F_2$：

$$\Pr[\text{epoch forgery}] \le \max_{F_1 \ne F_2} \left(\varepsilon_{F_1} \cdot \varepsilon_{F_2}\right), \qquad \Pr[\text{epoch } e+1 \text{ compromise} \mid CK_e, c \le m - 1] \le \frac{q}{2^{256}}$$

   即便面对 $\varepsilon_{\text{ecc}} = 1$ 的量子对手，伪造一个 `ML-DSA + WOTS+` 环也需要在同一个 `300 s` 窗口内同时攻破 Module-LWE/SIS 与 `SHA-256`；而只要有一路诚实的 `QCicada` 份额，就能在主机状态暴露之后治愈 $CK_{e+1}$。
3. **双链终局性与金库偿付能力：** 逆转一个 `1.0 s` 已终局化的 Savanna 区块，需要 $\ge \lfloor \frac{1}{3} W_{\text{total}} \rfloor + 1$ 的质押终结者权重去签署相互冲突的 $\mathbb{G}_2$ 投票（`G-FINAL`）；而预锁定的 `128 位`四分之一凯利账务在 `500,000+` 轮差分与蒙特卡洛模糊测试迭代中强制 $P(\text{vault shortfall}) = 0$。

### 7.2 验证基线与架构谱系（`2017–2026`）

| 验证目标 | 执行的套件 | 记录结果 |
| :--- | :--- | :--- |
| **工作区门禁扫描器** | `gate_scanner.py --require-m8-roots --paradice-prod` | **通过** —— 扫描 `1,366+` 个文件，`0` 项发现；25 文件 M8 归档完好 |
| **18 合约静态审计** | `cpp_static_analyzer --profile paradice`（`13` 个 WASM32 + `5` 个 Solidity `0.8.24` EVM） | **通过** —— `18/18` 个合约，`0` 项阻断性发现，`0` 个 WASI 导入，`0` 个浮点数 |
| **后量子与棘轮测试** | `cpp/libsp8de_pqc`（`ASan+UBSan`）+ `spade_cert_tests`（`63,710 B` WASM） | **通过** —— `ML-KEM-768/1024`、`X-Wing`、`ML-DSA-65/87`、`WOTS+`、`SP8DE_QRATCHET_V1` |
| **差分与 EVM 模糊测试** | `250k` 次 Python + `250k` 次 C++17 + `500k` 次蒙特卡洛 + Foundry `forge test` | **通过** —— `0` 整数单位舍入泄漏；`39/39` 项 Foundry Prague EVM 测试 |
| **客户端与移动端验证器** | `20` 个 C++20 原生库 + `74,968 B` WASM + `< 2 ms` Zig JNI（`娱乐场 APK v2.2`） | **通过** —— `blst` `294.7×`、`nist` `63.6×`、`pqc` `33.1×`、`eval` `12.6×` + 6 标签页 Proof Lab |

SP8DE 在五个由虚拟机可用性、终局性延迟与硬件证明所决定的工程迭代中演进：
- **第一代（2017–2018 —— 从 Cardano 概念到 Ethereum `ERC-20`）：** 最初为 Cardano Ouroboros 设计（`Khronos` PVSS）；由于当时 Cardano 智能合约尚不存在，SP8DE 在 Ethereum `ERC-20` 上发行了固定的 `8,888,888,888` 供应（`0x05aAaA829Afa407D83315cDED1d45EB16025910c`）。
- **第二代至第三代（2023–2026 —— 光学流与洁净室 Antelope）：** 在经典 EOSIO 上原型验证 `QCicada` *La Fortuna* 流（`180 s` LIB 被证明对交互式发牌过慢），并建立了冻结的 25 文件 M8 基线（`spade.migr` 零增发 `1:1` 托管；`spade.poker` 在 `CHIP` 上演示）。
- **第四代至第五代（2026 —— 原生 `1.0 s` Savanna、*Paradice* 与 `SP8DE_QRATCHET_V1`）：** 把执行迁移到 Antelope Spring `1.0.3` Savanna（`0.5 s` 出块，`1.0 s` `BLS12-381` QC，`$0` 边际手续费），部署 `qrandom.para`、恒定时间 `paradice.app`、`spade.{roul,arcade,bj21}`、无桥 `spade.{guard,l1g,htlc}`、`spade.gov`，以及独立的后量子 `spade.cert`（`sp8de` CLI `v2.3.0`、Studio `v0.8.0`、`17` 项 AgentSkills）。*（切换前的 C++ 头文件保留符号常量 `SPX` / `QRNG`，按 `1:1` 映射到 `SPAX` / `QRC`，以及 WASM 文件名 `sp8de_{roulette,arcade,blackjack}.wasm`，分别部署到 `spade.{roul,arcade,bj21}`。）*

### 7.3 诚实的主网上线前闭合门禁（`C-01..C-07`）

代码级门禁 **`C-01`**（`rekeyslots` `96 B` `DLEQ`）、**`C-02`**（`24h` `rekeygen` 冷却 + 逐批 P-256 签名）、**`C-04`**（`parent_block_id == qc1_block_id` 双链 Savanna QC 关联）与 **`C-05`**（`4,294,000,000` 的 Spin 与 `4,294,967,289` 的 Roulette 拒绝采样 + 实时 `buycred` 按使用销毁）均已在代码树中闭合并通过验证。运营级门禁 **`C-03`**（$\ge 3$ 个独立地理位置的 `QCicada` 运营者）与 **`C-06`**（`15/21` `eosio.prods@active` + `48h` `eosio.msig` 切换）已在 `*.testnet.sp8de.com` 上就绪。门禁 **`C-07`（独立第三方外部密码学与智能合约安全审计）** 仍明确处于 **`OPEN —— 尚未完成`** 状态，并作为主网价值上线之前无条件的阻断项存在。

---

## 8. 结论与参考文献

我们提出的密码学执行系统，从密钥真正开始的地方开始：物理随机性。通过把熵锚定在多运营者的光学散粒噪声硅片中（`QCicada` + *La Fortuna*）、每隔几个动作就在正交的后量子族之间棘轮演进密钥（`spade.cert` 上的 `SP8DE_QRATCHET_V1`）、在无托管桥的前提下对原生 Ethereum 与 Bitcoin 强制执行零密钥可见性支出宪法（`spade.guard`、`spade.l1g`、`spade.htlc`）、通过固定上限的质押计算资源（`SPAX`）与无预言机的**预付、不可转让效用信用**（`QRC`）对齐硬件运营者的激励，并在无庄家的真实资金博弈（*Paradice*）中实时证明每一项时序、偿付能力与隐私不变量，SP8DE 在单一 `1.0 s` 点对点协议中同时消除了可信随机性服务器、静态单族密钥与托管桥。

***不要相信黑箱，去验证那束光。***

### 参考文献

1. S. Nakamoto，"Bitcoin: A Peer-to-Peer Electronic Cash System"，2008 年 10 月。
2. A. Shamir，"How to Share a Secret"，*Communications of the ACM*，第 22 卷，第 11 期，第 612–613 页，1979 年。
3. A. Shamir、R. L. Rivest 与 L. M. Adleman，"Mental Poker"，*MIT Laboratory for Computer Science Technical Memo TM-125*，1979 年。
4. P. Feldman，"A Practical Scheme for Non-interactive Verifiable Secret Sharing"，*Proc. 28th IEEE Symposium on Foundations of Computer Science (FOCS)*，第 427–438 页，1987 年。
5. D. Chaum 与 T. P. Pedersen，"Wallet Databases with Observers"，*Advances in Cryptology — CRYPTO '92*，LNCS 740，第 89–105 页，1992 年。
6. M. S. Turan 等，"Recommendation for the Entropy Sources Used for Random Bit Generation"，*NIST Special Publication 800-90B*，2018 年。
7. National Institute of Standards and Technology，"SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (`SHAKE-256`)"，*FIPS PUB 202*，2015 年。
8. National Institute of Standards and Technology，"Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)"，*FIPS PUB 203*，2024 年。
9. National Institute of Standards and Technology，"Module-Lattice-Based Digital Signature Standard (`ML-DSA`)"，*FIPS PUB 204*，2024 年。
10. H. de Valence、J. Grigg、G. Tankersley、F. Valsorda、I. Lovecruft 与 M. Hamburg，"The `ristretto255` and `decaf448` Groups"，*IETF RFC 9496*，2023 年。
11. J. Nick、T. Ruffing 与 Y. Seurin，"MuSig2: Simple Two-Round Schnorr Multi-Signatures (`BIP-327`)"，*Advances in Cryptology — CRYPTO 2021*，LNCS 12825，第 189–221 页，2021 年。
12. C. Komlo 与 I. Goldberg，"Two-Round Threshold Schnorr Signatures with FROST"，*IETF RFC 9591*，2024 年。

---

### 法律与监管声明

**SP8DE**（`sp8de.com` · `qrng.xyz`）是依据 Apache-2.0 许可证发布的开源去中心化协议软件。本文档仅供技术与架构参考之用，不构成财务、投资、法律或税务建议，也不构成任何证券或受监管工具的买卖要约或招揽。原生 **`SPAX`**（*遗留 ERC-20 / 遗留符号 `SPX`*）与 **`QRC`**（**Quantum Randomness Credits**，*遗留符号 `QRNG`*）是效用型代币，用于质押式网络计算资源（`RAM`、`NET`、`CPU`）、可罚没的硬件/守护者抵押、协议治理，以及经验证的量子熵结算。两种代币均不构成股权、债务、电子货币或锚定法币的持票人工具；**`quant.random`** 与 **`qrandom.para`** 的余额严格作为账户绑定的**预付、不可转让效用信用**运行（`INTERNAL_SCHEDULE`），并提供**稳定的效用定价**。Track A 展示牌桌（`spade.poker`）严格以非货币化的演示模式运行（`CHIP`）。
