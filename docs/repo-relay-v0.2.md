> This copy is versioned in the project-control repository as the adopted Repo Relay v0.2 design. The original working document was supplied by the user on 2026-08-27. See [REFERENCES.md](REFERENCES.md) for durable external links.
>
# Repo Relay v0.2

**A lightweight coordination layer for multi-repository, multi-device, multi-agent development**

## 1. 定位

随着 AI Agent 被用于真实软件开发，一个开发者可能同时面对：

- 多个 Git 仓库；
- 多台开发设备；
- 多种 Agent；
- 公网、内网等不同执行环境；
- 大量已经开发到一半、需要稍后继续的工作。

单个 Agent 已经可以很好地完成仓库内部的分析、规划和实现，但跨仓库、跨设备之后，人仍然需要记住：

> 哪个项目现在做到哪里？
> 当前工作发生在哪台机器？
> 下一次应该从哪里恢复？
> 是否还有尚未同步回主仓库的成果？

Repo Relay 只解决这一层问题。

它不是新的 Agent 开发框架，也不重新定义已有的软件工程工作流。

> **Repo Relay 是位于 Git 仓库和 Agent 工作流之上的轻量级协调层。**

---

# 2. 与 Matt Pocock Skills 的关系

Repo Relay 可以独立使用。

如果仓库已经使用 Matt Pocock Skills，则遵循以下原则：

> **凡是 Matt 已经定义的能力，Repo Relay 不重新定义。**

Matt 当前已经提供完整的仓库内工程工作流，例如：

```text
wayfinder
    ↓
to-spec
    ↓
to-tickets
    ↓
implement
```

`wayfinder` 管理跨 session 的大型决策探索；`to-spec` 负责形成规格；`to-tickets` 负责形成可执行工作项；`implement` 负责实施。Repo Relay 不介入这些生命周期。[Matt Pocock skills repository](https://github.com/mattpocock/skills)

Matt 也已经定义：

- Issue Tracker；
- `CONTEXT.md`；
- `docs/adr/`；
- `docs/agents/`；
- `/handoff`；
- Agent-facing 文档的 progressive disclosure 和 context pointer。

这些继续使用 Matt 原有规则。[Matt Pocock skills repository](https://github.com/mattpocock/skills)

因此两者的职责边界是：

| 内容 | Owner |
|---|---|
| Git 代码与历史 | Git |
| Domain Context | Matt `CONTEXT.md` |
| Architecture Decisions | Matt `docs/adr/` |
| 大型决策探索 | Matt `wayfinder` |
| Spec | Matt `to-spec` |
| Implementation Issues | Matt `to-tickets` / Issue Tracker |
| 实现 | Matt `implement` |
| Session 临时交接 | Matt `/handoff` |
| **当前仓库恢复入口** | **Repo Relay** |
| **多机器执行状态** | **Repo Relay** |
| **尚未完成的环境同步** | **Repo Relay** |
| **多个仓库之间的调度** | **Repo Relay** |

Repo Relay 不复制左侧已有信息，只保存指向它们的必要入口。

---

# 3. 核心原则

Repo Relay v0.2 遵循五条原则。

### Repository over conversation

长期项目状态不能只存在于 Agent Conversation。

### Reference, don't duplicate

如果信息已经存在于 Issue、Spec、ADR、Wayfinder Map、Commit 或其他 canonical artifact 中，只引用，不复制。

这与 Matt `/handoff` 和 `writing-for-agents` 的设计保持一致。[Matt Pocock skills repository](https://github.com/mattpocock/skills)

### Git remains code truth

任何 Markdown 状态都不能覆盖 Git 的事实。

### Conversations are disposable

任意 Agent 会话都应该可以被删除，而不导致项目无法继续。

### Humans schedule, Agents execute

Agent 负责仓库内部工作。

Repo Relay 帮助人决定：

> **现在应该把注意力放在哪个仓库。**

---

# 4. Repo Relay 只维护什么

v0.2 将 Repo Relay 的责任压缩为四项：

```text
1. Current repository state
2. Resume pointer
3. Environment / synchronization state
4. Portfolio state
```

即：

### Current repository state

这个仓库现在处于 Active、Paused、Waiting 还是其他状态。

### Resume pointer

下一位 Agent 应该去哪里恢复上下文。

它通常指向：

- Issue；
- Wayfinder Map / Decision Ticket；
- Spec；
- PR；
- 某个明确的代码位置。

Repo Relay 不复制这些 artifact 的正文。

### Environment / synchronization state

当前有效工作发生在哪个环境，以及是否存在尚未同步的工作。

### Portfolio state

多个仓库之间：

- 哪些正在推进；
- 哪些暂停；
- 哪些等待；
- 哪些需要同步。

---

# 5. 仓库结构

最小结构：

```text
repo/
├── .agent/
│   ├── CURRENT.md
│   └── RELAY.md
└── AGENTS.md
```

多设备或内外网项目可以增加：

```text
repo/
├── .agent/
│   ├── CURRENT.md
│   ├── RELAY.md
│   └── ENVIRONMENTS.md
└── AGENTS.md
```

如果已经使用 Matt Skills，则 Matt 自己的结构保持不变，例如：

```text
repo/
├── .agent/
│   ├── CURRENT.md
│   ├── RELAY.md
│   └── ENVIRONMENTS.md
│
├── CONTEXT.md
├── docs/
│   ├── adr/
│   └── agents/
│
├── AGENTS.md
└── ...
```

Repo Relay 不接管 `CONTEXT.md`、ADR、Issue Tracker 或其他 Matt artifact。

---

# 6. CURRENT.md

`CURRENT.md` 是 Repo Relay 最核心的 artifact。

它不是：

- 工作日志；
- Spec；
- TODO List；
- Decision Log；
- Session Handoff。

它只是：

> **当前仓库的恢复入口。**

推荐格式：

```markdown
# Current

State: ACTIVE

Base commit: a82f13c

Environment: Windows-main

Sync: CLEAN

## Current

Implementing the exporter integration.

## Resume

Issue: <canonical issue / ticket reference>

## Blocker

None.
```

如果正在使用 Wayfinder：

```markdown
# Current

State: ACTIVE

Base commit: a82f13c

Environment: Mac

Sync: CLEAN

## Current

Resolving the current Wayfinder decision.

## Resume

Wayfinder map: <map reference>
Current decision: <decision-ticket reference>

## Blocker

None.
```

具体问题、调查结果和已做出的决定继续存在于 Wayfinder artifact 中，而不是复制进 `CURRENT.md`。

---

# 7. Base commit

`CURRENT.md` 应记录：

```text
Base commit: <commit>
```

它表示：

> **这份 CURRENT 状态是在什么代码状态下写出的。**

Agent 恢复工作时检查当前 HEAD。

如果：

```text
CURRENT Base commit == HEAD
```

可以正常恢复。

如果：

```text
CURRENT Base commit != HEAD
```

Agent 应先检查两者之间发生了什么，再继续执行 Resume 指向的工作。

例如：

```bash
git log <base>..HEAD
git diff <base>..HEAD
```

Base commit 不用于锁定仓库。

它只提供一个轻量的一致性检查。

---

# 8. RELAY.md

`RELAY.md` 保存 Repo Relay 的执行规则。

它不需要长。

例如：

```markdown
# Repo Relay

## Resume

When resuming this repository:

1. Read `.agent/CURRENT.md`.
2. Check current branch, HEAD and working tree.
3. Compare HEAD with CURRENT `Base commit`.
4. If they differ, inspect intervening changes before resuming.
5. Follow the canonical artifact referenced by `Resume`.

## Pause or finish

After meaningful work:

1. Check the current Git state.
2. Update `.agent/CURRENT.md`.
3. Point `Resume` to the canonical artifact holding the remaining work.
4. Update environment and synchronization state when relevant.

Do not copy information already maintained by Issues, Specs, ADRs,
Wayfinder, Git or other canonical project artifacts.
```

这已经足够。

Repo Relay 不应该在这里重新规定：

- 如何写 Spec；
- 如何拆 Ticket；
- 如何做 TDD；
- 如何记录 ADR；
- 如何使用 Wayfinder；
- 如何进行 Session Handoff。

这些由对应工具负责。

---

# 9. AGENTS.md 只保存 Pointer

Repo Relay 不应该把完整规则塞入 `AGENTS.md`。

Matt 的 `writing-for-agents` 已经明确强调 context load、context pointer 和 progressive disclosure：只有在特定分支需要的信息，应放在 pointer 后面，而不是永久加载到 Agent context 中。[Matt Pocock skills repository](https://github.com/mattpocock/skills)

因此 `AGENTS.md` 只增加类似：

```markdown
## Repo Relay

When resuming, pausing, handing off repository ownership,
or switching development environments, read `.agent/RELAY.md`.
```

完整协议留在：

```text
.agent/RELAY.md
```

---

# 10. Matt `/handoff` 与 Repo Relay CURRENT

两者解决完全不同的问题。

Matt `/handoff`：

> Conversation → New Conversation

它负责把当前 session 的临时上下文压缩并传递给下一 session，而且明确保存在 OS 临时目录，而不是成为 workspace 中新的长期 artifact。[Matt Pocock skills repository](https://github.com/mattpocock/skills)

Repo Relay `CURRENT.md`：

> Repository → Future Agent

它负责告诉未来 Agent：

> 当前仓库处于什么状态，以及应该从哪个 canonical artifact 恢复。

因此：

```text
/handoff
= temporary session transfer

CURRENT.md
= durable repository resume pointer
```

两者可以同时使用，互不替代。

---

# 11. ENVIRONMENTS.md

只有存在明显环境差异时才创建：

```text
.agent/ENVIRONMENTS.md
```

例如：

```markdown
# Environments

## Windows-main

Role: canonical development environment
Agent: OpenCode

## Mac

Role: review and auxiliary development
Agent: ChatGPT

## Intranet

Role: internal integration
Agent: OpenCode
Sync: manual
Network: isolated
```

它只记录**会影响接力的长期环境事实**。

不要记录：

- 安装日志；
- 临时错误；
- Agent 对环境的分析过程。

这些应该留在 Git、Issue 或其他适当 artifact 中。

---

# 12. SYNC_REQUIRED

跨环境开发通常可以依赖 Git。

但存在一种需要显式记录的场景：

```text
Canonical repository
        │
        │ manual transfer
        ▼
Isolated / intranet environment
```

内网已经产生有效成果，但这些成果尚未回到 canonical repository。

Repo Relay 将这种状态明确表示为：

```text
SYNC_REQUIRED
```

例如：

```markdown
State: SYNC_REQUIRED

Base commit: abc123

Environment: Intranet

Sync:
Target: Windows-main
Status: REQUIRED

## Current

Internal integration completed.

## Resume

Synchronize the intranet changes back to the canonical repository.
```

跨环境转移不限定为内网。每次转移使用唯一 Transfer ID，并记录在业务仓库 `.agent/transfers/<Transfer-ID>.md`。Transfer 状态为：

```text
READY → IN_PROGRESS → RETURNED → INTEGRATING → INTEGRATED
                                      └──────→ STALE
```

记录转移前的 Portfolio state。进入 `IN_PROGRESS` 后 Sync 为 `REQUIRED`；返回成果未完成回收、审查、测试和整合前，Portfolio 保持 `SYNC_REQUIRED`；进入 `INTEGRATED` 后恢复转移前记录的 Portfolio state。

核心规则：

> **工作完成 ≠ 同步完成**

因此：

```text
SYNC_REQUIRED != DONE
```

这是 Repo Relay 在多环境开发中重点解决的问题之一。

---

# 13. 项目状态

Repo Relay 只定义 portfolio 层需要的少量项目状态：

```text
ACTIVE
WAITING
BLOCKED
PAUSED
SYNC_REQUIRED
DONE
```

这些状态描述的是：

> **这个仓库当前应该如何被人调度。**

它们不替代 Issue Tracker 内部的任务状态。

如果 Matt 的 Issue 已经拥有：

```text
ready-for-agent
needs-info
...
```

继续使用原有定义。

Repo Relay 不建立第二套 Issue 状态机。

---

# 14. 中央 Portfolio

多个仓库之上可以创建独立控制仓库：

```text
project-control/
├── PROJECTS.md
└── INBOX.md
```

`PROJECTS.md` 示例：

| Project | State | Environment | Current | Resume |
|---|---|---|---|---|
| Repo A | ACTIVE | Windows | API integration | Issue |
| Repo B | ACTIVE | Mac | Wayfinding | Map |
| Repo C | WAITING | — | Waiting for data | Issue |
| Repo D | SYNC_REQUIRED | Intranet | Integration complete | Sync |
| Repo E | PAUSED | Windows | Phase 2 | Spec |

中央 Portfolio 不保存：

- Issues；
- Specs；
- Decisions；
- implementation backlog。

它只是多个仓库的**低分辨率索引**。

---

# 15. WIP 限制

Repo Relay 推荐人的注意力只保持少量 Active Project。

例如：

```text
ACTIVE
├── Repo A
└── Repo B

WAITING
├── Repo C

SYNC_REQUIRED
├── Repo D

PAUSED
├── Repo E
└── Repo F
```

即使实际维护六个仓库，也不意味着六个仓库同时处于 ACTIVE。

推荐：

> **同时 ACTIVE 1～2 个仓库。**

其他项目通过 `CURRENT.md` 被安全地暂停，而不是继续占据人的工作记忆。

---

# 16. INBOX

跨项目工作时，经常出现：

> 正在做 Repo A，突然想到 Repo E 有件事需要处理。

此时不要立即切仓库。

记录：

```markdown
- [Repo E] Check whether exporter API should expose metadata.
```

然后继续当前项目。

INBOX 只负责捕获跨项目想法。

当真正开始处理 Repo E 时，再把内容交给该 repo 已有的 Issue / Wayfinder / Spec 流程。

因此 INBOX：

> 是注意力缓冲区，不是 backlog。

---

# 17. 与 Wayfinder 配合

Wayfinder 已经定义大型、多 session、决策尚不明确工作的管理方法，其 map 是索引，每个 decision ticket 保存自己的实际决策内容。[Matt Pocock skills repository](https://github.com/mattpocock/skills)

Repo Relay 不复制 Wayfinder Map。

只需要：

```markdown
## Current

Wayfinding.

## Resume

Map: <map>
Current decision: <ticket>
```

新的 Agent：

```text
CURRENT
   ↓
Wayfinder Map
   ↓
Decision Ticket
```

即可恢复工作。

Repo Relay 到此结束。

---

# 18. 与 Matt Engineering Flow 配合

对于使用 Matt Skills 的仓库，Repo Relay 不改变原有工程链。

例如：

```text
Repo Relay
CURRENT.md
    │
    │ resume pointer
    ▼
Wayfinder / Issue / Spec
    │
    ▼
Matt engineering flow
```

Matt 当前定义的主要 build chain 继续按照其自身规则运行：

```text
grill-with-docs
      ↓
to-spec
      ↓
to-tickets
      ↓
implement
      ↓
code-review
``` [Matt Pocock skills repository](https://github.com/mattpocock/skills)


Repo Relay 不在这个流程内部增加新的阶段。

---

# 19. Multi-Agent / Multi-Device 示例

假设同一个仓库依次在三个环境开发：

```text
Monday
Windows + OpenCode

Tuesday
Mac + ChatGPT

Wednesday
Intranet + OpenCode
```

周一结束：

```text
CURRENT

State: ACTIVE
Environment: Windows
Base commit: abc123
Resume: Issue X
```

周二 ChatGPT 接手：

```text
read CURRENT
    ↓
check Git
    ↓
open Issue X
    ↓
continue
```

无需拥有 Windows OpenCode 的 Conversation。

周三工作进入内网。

内网完成联调后：

```text
State: SYNC_REQUIRED
Environment: Intranet
Resume: sync changes to canonical repo
```

直到成果重新进入 canonical repository，才解除：

```text
SYNC_REQUIRED
```

---

# 20. 自动化方向

Repo Relay 的第一版实现完全可以只有 Markdown。

未来可以增加一个轻量 CLI：

```text
repo-relay scan
```

读取多个仓库中的：

```text
.agent/CURRENT.md
Git HEAD
git status
```

生成中央 Portfolio：

```text
ACTIVE          2
WAITING         1
PAUSED          3
SYNC_REQUIRED   1
```

并检测：

```text
CURRENT Base commit != HEAD

PAUSED + dirty working tree

SYNC_REQUIRED

CURRENT stale
```

自动化只负责减少人工维护。

它不应该逐渐演变成：

- Issue Tracker；
- Agent Orchestrator；
- Spec Manager；
- Planning Framework。

---

# 21. Progressive Adoption

## Level 1 — Repository Resume

```text
.agent/CURRENT.md
.agent/RELAY.md
AGENTS.md pointer
```

解决：

> 换 Agent 或几天后回来，还能继续工作。

---

## Level 2 — Multi-Environment Relay

增加：

```text
.agent/ENVIRONMENTS.md
SYNC_REQUIRED
Base commit validation
```

解决：

> 多设备和内外网接力。

---

## Level 3 — Portfolio Control

增加：

```text
PROJECTS.md
INBOX.md
optional repo scanner
```

解决：

> 一个人同时管理多个 Agent-assisted repositories。

---

# 22. Repo Relay 明确不负责什么

Repo Relay v0.2 不负责：

```text
Planning
Specifications
Issue decomposition
Implementation workflow
Architecture decisions
Domain knowledge
Code review
Testing methodology
Session compaction
Agent orchestration
```

如果使用 Matt Skills：

```text
Planning             → Wayfinder
Specs                → to-spec
Implementation work  → to-tickets / Issue Tracker
Implementation       → implement
Decisions            → ADR / canonical artifacts
Domain knowledge     → CONTEXT.md
Session transfer     → /handoff
```

Repo Relay 只负责：

```text
Where is this repository now?

Where should the next Agent resume?

Which environment currently owns unsynchronized work?

Which repository should the human work on next?
```

---

# 23. Conversation-Loss Test

Repo Relay 的核心验收标准仍然是：

> **The protocol should survive the loss of every Agent conversation.**

删除：

- ChatGPT conversation；
- OpenCode session；
- Codex context；
- Claude Code history。

新的 Agent 应该能够通过：

```text
Git
+
CURRENT.md
+
Resume pointer
+
canonical project artifacts
```

重新接管项目。

如果不能，则说明仍有重要状态只存在于 Conversation 中。

---

# 24. 最终模型

Repo Relay v0.2 最终形成四个非常简单的层次：

```text
                    Human
                      │
                      ▼
              Portfolio Control
                 PROJECTS.md
                      │
                      ▼
               Repo Relay
                CURRENT.md
                      │
              resume pointer
                      ▼
          Canonical Project Artifacts
     Issues / Wayfinder / Specs / ADR / Git
                      │
                      ▼
                Agent Work
```

职责分别是：

```text
Portfolio
→ 我现在应该做哪个 repo？

Repo Relay
→ 这个 repo 应该从哪里恢复？

Project artifacts
→ 这个工作实际是什么？

Agent
→ 执行它。
```

---

# 25. Repo Relay v0.2

Repo Relay 不试图管理 Agent。

它管理的是：

> **Agent 之间留下的空隙。**

尤其是：

```text
不同时间
不同仓库
不同设备
不同 Agent
不同网络环境
```

之间的接力。

最终目标仍然是：

> **Agent is replaceable.
> Conversation is disposable.
> Project state is durable.**

而在使用成熟 Agent 工作流的项目中，再增加一条：

> **Reuse existing artifacts. Never create a second source of truth.**


## GitHub 主线迁移补充

迁移后 GitHub 是 canonical identity 与唯一写入入口。`INVENTORY.md` 分列 GitHub 和 Gitee URL；Repo Relay 只接受 GitHub URL 作为控制仓库身份，不能从旧 Gitee 控制副本读取或更新主管状态。业务仓库匹配仍可读取 Gitee URL，作为迁移/单向镜像期间的业务仓库别名。Issues、PR 和代码镜像分属不同平台对象，镜像仅承载 Git refs。
