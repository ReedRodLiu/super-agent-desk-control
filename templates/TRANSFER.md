# Environment transfer

Transfer ID: _YYYY-MM-DD-source-to-target-NNN_
State: _READY/IN_PROGRESS/RETURNED/INTEGRATING/INTEGRATED/STALE_
Created: _YYYY-MM-DD HH:MM +08:00_

Portfolio state before transfer: _ACTIVE/WAITING/BLOCKED/PAUSED/SYNC_REQUIRED/DONE_
Sync: _CLEAN/REQUIRED/STALE_

## Source

- Environment: _source environment_
- Branch: _branch_
- Base commit: _commit_
- Working tree: _CLEAN/DIRTY_
- Included paths: _路径列表_
- Snapshot or patch hash: _可选_

## Target

- Environment: _target environment_
- Local branch or snapshot: _待填写_
- Purpose: _联调、验证或开发_

## Expected return

- _变更文件、补丁或 commit_
- _测试命令与输出_
- _验证报告_
- _未解决问题_

## Return record

- Returned at: _待填写_
- Returned commit or file manifest: _待填写_
- Validation result: _待填写_
- Integration decision: _待填写_

进入 `IN_PROGRESS` 后，Sync 为 `REQUIRED`；成果未完成回收、审查、测试和整合前，Portfolio 状态保持 `SYNC_REQUIRED`。进入 `INTEGRATED` 后恢复 Transfer 前记录的 Portfolio 状态。
