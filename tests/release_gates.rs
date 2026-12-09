//! 发布门禁的守门测试。
//!
//! 光断言「文件里出现过 `needs: verify`」是挡不住真实绕过路径的——只要新增一个
//! 忘记加 `needs` 的 publish job，子串仍然存在，测试照样绿。这里改成按缩进切出
//! 每个 job、解析它们的 `needs`、再算传递闭包，要求**每一个** job 都能到达那个
//! 调用 verify.yml 的门禁 job。
//!
//! workflow YAML 的缩进由 CI 里的 actionlint 把关，因此这里不需要完整的 YAML
//! 解析器，按层级切块即可。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const PUBLISH_WORKFLOWS: [&str; 3] = [
    ".github/workflows/docker.yml",
    ".github/workflows/release.yml",
    ".github/workflows/release-macos.yml",
];

const VERIFY_CALL: &str = "uses: ./.github/workflows/verify.yml";

fn workflow(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

/// 切出 `jobs:` 下的每个顶层 job 及其属性块。
fn jobs(yaml: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut lines = yaml.lines();
    for line in lines.by_ref() {
        if line.trim_end() == "jobs:" {
            break;
        }
    }

    let mut current: Option<(String, Vec<&str>)> = None;
    for line in lines {
        // 回到顶层 key（无缩进的非空行）说明 jobs 段结束了。
        if !line.is_empty() && !line.starts_with(' ') {
            break;
        }
        let is_job_header = line
            .strip_prefix("  ")
            .is_some_and(|rest| !rest.starts_with(' ') && rest.trim_end().ends_with(':'));
        if is_job_header {
            if let Some((name, body)) = current.take() {
                out.insert(name, body.join("\n"));
            }
            let name = line.trim().trim_end_matches(':').to_string();
            current = Some((name, Vec::new()));
            continue;
        }
        if let Some((_, body)) = current.as_mut() {
            body.push(line);
        }
    }
    if let Some((name, body)) = current {
        out.insert(name, body.join("\n"));
    }
    out
}

/// 解析一个 job 块里的 `needs`，支持 `needs: a`、`needs: [a, b]` 和块序列。
fn needs_of(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let lines: Vec<&str> = body.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let Some(rest) = line.trim().strip_prefix("needs:") else {
            continue;
        };
        let rest = rest.trim();
        if rest.starts_with('[') {
            for part in rest
                .trim_start_matches('[')
                .trim_end_matches(']')
                .split(',')
            {
                let part = part.trim().trim_matches(['"', '\'']);
                if !part.is_empty() {
                    out.insert(part.to_string());
                }
            }
        } else if !rest.is_empty() {
            out.insert(rest.trim_matches(['"', '\'']).to_string());
        } else {
            for next in &lines[index + 1..] {
                let next = next.trim();
                if let Some(item) = next.strip_prefix("- ") {
                    out.insert(item.trim().trim_matches(['"', '\'']).to_string());
                } else if !next.is_empty() {
                    break;
                }
            }
        }
    }
    out
}

/// 从 `job` 出发沿 needs 是否能到达 `target`。
fn reaches(jobs: &BTreeMap<String, String>, job: &str, target: &str) -> bool {
    let mut seen = BTreeSet::new();
    let mut stack = vec![job.to_string()];
    while let Some(current) = stack.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        let Some(body) = jobs.get(&current) else {
            continue;
        };
        for dep in needs_of(body) {
            if dep == target {
                return true;
            }
            stack.push(dep);
        }
    }
    false
}

#[test]
fn every_publish_job_transitively_depends_on_the_verification_gate() {
    for path in PUBLISH_WORKFLOWS {
        let yaml = workflow(path);
        let jobs = jobs(&yaml);
        assert!(!jobs.is_empty(), "{path}: 没有解析出任何 job");

        let gates: Vec<&String> = jobs
            .iter()
            .filter(|(_, body)| body.contains(VERIFY_CALL))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            gates.len(),
            1,
            "{path} 应当恰好有一个调用 verify.yml 的门禁 job，实际: {gates:?}"
        );
        let gate = gates[0].clone();

        for name in jobs.keys() {
            if *name == gate {
                continue;
            }
            assert!(
                reaches(&jobs, name, &gate),
                "{path} 的 job `{name}` 没有（哪怕传递地）依赖门禁 job `{gate}`，\
                 可以在验证失败时照样构建或发布"
            );
        }
    }
}

/// `continue-on-error` / `if: always()` 会让 needs 形同虚设：上游红了下游照跑。
#[test]
fn publish_workflows_do_not_neutralize_the_gate() {
    for path in PUBLISH_WORKFLOWS {
        let yaml = workflow(path);
        for (index, line) in yaml.lines().enumerate() {
            let trimmed = line.trim();
            assert!(
                !trimmed.starts_with("continue-on-error:") || trimmed.ends_with("false"),
                "{path}:{} 用 continue-on-error 绕过了失败传播: {trimmed}",
                index + 1
            );
            assert!(
                !trimmed.replace(' ', "").starts_with("if:always()"),
                "{path}:{} 用 `if: always()` 让 job 在门禁失败后仍然运行: {trimmed}",
                index + 1
            );
        }
    }
}

#[test]
fn shared_verification_covers_main_vendored_and_shell_surfaces() {
    let yaml = workflow(".github/workflows/verify.yml");
    for required in [
        "cargo fmt --all -- --check",
        "cargo fmt --manifest-path vendor/wireguard-netstack/Cargo.toml --all -- --check",
        "cargo fmt --manifest-path vendor/warp-wireguard-gen/Cargo.toml --all -- --check",
        "cargo clippy --all-targets --release --locked -- -D warnings",
        // vendored 必须走 --manifest-path + --all-features，否则主项目的
        // default-features = false 会让 config.rs / dns.rs 完全不参与编译。
        "--manifest-path vendor/wireguard-netstack/Cargo.toml \\",
        "--manifest-path vendor/warp-wireguard-gen/Cargo.toml \\",
        "--all-targets --all-features --locked -- -D warnings",
        // 测试必须跑 debug profile：release 会关掉 debug_assertions 与
        // overflow-checks，而本项目大量处理分片偏移与长度算术。
        "cargo test --all-targets --locked",
        "--all-features --locked",
        // 带补丁的 smoltcp：上游单元测试 + 丢包恢复补丁的测试都得跑。
        "cargo test --manifest-path vendor/smoltcp/Cargo.toml --lib --locked",
        "shellcheck install.sh scripts/*.sh tests/shell/*.sh",
        "for test_script in tests/shell/*.sh; do bash \"$test_script\"; done",
    ] {
        assert!(
            yaml.contains(required),
            "shared verification is missing `{required}`"
        );
    }
}

/// MSRV 只声明在 Cargo.toml 而 CI 全跑 stable 的话，用了新 API 也不会被发现。
#[test]
fn shared_verification_pins_and_checks_the_declared_msrv() {
    let yaml = workflow(".github/workflows/verify.yml");
    let declared = fs::read_to_string("Cargo.toml")
        .expect("read Cargo.toml")
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("rust-version")?
                .trim()
                .strip_prefix('=')
                .map(|v| v.trim().trim_matches('"').to_string())
        })
        .expect("Cargo.toml 必须声明 rust-version");

    assert!(
        yaml.contains(&format!("dtolnay/rust-toolchain@{declared}")),
        "verify.yml 没有钉住 Cargo.toml 声明的 MSRV {declared}"
    );
    assert!(
        jobs(&yaml).contains_key("msrv"),
        "verify.yml 缺少独立的 msrv job"
    );
}

// ── workflow 加固的守门测试 ──────────────────────────────────────────────────
//
// 下面这些性质在 YAML 里都「不显眼」：少写一行不会让任何 job 失败，只会让流程
// 悄悄变得更脆弱或权限更宽。ci.yml 里的 zizmor 会审计其中的大部分，这里再用
// 不依赖外部工具的方式钉一遍，本地 `cargo test` 就能发现回退。

/// `.github/workflows` 下的全部 workflow：`(路径, 内容)`，按路径排序。
fn all_workflows() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = fs::read_dir(".github/workflows")
        .expect("read .github/workflows")
        .map(|entry| entry.expect("read workflow dir entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext == "yml" || ext == "yaml")
        })
        .map(|path| {
            let path = path.to_string_lossy().replace('\\', "/");
            let yaml = workflow(&path);
            (path, yaml)
        })
        .collect();
    out.sort();
    assert!(out.len() >= 6, "workflow 文件数量异常: {}", out.len());
    out
}

/// 顶层（无缩进）`key:` 下面的缩进块；没有这个 key 时返回 `None`。
fn top_level_block<'a>(yaml: &'a str, key: &str) -> Option<Vec<&'a str>> {
    let header = format!("{key}:");
    let mut lines = yaml.lines();
    lines.by_ref().find(|line| line.trim_end() == header)?;
    Some(
        lines
            .take_while(|line| line.is_empty() || line.starts_with(' '))
            .filter(|line| !line.trim().is_empty())
            .collect(),
    )
}

/// 卡死的测试 / 构建不设上限会占着 runner 直到 6 小时的默认超时。
#[test]
fn every_runner_job_has_a_timeout() {
    for (path, yaml) in all_workflows() {
        for (name, body) in jobs(&yaml) {
            // 调用可复用 workflow 的 job 没有 runs-on，超时由被调用方的 job 各自声明。
            if !body.contains("runs-on:") {
                continue;
            }
            assert!(
                body.contains("timeout-minutes:"),
                "{path} 的 job `{name}` 没有设置 timeout-minutes"
            );
        }
    }
}

/// 写权限只能发给真正需要它的那个 job：workflow 级别的写权限会让编译阶段
/// （执行所有依赖的 build script）也拿到能改仓库 / 推镜像的 token。
#[test]
fn workflows_grant_write_permissions_only_per_job() {
    for (path, yaml) in all_workflows() {
        let block = top_level_block(&yaml, "permissions")
            .unwrap_or_else(|| panic!("{path} 没有声明 workflow 级别的 permissions"));
        assert!(
            !block.is_empty(),
            "{path} 的 workflow 级别 permissions 为空"
        );
        for line in block {
            assert!(
                !line.contains("write"),
                "{path} 在 workflow 级别授予了写权限: {}",
                line.trim()
            );
        }
    }
}

/// checkout 默认把 token 写进 `.git/config`，之后同一个 job 里的任何步骤
/// （包括依赖的 build script）都能读到它。这里没有任何 job 需要 `git push`。
#[test]
fn checkouts_never_persist_credentials() {
    for (path, yaml) in all_workflows() {
        let checkouts = yaml
            .lines()
            .filter(|line| line.contains("uses: actions/checkout@"))
            .count();
        let hardened = yaml
            .lines()
            .filter(|line| line.trim() == "persist-credentials: false")
            .count();
        assert_eq!(
            checkouts, hardened,
            "{path}: {checkouts} 处 checkout 中只有 {hardened} 处设置了 persist-credentials: false"
        );
    }
}

/// `${{ inputs.* }}` 是手动触发时的任意输入。直接拼进 `run:` 的脚本文本就是
/// 脚本注入；它只能出现在 `ref:` 这类 action 参数里，或赋给一个环境变量，再由
/// 脚本以 `"$VAR"` 的形式读取。
#[test]
fn workflow_inputs_never_reach_shell_text_directly() {
    for (path, yaml) in all_workflows() {
        for (index, line) in yaml.lines().enumerate() {
            if !line.contains("inputs.") {
                continue;
            }
            let trimmed = line.trim();
            let key = trimmed.split(':').next().unwrap_or_default();
            let is_env_assignment = !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            assert!(
                key == "ref" || is_env_assignment,
                "{path}:{} 把 inputs 直接用在了 `ref:` / 环境变量赋值之外的位置: {trimmed}",
                index + 1
            );
        }
    }
}

/// 发布流程要产出的每一个 target，都必须在 PR 阶段（ci.yml）就构建过一遍；
/// 否则平台相关的编译 / 链接错误要等 tag 推出去之后才会暴露。
#[test]
fn ci_builds_every_target_the_release_workflows_publish() {
    let ci = workflow(".github/workflows/ci.yml");
    let mut targets = BTreeSet::new();
    for path in [
        ".github/workflows/release.yml",
        ".github/workflows/release-macos.yml",
    ] {
        for line in workflow(path).lines() {
            let Some(rest) = line.split("--target ").nth(1) else {
                continue;
            };
            let target = rest.split_whitespace().next().unwrap_or_default();
            if !target.starts_with("${{") {
                targets.insert(target.to_string());
            }
        }
        for line in workflow(path).lines() {
            if let Some(target) = line.trim().strip_prefix("- target: ") {
                targets.insert(target.trim().to_string());
            }
        }
    }
    assert!(
        targets.len() >= 4,
        "没有从发布 workflow 里解析出预期的 target 列表: {targets:?}"
    );
    for target in targets {
        assert!(
            ci.contains(&format!("- target: {target}")),
            "ci.yml 没有构建发布目标 {target}"
        );
    }
}

/// workflow 自身的 lint / 安全审计，以及依赖漏洞审计，都必须留在 CI 里。
#[test]
fn ci_lints_workflows_and_audits_dependencies() {
    let ci = workflow(".github/workflows/ci.yml");
    for required in ["actionlint", "zizmor", "--offline"] {
        assert!(ci.contains(required), "ci.yml 缺少 `{required}`");
    }

    let security = workflow(".github/workflows/security.yml");
    for required in ["cargo audit", "schedule:", "Cargo.lock"] {
        assert!(
            security.contains(required),
            "security.yml 缺少 `{required}`"
        );
    }
}

/// 镜像必须按 Cargo.lock 构建，否则镜像里的依赖版本可能和 CI 验证过的不一致。
#[test]
fn docker_image_is_built_from_the_lockfile() {
    let dockerfile = fs::read_to_string("Dockerfile").expect("read Dockerfile");
    let builds: Vec<&str> = dockerfile
        .lines()
        .filter(|line| line.contains("cargo build"))
        .collect();
    assert!(!builds.is_empty(), "Dockerfile 里没有 cargo build");
    for line in builds {
        assert!(
            line.contains("--locked"),
            "Dockerfile 的构建命令没有带 --locked: {}",
            line.trim()
        );
    }
}
